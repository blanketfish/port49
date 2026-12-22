package ci

import (
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The strict build checks the links between pages, and not a full address to the published site, such as
// https://blanketfish.github.io/port49/latest/operate/tls/#revocation. The READMEs under deploy/, the Go code, the
// alert rules and the device files give those, so a page or a heading that moves leaves them dead without a word.
// This test reads the built site and checks every such address in the repository: the page must exist, and so must
// the anchor.

var (
	siteAddress = regexp.MustCompile(`https://blanketfish\.github\.io/port49/latest/([A-Za-z0-9_./-]*)(?:#([A-Za-z0-9_.%-]+))?`)
	htmlID      = regexp.MustCompile(`\bid="([^"]+)"`)
	// files whose text may hold such an address
	linkFiles = regexp.MustCompile(`\.(md|go|yaml|yml|cfg|conf|set|cli|py|sh|tpl|txt|service|json|j2|toml)$`)
	// the design notes and the lab's raw notes are history, not pages a reader follows
	linkSkips = []string{"docs/design/", "docs/superpowers/", "tests/lab/results/", "tests/lab/logs/", "tests/lab/captures/"}
)

// deadSiteLinks are the addresses in files (path to text) that name a page or an anchor that site does not have.
func deadSiteLinks(site string, files map[string]string) []string {
	ids := map[string]map[string]bool{}
	idsOf := func(page string) map[string]bool {
		if ids[page] == nil {
			ids[page] = map[string]bool{}
			if b, err := os.ReadFile(page); err == nil {
				for _, m := range htmlID.FindAllStringSubmatch(string(b), -1) {
					ids[page][html.UnescapeString(m[1])] = true
				}
			}
		}
		return ids[page]
	}
	var dead []string
	for name, text := range files {
		for i, line := range strings.Split(text, "\n") {
			for _, m := range siteAddress.FindAllStringSubmatch(line, -1) {
				path, anchor := strings.TrimRight(m[1], "."), strings.TrimRight(m[2], ".")
				p := filepath.Join(site, filepath.FromSlash(path))
				if st, err := os.Stat(p); err == nil && st.IsDir() {
					p = filepath.Join(p, "index.html")
				}
				switch st, err := os.Stat(p); {
				case err != nil || st.IsDir():
					dead = append(dead, fmt.Sprintf("%s:%d: %s: the site has no such page", name, i+1, m[0]))
				case anchor != "" && strings.HasSuffix(p, ".html") && !idsOf(p)[anchor]:
					dead = append(dead, fmt.Sprintf("%s:%d: %s: the page has no heading or anchor %q", name, i+1, m[0], anchor))
				}
			}
		}
	}
	sort.Strings(dead)
	return dead
}

func TestTheBuiltSiteHasEveryPageAndAnchorTheRepositoryLinksTo(t *testing.T) {
	site := builtSiteDir(t)
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z").Output()
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		skip := !linkFiles.MatchString(name)
		for _, s := range linkSkips {
			skip = skip || strings.HasPrefix(name, s)
		}
		if skip {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(repoRoot, name)); err == nil {
			files[name] = string(b)
		}
	}
	if len(files) < 100 {
		t.Fatalf("read only %d files: the test no longer finds the repository's files", len(files))
	}
	if _, err := os.Stat(filepath.Join(site, "index.html")); err != nil {
		t.Fatalf("%s has no index.html: build the site first", site)
	}
	for _, d := range deadSiteLinks(site, files) {
		t.Error(d)
	}
}

func TestTheSiteLinkCheckFindsAMissingPageAndAMissingAnchor(t *testing.T) {
	site := t.TempDir()
	if err := os.MkdirAll(filepath.Join(site, "operate", "tls"), 0o755); err != nil {
		t.Fatal(err)
	}
	page := `<h2 id="revocation">Revocation</h2><h2 id="a-b">x</h2>`
	if err := os.WriteFile(filepath.Join(site, "operate", "tls", "index.html"), []byte(page), 0o644); err != nil {
		t.Fatal(err)
	}
	const base = "https://blanketfish.github.io/port49/latest/"
	good := map[string]string{"a.md": "see " + base + "operate/tls/#revocation. And " + base + "operate/tls/ and " + base + "operate/tls/#a-b)"}
	if got := deadSiteLinks(site, good); len(got) != 0 {
		t.Errorf("a good link was called dead: %v", got)
	}
	bad := map[string]string{
		"b.md": base + "operate/tls/#gone",
		"c.go": "// " + base + "operate/nope/",
	}
	if got := deadSiteLinks(site, bad); len(got) != 2 {
		t.Errorf("want one dead anchor and one dead page, got %v", got)
	}
}
