package ci

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The site is versioned by mike (/port49/dev/, /port49/<X.Y>/, /port49/latest/): the dropdown is
// Material's, fed by mike's versions.json, and every deep link names a version so it cannot rot.

func init() {
	mustSay["reference/versions.md"] = append(mustSay["reference/versions.md"],
		"## Which version of these docs you are reading", "`/latest/`", "`/dev/`", "version selector",
	)
}

// release.yml's goreleaser and publish jobs also hold contents: write, so RELEASING.md must scope the claim.
func TestReleasingScopesTheDeployJobsWrite(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot, "RELEASING.md"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "Outside `release.yml`, the `push-pages` job is the only workflow job with\n   `contents: write`") {
		t.Error("RELEASING.md must say push-pages is the only job with contents: write outside release.yml")
	}
	if !strings.Contains(s, "The docs toolchain runs in the `deploy` job, which has no write token") ||
		!strings.Contains(s, "job runs only git on a verified bundle") {
		t.Error("RELEASING.md does not say the toolchain runs with no write token and the push job runs only git on a verified bundle")
	}
	if strings.Contains(s, "retries up to 3") || strings.Contains(s, "re-run this job") ||
		!strings.Contains(s, "another deploy moved gh-pages; re-run all jobs of this run") ||
		!strings.Contains(s, "There is no automatic retry") {
		t.Error("RELEASING.md does not say a lost race fails red and all jobs of the run are re-run")
	}
	// the main-only outcomes the operator sees, in the workflow's and docspublish's words
	if !strings.Contains(s, `"superseded by a newer main push; nothing to do"`) || !strings.Contains(s, `"a newer main push deploys"`) {
		t.Error("RELEASING.md does not say what an older main run prints: a newer main push deploys, or superseded")
	}
	if !strings.Contains(s, "Only final\n   tags that are on `main` count") {
		t.Error("RELEASING.md does not say only final tags on main count")
	}
}

func TestTheSiteIsVersionedByMike(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot, "mkdocs.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		SiteURL string `yaml:"site_url"`
		Plugins []any  `yaml:"plugins"`
		Extra   struct {
			Version struct {
				Provider string `yaml:"provider"`
				Alias    bool   `yaml:"alias"`
			} `yaml:"version"`
		} `yaml:"extra"`
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Extra.Version.Provider != "mike" || !cfg.Extra.Version.Alias {
		t.Errorf("extra.version is %+v, want provider mike and alias true (the dropdown shows latest)", cfg.Extra.Version)
	}
	// mike appends the version to site_url, so site_url is the bare root; the mike plugin's
	// canonical_version makes every version's canonical link name latest, so search engines index one copy
	if want := "https://blanketfish.github.io/port49/"; cfg.SiteURL != want {
		t.Errorf("site_url is %q, want %q (mike appends the version)", cfg.SiteURL, want)
	}
	var search, mike bool
	for _, p := range cfg.Plugins {
		switch v := p.(type) {
		case string:
			search = search || v == "search"
		case map[string]any:
			if opts, ok := v["mike"].(map[string]any); ok {
				mike = true
				if opts["canonical_version"] != "latest" {
					t.Errorf("the mike plugin's canonical_version is %v, want latest", opts["canonical_version"])
				}
				// a copy is served the same on any host; a symlink alias depends on the host following it
				if opts["alias_type"] != "copy" {
					t.Errorf("the mike plugin's alias_type is %v, want copy", opts["alias_type"])
				}
				// Material's base.html draws its dropdown only while the mike plugin's selector is on
				if v, set := opts["version_selector"]; set && v != true {
					t.Errorf("the mike plugin's version_selector is %v, want it unset or true: false hides Material's dropdown", v)
				}
			}
		}
	}
	if !mike {
		t.Error("mkdocs.yml has no mike plugin")
	}
	if !search {
		t.Error("listing plugins dropped the default search plugin")
	}
}

// deepLink is a link into the published site: the host, the /port49/ path, and a page. The bare
// site root (followed by anything but a letter) is not one.
var deepLink = regexp.MustCompile(`blanketfish\.github\.io/port49/([a-z][a-z0-9_-]*)`)

func TestEveryDeepLinkToTheSiteNamesAVersion(t *testing.T) {
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("no git: %v", err)
	}
	checked := 0
	for _, rel := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		base := filepath.Base(rel)
		switch {
		case strings.HasPrefix(rel, "docs/superpowers/"), // plans and the roadmap are history, not shipped links
			strings.HasPrefix(rel, "tests/lab/logs/"), strings.HasPrefix(rel, "tests/lab/captures/"),
			base == "realm.json", strings.HasSuffix(base, ".env"), strings.HasSuffix(base, "-key.pem"), strings.HasSuffix(base, ".keytab"):
			continue
		}
		b, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			continue // a deleted or unreadable path is not this test's business
		}
		for _, m := range deepLink.FindAllSubmatch(b, -1) {
			checked++
			if v := string(m[1]); v != "latest" && v != "dev" {
				t.Errorf("%s links the site at /port49/%s...: a deep link is /port49/latest/%s", rel, v, v)
				break
			}
		}
	}
	if checked < 100 {
		t.Errorf("checked only %d deep links: the scan is not looking where the links are", checked)
	}
}

// The dropdown is drawn only when the built page's __config names the mike provider: Material
// leaves "version" null when the mike plugin's version_selector is false, which shipped once with
// no dropdown on the live site.
func TestTheBuiltSiteDrawsTheVersionDropdown(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(builtSiteDir(t), "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := regexp.MustCompile(`<script id="__config" type="application/json">([^<]*)</script>`).FindSubmatch(b)
	if cfg == nil {
		t.Fatal("the built index.html has no __config block")
	}
	var c struct {
		Version *struct {
			Provider string `json:"provider"`
		} `json:"version"`
	}
	if err := json.Unmarshal(cfg[1], &c); err != nil {
		t.Fatal(err)
	}
	if c.Version == nil || c.Version.Provider != "mike" {
		t.Errorf("the built page's __config version is %+v, want provider mike: Material draws no dropdown", c.Version)
	}
}

// docs.yml fills the newest release into the pages before it builds them (tests/ci/cmd/docsfill), and says which in
// PORT49_DOCS_FILLED. No page for people may then ask the reader to write the version.
func TestTheBuiltSiteNamesTheRelease(t *testing.T) {
	version := os.Getenv("PORT49_DOCS_FILLED")
	if version == "" {
		t.Skip("no release filled in: PORT49_DOCS_FILLED is empty")
	}
	site, named := builtSiteDir(t), false
	err := filepath.WalkDir(site, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return err
		}
		rel, _ := filepath.Rel(site, p)
		if strings.HasPrefix(rel, "agents") || strings.HasPrefix(rel, "reference") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "&lt;version&gt;") {
			t.Errorf("%s still says <version>", rel)
		}
		named = named || strings.Contains(string(b), "port49_"+version+"_amd64.deb")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !named {
		t.Errorf("no page names port49_%s_amd64.deb", version)
	}
}
