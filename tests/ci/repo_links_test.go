package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// githubRepoLink matches a link to a file or folder of this repository on GitHub.
var githubRepoLink = regexp.MustCompile(`github\.com/blanketfish/port49/(?:blob|tree)/main/([A-Za-z0-9_./-]+)`)

// deadRepoLinkPaths returns the paths that text links to on GitHub and that exist() says are not in the tree.
func deadRepoLinkPaths(text string, exist func(string) bool) []string {
	var dead []string
	for _, m := range githubRepoLink.FindAllStringSubmatch(text, -1) {
		p := strings.TrimRight(m[1], ".")
		if !exist(p) {
			dead = append(dead, p)
		}
	}
	return dead
}

func TestTheRepoLinkFinderFindsADeadPath(t *testing.T) {
	text := "see [a](https://github.com/blanketfish/" + "port49/blob/main/tests/lab/results/L4-nope.md) and " +
		"[b](https://github.com/blanketfish/" + "port49/tree/main/deploy)."
	exist := func(p string) bool { return p == "deploy" }
	got := deadRepoLinkPaths(text, exist)
	if len(got) != 1 || got[0] != "tests/lab/results/L4-nope.md" {
		t.Fatalf("dead = %v, want the one missing note", got)
	}
}

func TestEveryLinkToTheRepoOnGitHubNamesAPathInTheTree(t *testing.T) {
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("no git: %v", err)
	}
	exist := func(p string) bool {
		_, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(p)))
		return err == nil
	}
	checked := 0
	for _, rel := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		base := filepath.Base(rel)
		switch {
		case strings.HasPrefix(rel, "docs/design/"), strings.HasPrefix(rel, "docs/superpowers/"),
			strings.HasPrefix(rel, "tests/lab/results/"), strings.HasPrefix(rel, "tests/ci/testdata/"),
			strings.HasPrefix(rel, "tests/lab/logs/"), strings.HasPrefix(rel, "tests/lab/captures/"),
			base == "realm.json", strings.HasSuffix(base, ".env"), strings.HasSuffix(base, "-key.pem"), strings.HasSuffix(base, ".keytab"):
			continue
		}
		b, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil || strings.IndexByte(string(b), 0) >= 0 {
			continue
		}
		checked++
		for _, p := range deadRepoLinkPaths(string(b), exist) {
			t.Errorf("%s: a link to github.com/blanketfish/port49/.../main/%s names a path that is not in the tree", rel, p)
		}
	}
	if checked == 0 {
		t.Fatal("no file was checked")
	}
}
