package ci

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// "3am" is a word of the people who build port49. A reader gets the situation instead ("When logins fail", "in an
// outage"), or the name of the page. Code comments may keep it,
// and the style guide names it.

var threeAM = regexp.MustCompile(`(?i)\b3[ -]?a\.?m\b`)

// readerFiles are the files a reader may open: the site, the guides, the examples and what port49 ships with them.
var readerFiles = regexp.MustCompile(`^(?:docs/site/|docs/[^/]+\.md$|deploy/|examples/|clients/.*\.(?:md|yml|yaml)$|README\.md$|CONTRIBUTING\.md$|RELEASING\.md$|SECURITY\.md$|mkdocs\.yml$)`)

func TestNothingAReaderSeesSays3am(t *testing.T) {
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("no git: %v", err)
	}
	files := 0
	for _, f := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if f == docsStylePage || !readerFiles.MatchString(f) || !linkFiles.MatchString(f) {
			continue
		}
		files++
		for i, l := range strings.Split(readFile(t, filepath.Join(repoRoot, filepath.FromSlash(f))), "\n") {
			if m := threeAM.FindString(l); m != "" {
				t.Errorf("%s:%d says %q: name the situation instead, such as \"in an outage\", or the page", f, i+1, m)
			}
		}
	}
	if files < 100 {
		t.Fatalf("read only %d files, so this check looks in the wrong place", files)
	}
	for _, s := range goStringLiterals(t) {
		if m := threeAM.FindString(s); m != "" {
			t.Errorf("a message of port49 says %q: %.80q", m, s)
		}
	}
	for _, s := range []string{"At 3am", "the 3 AM index", "a-cut-region-at-3am", "at 3 a.m."} {
		if !threeAM.MatchString(s) {
			t.Errorf("the check does not see %q", s)
		}
	}
	if threeAM.MatchString("13am 3amp 192.0.2.3") {
		t.Error("the check sees 3am where there is none")
	}
}
