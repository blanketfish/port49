package ci

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// conflictMarkerLines returns the 1-based numbers of the lines that a git merge conflict leaves behind:
// a line that begins with seven < or seven > and a space. A bare "=======" is not one, because
// Markdown and RST use it.
func conflictMarkerLines(b []byte) []int {
	var n []int
	for i, l := range bytes.Split(b, []byte("\n")) {
		if bytes.HasPrefix(l, []byte("<<<<<<< ")) || bytes.HasPrefix(l, []byte(">>>>>>> ")) {
			n = append(n, i+1)
		}
	}
	return n
}

func TestTheMarkerFinderFindsAConflict(t *testing.T) {
	conflict := "a\n<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> docs/other\nb\n"
	if got := conflictMarkerLines([]byte(conflict)); len(got) != 2 || got[0] != 2 || got[1] != 6 {
		t.Fatalf("lines = %v, want [2 6]", got)
	}
	if got := conflictMarkerLines([]byte("Title\n=======\n  <<<<<<< indented\n")); len(got) != 0 {
		t.Fatalf("a heading underline or an indented line is no conflict, got %v", got)
	}
}

func TestNoTrackedFileHoldsAMergeConflictMarker(t *testing.T) {
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("no git: %v", err)
	}
	checked := 0
	for _, rel := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		base := filepath.Base(rel)
		switch {
		case strings.HasPrefix(rel, "docs/design/"), strings.HasPrefix(rel, "docs/superpowers/"),
			strings.HasPrefix(rel, "tests/lab/"),
			base == "realm.json", strings.HasSuffix(base, ".env"), strings.HasSuffix(base, "-key.pem"), strings.HasSuffix(base, ".keytab"):
			continue
		}
		b, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil || bytes.IndexByte(b, 0) >= 0 { // a deleted or binary file
			continue
		}
		checked++
		for _, n := range conflictMarkerLines(b) {
			t.Errorf("%s:%d: a merge conflict marker is left in the file", rel, n)
		}
	}
	if checked == 0 {
		t.Fatal("no file was checked")
	}
}
