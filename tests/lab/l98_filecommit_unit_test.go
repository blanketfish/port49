package lab

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestL98FileCommitIsTheLastOneThatChangedTheFileItself: a note names the commit of the file it pasted, not the last commit
// that touched anything in the folder (the EOS note once named 90b81798 for a file that last changed in 3cbaa32f).
func TestL98FileCommitIsTheLastOneThatChangedTheFileItself(t *testing.T) {
	root := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		c := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	git("init", "-q")
	dir := filepath.Join(root, "deploy", "device-aaa")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.cfg", "one\n")
	git("add", "-A")
	git("commit", "-q", "-m", "a")
	first := l98FileCommit(root, "a")
	write("b.cfg", "two\n")
	git("add", "-A")
	git("commit", "-q", "-m", "b")
	if got := l98FileCommit(root, "a"); got != first || got == "" {
		t.Errorf("a.cfg did not change in the second commit: want %q, got %q", first, got)
	}
	if got := l98FileCommit(root, "b"); got == "" || got == first {
		t.Errorf("b.cfg changed in the second commit: got %q, first was %q", got, first)
	}
	if got := l98FileCommit(root, "missing"); got != "" {
		t.Errorf("a file that has no history has no commit to name, got %q", got)
	}
}
