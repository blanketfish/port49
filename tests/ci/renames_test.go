package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The test table of renamed names (internal/renames/renamestest) puts made-up names in the table for one test. It must never reach a
// program, or an old name that no release has would be explained to a person.

func TestNoProgramHasTheTestRenames(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "./cmd/...")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps ./cmd/...: %v", err)
	}
	for _, l := range strings.Fields(string(out)) {
		if strings.HasSuffix(l, "renames/renamestest") {
			t.Errorf("a program links %s: the test table of renamed names must stay out of every program. Remove the import of renamestest from the non-test file that has it", l)
		}
	}
}

func TestOnlyRenamestestReplacesTheTable(t *testing.T) {
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z", "--", "*.go").Output()
	if err != nil {
		t.Skipf("no git: %v", err)
	}
	needle := "SetEntriesFor" + "Test("
	allowed := map[string]bool{
		"internal/renames/testset.go":                 true,
		"internal/renames/renamestest/renamestest.go": true,
		"internal/renames/renames_test.go":            true,
	}
	for _, rel := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		b, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			continue
		}
		if strings.Contains(string(b), needle) && !allowed[rel] {
			t.Errorf("%s replaces the table of renamed names: use renamestest.Install, which a test calls and a program cannot", rel)
		}
	}
}
