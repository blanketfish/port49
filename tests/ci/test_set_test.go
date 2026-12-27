package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The test-only platform set (internal/platform/platformtest) moves a policy between sets in tests. It must never
// reach a program, or a policy could name a set that no release has.

func TestNoProgramHasTheTestSet(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "./cmd/...")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps ./cmd/...: %v", err)
	}
	lines := strings.Fields(string(out))
	if len(lines) < 50 {
		t.Fatalf("go list gave %d packages: too few to be the programs' dependencies", len(lines))
	}
	for _, l := range lines {
		if strings.HasSuffix(l, "platform/platformtest") {
			t.Errorf("a program links %s: the test-only platform set must stay out of every program. Remove the import of platformtest from the non-test file that has it", l)
		}
	}
}

func TestOnlyPlatformtestAddsASet(t *testing.T) {
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z", "--", "*.go").Output()
	if err != nil {
		t.Skipf("no git: %v", err)
	}
	needle := "AddTest" + "Set("
	allowed := map[string]bool{
		"internal/platform/testset.go":                   true,
		"internal/platform/platformtest/platformtest.go": true,
	}
	checked := 0
	for _, rel := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		b, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil { // deleted in the working tree
			continue
		}
		checked++
		if strings.Contains(string(b), needle) && !allowed[rel] {
			t.Errorf("%s calls the function that adds a test-only platform set: only %s and %s may. Use platformtest.Install instead",
				rel, "internal/platform/testset.go", "internal/platform/platformtest/platformtest.go")
		}
	}
	if checked < 100 {
		t.Fatalf("read %d Go files: too few", checked)
	}
}
