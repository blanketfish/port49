package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

// Only platform set 1.4.0 ships. A file that names an older one in a pin, a path or a sentence describes a set
// that no release has.

var removedSetNames = []*regexp.Regexp{
	regexp.MustCompile(`platform_set: 1\.[0-3]\.0`),
	regexp.MustCompile(`platforms/1\.[0-3]\.0`),
	regexp.MustCompile(`platforms/keywords/1\.[0-3]\.0`),
	regexp.MustCompile(`[Ss]et .?1\.[0-3]\.0`),
	regexp.MustCompile(`1\.[0-3]\.0, the oldest`),
}

var removedSetDirs = []string{"cmd/", "internal/", "platforms/", "deploy/", "examples/", "tests/qual/", "README.md", "docs/site/"}

// removedSetExceptions are the files allowed to name a removed set, each with why.
var removedSetExceptions = map[string]string{
	"tests/ci/test_set_test.go":        "holds the expressions that look for them",
	"docs/site/agents/lab-register.md": "the record of what the lab measured, and on which set",
}

func TestNoFileNamesARemovedSet(t *testing.T) {
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("no git: %v", err)
	}
	checked := 0
	for _, rel := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		in := false
		for _, d := range removedSetDirs {
			in = in || strings.HasPrefix(rel, d)
		}
		if !in || removedSetExceptions[rel] != "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil { // deleted in the working tree
			continue
		}
		checked++
		for i, line := range strings.Split(string(b), "\n") {
			for _, re := range removedSetNames {
				if re.MatchString(line) {
					t.Errorf("%s:%d names a platform set that no release has (only 1.4.0 ships): %s", rel, i+1, strings.TrimSpace(line))
					break
				}
			}
		}
	}
	if checked < 200 {
		t.Fatalf("read %d files: too few", checked)
	}
}

// A new platform set is named in the release notes, with its line from `port49 platform list`, and a released set is
// never changed or removed (decision 80).
func TestReleasingSaysToNameANewPlatformSet(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "RELEASING.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(raw)), " ")
	for _, want := range []string{"port49 platform list", "never changed or removed", "Move to a newer platform set"} {
		if !strings.Contains(text, want) {
			t.Errorf("RELEASING.md does not say %q in the steps for each release", want)
		}
	}
}
