package ci

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The compose tests are split over two jobs: compose-smoke runs every test of tests/compose except the ones in COMPOSE_KEY_TESTS, compose-keys runs those. The
// split is the one variable in the Makefile, so no test is in neither or in both; this checks that the variable is what the two targets use, that each name
// is a test of the package, and that each job runs its target with room to spare.
func TestTheComposeTestsAreInOneJobEach(t *testing.T) {
	mk := readFile(t, filepath.Join(repoRoot, "Makefile"))
	m := regexp.MustCompile(`(?m)^COMPOSE_KEY_TESTS = (\S+)$`).FindStringSubmatch(mk)
	if m == nil {
		t.Fatal("the Makefile has no COMPOSE_KEY_TESTS = A|B line")
	}
	names := strings.Split(m[1], "|")
	if len(names) < 2 {
		t.Errorf("COMPOSE_KEY_TESTS names %d tests", len(names))
	}
	var defined []string
	files, _ := filepath.Glob(filepath.Join(repoRoot, "tests", "compose", "*_test.go"))
	fn := regexp.MustCompile(`(?m)^func (Test\w+)\(t \*testing\.T\)`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range fn.FindAllStringSubmatch(string(b), -1) {
			defined = append(defined, x[1])
		}
	}
	sort.Strings(defined)
	for _, n := range names {
		if i := sort.SearchStrings(defined, n); i >= len(defined) || defined[i] != n {
			t.Errorf("COMPOSE_KEY_TESTS names %s, which is not a test of tests/compose", n)
		}
	}
	rule := func(target string) string {
		m := regexp.MustCompile(`(?m)^` + target + `:\n(\t[^\n]*\n)+`).FindString(mk)
		if m == "" {
			t.Fatalf("the Makefile has no target %s", target)
		}
		return m
	}
	smoke, keys := rule("compose-smoke"), rule("compose-keys")
	const group = `'^($(COMPOSE_KEY_TESTS))$$'`
	if !strings.Contains(smoke, "-skip "+group) || strings.Contains(smoke, "-run ") {
		t.Errorf("compose-smoke does not skip exactly COMPOSE_KEY_TESTS:\n%s", smoke)
	}
	if !strings.Contains(keys, "-run "+group) || strings.Contains(keys, "-skip ") {
		t.Errorf("compose-keys does not run exactly COMPOSE_KEY_TESTS:\n%s", keys)
	}
	wf := readFile(t, filepath.Join(repoRoot, ".github", "workflows", "compose.yml"))
	for _, c := range []struct{ job, target, rule string }{{"compose-smoke", "make compose-smoke", smoke}, {"compose-keys", "make compose-keys", keys}} {
		i := strings.Index(wf, "name: "+c.job+"\n")
		if i < 0 {
			t.Errorf("compose.yml has no job named %s", c.job)
			continue
		}
		job := wf[i:]
		if j := strings.Index(job[1:], "\n  "); j >= 0 {
			if k := regexp.MustCompile(`\n  \w+:\n`).FindStringIndex(job); k != nil {
				job = job[:k[0]+1]
			}
		}
		if strings.Count(job, "- run: "+c.target+"\n") != 1 {
			t.Errorf("job %s does not run `%s` once", c.job, c.target)
		}
		jm := regexp.MustCompile(`timeout-minutes: (\d+)`).FindStringSubmatch(job)
		gm := regexp.MustCompile(`-timeout (\d+)m`).FindStringSubmatch(c.rule)
		if jm == nil || gm == nil {
			t.Errorf("job %s or its target has no timeout", c.job)
			continue
		}
		jobMin, _ := strconv.Atoi(jm[1])
		goMin, _ := strconv.Atoi(gm[1])
		if jobMin < goMin+10 {
			t.Errorf("job %s has %d minutes for a go test of %dm: the job must outlast it by 10 minutes, so that the test's own timeout dumps the goroutines first", c.job, jobMin, goMin)
		}
	}
}
