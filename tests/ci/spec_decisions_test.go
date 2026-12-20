package ci

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestNoDecisionNumberIsGivenTwice: two branches that each add "the next" decision number meet at the merge, and the
// spec then has two decision 64s that every "decision 64" in the code could mean. Each heading in §13 must be new.
func TestNoDecisionNumberIsGivenTwice(t *testing.T) {
	b, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	heading := regexp.MustCompile(`^\*\*([0-9]+)\. `)
	in := false
	seen := map[string]int{}
	for i, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "## ") {
			in = strings.HasPrefix(line, "## 13. Decisions")
			continue
		}
		if !in {
			continue
		}
		if m := heading.FindStringSubmatch(line); m != nil {
			if first, dup := seen[m[1]]; dup {
				t.Errorf("%s:%d: decision %s is numbered twice (first at line %d); one of the two needs a number no branch uses", specPath, i+1, m[1], first)
			}
			seen[m[1]] = i + 1
		}
	}
	if len(seen) < 60 {
		t.Errorf("found %d decision headings, want at least 60: the heading format changed", len(seen))
	}
}
