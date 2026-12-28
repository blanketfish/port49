package ci

import (
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

// A reader copies a policy example. A scope that matches on a field their inventory doesn't fill holds no device, so the examples
// use the fields every inventory has, or say in a comment on the line where the field comes from.

var (
	matchLine = regexp.MustCompile(`\bmatch: *\{((?:[^{}#]|\{[^{}]*\})*)\}`)
	matchKey  = regexp.MustCompile(`(?:^|[{,]) *([a-z_]+):`)
	// everyInventory is what a device file, NetBox and Nautobot all fill, and cidr of key_groups.
	everyInventory = []string{"name", "platform", "site", "location", "role", "cidr"}
)

func matchFindings(at, body string) []string {
	var out []string
	for i, line := range strings.Split(body, "\n") {
		m := matchLine.FindStringSubmatch(line)
		if m == nil || strings.Contains(line, "#") {
			continue
		}
		for _, k := range matchKey.FindAllStringSubmatch("{"+strings.TrimSpace(m[1]), -1) {
			if op := []string{"lt", "le", "gt", "ge", "not", "all_of", "any_of"}; !slices.Contains(everyInventory, k[1]) && !slices.Contains(op, k[1]) {
				out = append(out, fmt.Sprintf("%s, line %d of the block: matches on %s, which many inventories don't have. Use %s, or say in a comment on the line where it comes from",
					at, i+1, k[1], strings.Join(everyInventory, ", ")))
			}
		}
	}
	return out
}

func TestPolicyExamplesMatchWhatEveryInventoryHas(t *testing.T) {
	seen := 0
	for page, text := range guidePages(t) {
		if strings.HasPrefix(page, "docs/site/agents/") || strings.HasPrefix(page, "docs/site/reference/") {
			continue
		}
		for _, b := range docblocks.Blocks(text) {
			seen += strings.Count(b.Body, "match:")
			for _, f := range matchFindings(fmt.Sprintf("%s:%d", page, b.Line), b.Body) {
				t.Error(f)
			}
		}
	}
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z", "deploy", "examples").Output()
	if err != nil {
		t.Skipf("no git: %v", err)
	}
	for _, f := range strings.Split(string(out), "\x00") {
		if strings.HasSuffix(f, "policy.yaml") {
			for _, x := range matchFindings(f, readFile(t, repoRoot+"/"+f)) {
				t.Error(x)
			}
		}
	}
	if seen < 10 {
		t.Fatalf("saw only %d matches", seen)
	}
}

func TestThePolicyMatchCheckFindsAFieldFewInventoriesHave(t *testing.T) {
	if got := matchFindings("p.md", "  - {name: a, match: {tenant: x, site: [a, b]}}\n    match: {rack: 7}\n"); len(got) != 2 {
		t.Errorf("%q, want two", got)
	}
	if got := matchFindings("p.md", "match: {}\nmatch: {platform: arista_eos}\nmatch: {rack: 7}   # a custom field\n"); len(got) != 0 {
		t.Errorf("%q, want none", got)
	}
}
