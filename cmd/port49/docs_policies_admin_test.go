package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

// isWholePolicy is the rule for a block that is a whole policy: it holds the five top-level parts that port49d needs to
// start on it, subjects, scopes, roles, grants and keys. A block with fewer is a part of one, and is not judged.
var wholePolicyKeys = regexp.MustCompile(`(?m)^(subjects|scopes|roles|grants|keys):`)

func isWholePolicy(body string) bool {
	seen := map[string]bool{}
	for _, m := range wholePolicyKeys.FindAllStringSubmatch(body, -1) {
		seen[m[1]] = true
	}
	return len(seen) == 5
}

// No page of docs/site shows a whole policy that fails `port49 policy test` for want of an admin (spec §12; decision 86): a
// reader copies it, and the first thing the page tells them to run must pass.
func TestNoPageShowsAWholePolicyWithNoAdmin(t *testing.T) {
	root := filepath.Join("..", "..", "docs", "site")
	dir := t.TempDir()
	inv := writeExample(t, dir, "inventory.yaml", examplesInventory)
	whole := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".md") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, b := range docblocks.Lang(string(raw), "yaml") {
			if !isWholePolicy(b.Body) {
				continue
			}
			whole++
			pol := writeExample(t, dir, "policy.yaml", b.Body)
			var out, errOut bytes.Buffer
			policyTest([]string{"--policy", pol, "--inventory", inv}, &out, &errOut)
			rel, _ := filepath.Rel(root, path)
			if !strings.Contains(out.String(), "platform_set:") {
				t.Errorf("%s, block %d: the policy does not load for this check: %s", rel, i+1, errOut.String()+out.String())
			}
			if strings.Contains(out.String(), "report: no_admin:") {
				t.Errorf("%s, block %d: a whole policy with nobody who holds revoke_others; give one person api: [revoke_others]", rel, i+1)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if whole < 5 {
		t.Errorf("found %d whole policies on the pages: the rule has stopped matching", whole)
	}
}
