package kind

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

// The cell changeSource runs these blocks of the pages' Helm tabs, each found by its text.
func TestTheChangeSourcePageHasTheCellsBlocks(t *testing.T) {
	root := filepath.Join("..", "..", "docs", "site")
	tab := func(p string) string {
		text, ok := docblocks.Tabs(readFile(t, filepath.Join(root, filepath.FromSlash(p))), "Helm")
		if !ok {
			t.Fatalf("%s has no Helm tab", p)
		}
		return text
	}
	cs := pageBlocks(tab("operate/devices/change-source.md"))
	if blocksWith(cs, "helm template") != 1 || blocksWith(cs, "helm upgrade") != 1 {
		t.Errorf("change-source.md's Helm tabs have %d blocks with `helm template` and %d with `helm upgrade`, want one each", blocksWith(cs, "helm template"), blocksWith(cs, "helm upgrade"))
	}
	// Without the smoke's release name the block makes a ConfigMap that no pod reads.
	if blocksWith(cs, "helm template t ") != 1 || blocksWith(cs, "helm upgrade t ") != 1 {
		t.Error("the page's helm commands don't get the smoke's release name")
	}
	if _, err := oneStep(valuesSteps(tab("operate/devices/change-source.md")), "netbox_new", "helm upgrade"); err != nil {
		t.Error(err)
	}
	// what-the-sync-reads.md tries a change with the same two blocks, so the cell runs them for both pages.
	try := pageBlocks(tab("install/devices/what-the-sync-reads.md"))
	for _, want := range []string{"helm template t ", "port49-inventory sync --dry-run"} {
		from := cs
		if !strings.HasPrefix(want, "helm") {
			from = pageBlocks(tab("operate/devices/start-a-sync.md"))
		}
		if a, b := blockWith(from, want), blockWith(try, want); a == "" || a != b {
			t.Errorf("what-the-sync-reads.md tries a change with\n%s\nand the cell runs\n%s", b, a)
		}
	}
	ss := pageBlocks(tab("operate/devices/start-a-sync.md"))
	n := 0
	for _, b := range ss {
		if strings.Contains(b, "port49-inventory sync") && !strings.Contains(b, "--dry-run") && !strings.Contains(b, "--approve") && !strings.Contains(b, "webhook") {
			n++
		}
	}
	if n != 1 || blocksWith(ss, "port49-inventory sync --dry-run") != 1 {
		t.Errorf("the sync pages' Helm tabs have %d plain sync blocks and %d dry-run blocks, want one each", n, blocksWith(ss, "port49-inventory sync --dry-run"))
	}
	// Steps 1 to 3 restart nothing: the service takes the Secret and the file by itself, and step 4's helm upgrade is the restart.
	if n := blocksWith(cs, "rollout restart"); n != 0 {
		t.Errorf("change-source.md's Helm tabs have %d blocks with `rollout restart`: the move is meant to restart the service only at step 4", n)
	}
	if blocksWith(cs, "--from-file=new-token=") != 1 || blocksWith(cs, "--from-file=new-ca.pem=") != 1 {
		t.Error("change-source.md's Helm tabs have no one block that makes the Secret with the new-token and new-ca.pem files")
	}
	if got := blocksWith(cs, "apply --server-side --force-conflicts --field-manager=helm"); got != 1 {
		t.Errorf("change-source.md's Helm tabs have %d blocks that apply the ConfigMap server-side as the manager helm, want 1", got)
	}
}

// blockWith is the one block with want in it, or "".
func blockWith(blocks []string, want string) string {
	found := ""
	for _, b := range blocks {
		if strings.Contains(b, want) {
			if found != "" {
				return ""
			}
			found = b
		}
	}
	return strings.TrimSpace(found)
}
