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
	if _, err := oneStep(valuesSteps(tab("operate/devices/change-source.md")), "netbox_new", "helm upgrade"); err != nil {
		t.Error(err)
	}
	ss := pageBlocks(tab("operate/devices/start-a-sync.md") + tab("operate/devices/held-changes.md"))
	n := 0
	for _, b := range ss {
		if strings.Contains(b, "port49-inventory sync") && !strings.Contains(b, "--dry-run") && !strings.Contains(b, "--approve") && !strings.Contains(b, "webhook") {
			n++
		}
	}
	if n != 1 || blocksWith(ss, "port49-inventory sync --dry-run") != 1 {
		t.Errorf("the sync pages' Helm tabs have %d plain sync blocks and %d dry-run blocks, want one each", n, blocksWith(ss, "port49-inventory sync --dry-run"))
	}
	keyPage := pageBlocks(readFile(t, filepath.Join(root, "troubleshoot", "inventory-key.md")))
	n = 0
	for _, b := range keyPage {
		if strings.Contains(b, `--from-file=signing.key="$HOME/port49-inventory/signing/signing.key"`) && strings.Contains(b, "--server-side") && strings.Contains(b, "rollout restart") {
			n++
		}
	}
	if n != 1 {
		t.Error("inventory-key.md has no block that makes the Secret from the signing key's file, which the cell adds the two files to")
	}
}
