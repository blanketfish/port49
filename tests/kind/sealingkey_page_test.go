package kind

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/tests/kind/kindtest"
)

// The cell's commands are the page's, so a page that loses one fails here, without a cluster.
func TestTheKeyRotationPageHasTheCellsCommands(t *testing.T) {
	page, err := os.ReadFile(filepath.Join(kindtest.Root(), "docs", "site", "operate", "keys", "encryption-key.md"))
	if err != nil {
		t.Fatal(err)
	}
	blocks := pageBlocks(helmTab(string(page), sealingKeyHeading))
	order := []string{"helm get values t ", "port49d key sealing", "create secret generic port49-encryption", "encryption.previous.id=e2",
		"encryption.id=e2", "encryption.previous.id= ", "get configmap t-port49d t-broker ", `"op": "remove"`}
	if len(blocks) != len(order) {
		t.Fatalf("the tab has %d blocks of commands, want %d:\n%s", len(blocks), len(order), strings.Join(blocks, "\n--\n"))
	}
	for i, text := range order {
		if !strings.Contains(blocks[i], text) {
			t.Errorf("block %d lacks %q:\n%s", i+1, text, blocks[i])
		}
		if strings.Contains(blocks[i], "helm upgrade") && (!strings.Contains(blocks[i], "helm upgrade t ") ||
			!strings.Contains(blocks[i], "rollout status statefulset/t-port49d\n") || !strings.HasSuffix(blocks[i], "rollout status statefulset/t-broker\n")) {
			t.Errorf("block %d upgrades and doesn't wait for both rollouts:\n%s", i+1, blocks[i])
		}
	}
}
