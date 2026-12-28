package kind

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/tests/kind/kindtest"
)

// The cell's commands are the page's, so a page that loses one fails here, without a cluster.
func TestTheKeyRotationPageHasTheCellsCommands(t *testing.T) {
	page, err := os.ReadFile(filepath.Join(kindtest.Root(), "docs", "site", "operate", "keys", "encryption-key.md"))
	if err != nil {
		t.Fatal(err)
	}
	blocks := pageBlocks(helmTabs(string(page)))
	const eso = "apply -f deploy/helm/port49/examples/external-secret-install.yaml\n"
	order := []string{"helm get values t ", "port49d key sealing --id e2 ", "vault kv put -mount=secret -cas=0 port49/encryption/e2 ", eso,
		"create secret generic port49-encryption", "helm upgrade t ", "helm upgrade t ", "helm upgrade t ",
		"get configmap t-port49d t-broker ", eso, `"op": "remove"`}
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
	// each upgrade comes after its edit of values.yaml
	for step, want := range map[string]string{
		"# step 1": "{existingSecret: port49-encryption, id: c1, key: encryption.key, previous: {id: e2, key: encryption-e2}}",
		"# step 2": "{existingSecret: port49-encryption, id: e2, key: encryption-e2, previous: {id: c1, key: encryption.key}}",
		"# step 3": "{existingSecret: port49-encryption, id: e2, key: encryption-e2}",
	} {
		got, err := oneStep(valuesSteps(helmTabs(string(page))), step, "helm upgrade t ")
		if err != nil || !strings.HasPrefix(got.Values, "encryption: "+want+" ") {
			t.Errorf("%s: %v, values %q, want encryption: %s", step, err, got.Values, want)
		}
	}
	// the cell eso_sealing_key adds the page's entry below the example file's entry for encryption.key, and takes that one out in step 3
	var entry string
	for _, b := range docblocks.Lang(helmTabs(string(page)), "yaml") {
		if strings.Contains(b.Body, "secretKey: encryption-e2") {
			entry = b.Body
		}
	}
	if !strings.Contains(entry, "remoteRef: {key: port49/encryption/e2, property: value, decodingStrategy: Base64}") {
		t.Errorf("the page has no yaml block with the entry encryption-e2, got %q", entry)
	}
	example, err := os.ReadFile(filepath.Join(kindtest.Root(), "deploy", "helm", "port49", "examples", "external-secret-install.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(example), "    - secretKey: encryption.key\n      remoteRef: {key: port49/encryption/c1, property: value, decodingStrategy: Base64}\n") {
		t.Error("external-secret-install.yaml has no entry for encryption.key that the page's entry goes below")
	}
}
