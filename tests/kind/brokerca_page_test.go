package kind

import (
	"path/filepath"
	"strings"
	"testing"
)

// The cell broker_another_ca runs these blocks of "From another CA", by their text, with the smoke's release name: the patch block, the values.yaml edit with
// its helm upgrade (and the rollout status that ends the block), and the install's command for the Secret, which is made again at step 3.
func TestTheBrokerAnotherCACellFindsItsBlocks(t *testing.T) {
	root := filepath.Join("..", "..")
	page := readFile(t, filepath.Join(root, "docs", "site", "operate", "keys", "broker-certificate.md"))
	another := page[strings.Index(page, "## From another CA"):strings.Index(page, "## After a leak")]
	blocks := pageBlocks(nestedHelm(t, another))
	if n := blocksWith(blocks, "patch secret port49-broker-tls"); n != 1 {
		t.Errorf("the Helm tab has %d blocks with the patch of port49-broker-tls, want 1", n)
	}
	steps := valuesSteps(nestedHelm(t, another))
	step, err := oneStep(steps, "tls_ca_bundle_file", "helm upgrade")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"helm upgrade t deploy/helm/port49 -n port49", "rollout status statefulset/t-broker"} {
		if !strings.Contains(step.Commands, w) {
			t.Errorf("the upgrade's commands lack %q for the smoke's release: %q", w, step.Commands)
		}
	}
	if !strings.Contains(step.Values, "tls_ca_bundle_file: /etc/port49/broker/broker-ca-bundle.pem") {
		t.Error("the values edit no longer names the bundle's file")
	}
	values := map[string]any{}
	if err := applyValues(values, step.Values); err != nil {
		t.Fatal(err)
	}
	if _, ok := nested(values, "config", "broker", "broker"); !ok {
		t.Error("the values edit is no longer under config.broker.broker, where the cell takes the setting out")
	}
	if brokerTLSCommand(t, readFile(t, filepath.Join(root, "deploy", "helm", "port49", "README.md"))) == "" {
		t.Error("the install has no command for port49-broker-tls")
	}
}
