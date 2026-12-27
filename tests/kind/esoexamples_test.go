package kind

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func shipped(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "helm", "port49", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The smoke runs the shipped files as they are: each parses, and together they make the eight Secrets.
func TestTheShippedExamplesParseForTheSmoke(t *testing.T) {
	got := map[string]bool{}
	for _, f := range []string{"external-secret.yaml", "external-secret-install.yaml", "external-secret-inventory.yaml"} {
		ex, err := ParseESOExample(f, shipped(t, f))
		if err != nil {
			t.Fatal(err)
		}
		if len(ex.ExternalSecrets) == 0 || strings.Contains(string(ex.ExternalSecrets[0]), `"namespace"`) {
			t.Errorf("%s: %d ExternalSecrets, the first %s", f, len(ex.ExternalSecrets), ex.ExternalSecrets[0])
		}
		for _, e := range ex.Entries {
			got[e.Secret] = true
		}
	}
	for _, s := range []string{"port49-device-keys", "port49-encryption", "port49-etcd-ca", "port49-etcd-port49d", "port49-etcd-broker", "port49-broker-tls", "port49-inventory", "port49-inventory-tls"} {
		if !got[s] {
			t.Errorf("no shipped example makes %s", s)
		}
	}
}

func TestTheSmokeRefusesAnExampleItCannotRunAsShipped(t *testing.T) {
	for name, doc := range map[string]string{
		"another store":     "kind: ExternalSecret\nmetadata: {name: x}\nspec:\n  secretStoreRef: {name: other, kind: SecretStore}\n  data: [{secretKey: k, remoteRef: {key: r}}]\n",
		"a cluster store":   "kind: ExternalSecret\nmetadata: {name: x}\nspec:\n  secretStoreRef: {name: port49-vault, kind: ClusterSecretStore}\n  data: [{secretKey: k, remoteRef: {key: r}}]\n",
		"a namespace":       "kind: ExternalSecret\nmetadata: {name: x, namespace: other}\nspec:\n  secretStoreRef: {name: port49-vault, kind: SecretStore}\n  data: [{secretKey: k, remoteRef: {key: r}}]\n",
		"no remote key":     "kind: ExternalSecret\nmetadata: {name: x}\nspec:\n  secretStoreRef: {name: port49-vault, kind: SecretStore}\n  data: [{secretKey: k, remoteRef: {}}]\n",
		"no data":           "kind: ExternalSecret\nmetadata: {name: x}\nspec:\n  secretStoreRef: {name: port49-vault, kind: SecretStore}\n",
		"no ExternalSecret": "kind: SecretStore\nmetadata: {name: port49-vault}\n",
	} {
		if _, err := ParseESOExample("f", []byte(doc)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestThePlanNamesEachMismatchBetweenTheExamplesAndTheStack(t *testing.T) {
	entries := []ESOEntry{{"s1", "a", "r/a"}, {"s1", "b", "r/b"}, {"s2", "c", "r/c"}}
	have := map[string]map[string]string{"s1": {"a": "/f/a", "b": "/f/b"}, "s2": {"c": "/f/c"}}
	store, keys, err := ESOPlan(entries, have, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(store, map[string]string{"r/a": "/f/a", "r/b": "/f/b", "r/c": "/f/c"}) || !reflect.DeepEqual(keys["s1"], []string{"a", "b"}) {
		t.Errorf("store %v keys %v", store, keys)
	}
	// a key the example makes and the stack has no file for, unless it is made up
	more := append(append([]ESOEntry(nil), entries...), ESOEntry{"s2", "extra", "r/x"})
	if _, _, err := ESOPlan(more, have, nil); err == nil || !strings.Contains(err.Error(), "extra") {
		t.Errorf("an unknown key: %v", err)
	}
	if store, _, err := ESOPlan(more, have, func(s, k string) bool { return k == "extra" }); err != nil || store["r/x"] != "" {
		t.Errorf("a made-up key: %v %v", store, err)
	}
	// a Secret the install reads that no example makes
	have["s3"] = map[string]string{"z": "/f/z"}
	if _, _, err := ESOPlan(entries, have, nil); err == nil || !strings.Contains(err.Error(), "s3") {
		t.Errorf("a Secret no example makes: %v", err)
	}
	// one remote key, two files
	delete(have, "s3")
	clash := append(append([]ESOEntry(nil), entries...), ESOEntry{"s2", "d", "r/a"})
	have["s2"]["d"] = "/f/d"
	if _, _, err := ESOPlan(clash, have, nil); err == nil || !strings.Contains(err.Error(), "r/a") {
		t.Errorf("a clash: %v", err)
	}
}

// The group eso is the one cluster whose Secrets the examples make, and no other group's cells may run there, nor its cells
// anywhere else: the run of every cell on one cluster leaves them out.
func TestTheEsoGroupHoldsOnlyCellsForTheExampleCluster(t *testing.T) {
	cells := exampleCells()
	if len(cells) < 2 {
		t.Fatalf("the group %s has cells %v, want the login and the inventory service", esoGroup, cells)
	}
	for c := range cells {
		if !strings.HasPrefix(c, "eso_") {
			t.Errorf("cell %s is in the group %s but is not named eso_*", c, esoGroup)
		}
	}
	for _, g := range SmokeGroups {
		for _, c := range g.Cells {
			if g.Name != esoGroup && strings.HasPrefix(c, "eso_") {
				t.Errorf("cell %s is in group %s, which has no example-made Secrets", c, g.Name)
			}
		}
	}
	src := smokeSource(t)
	if !strings.Contains(src, `SecretsFromExamples: os.Getenv("KIND_GROUP") == esoGroup`) {
		t.Error("TestKindSmoke does not make the group eso's cluster from the examples")
	}
}
