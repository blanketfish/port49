package kind

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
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

// The smoke runs the shipped files as they are: each parses, and together they make the nine Secrets.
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
	for _, s := range []string{"port49-device-keys", "port49-encryption", "port49-etcd-ca", "port49-etcd-port49d", "port49-etcd-broker", "port49-broker-tls", "port49-issuing-ca", "port49-inventory", "port49-inventory-tls"} {
		if !got[s] {
			t.Errorf("no shipped example makes %s", s)
		}
	}
}

func TestTheSmokeRefusesAnExampleItCannotRunAsShipped(t *testing.T) {
	for name, doc := range map[string]string{
		"an extract with a rewrite": "kind: ExternalSecret\nmetadata: {name: x}\nspec:\n  secretStoreRef: {name: port49-vault, kind: SecretStore}\n  dataFrom: [{extract: {key: r, rewrite: [{regexp: {source: a, target: b}}]}}]\n",
		"another store":             "kind: ExternalSecret\nmetadata: {name: x}\nspec:\n  secretStoreRef: {name: other, kind: SecretStore}\n  data: [{secretKey: k, remoteRef: {key: r, property: value}}]\n",
		"a cluster store":           "kind: ExternalSecret\nmetadata: {name: x}\nspec:\n  secretStoreRef: {name: port49-vault, kind: ClusterSecretStore}\n  data: [{secretKey: k, remoteRef: {key: r, property: value}}]\n",
		"a namespace":               "kind: ExternalSecret\nmetadata: {name: x, namespace: other}\nspec:\n  secretStoreRef: {name: port49-vault, kind: SecretStore}\n  data: [{secretKey: k, remoteRef: {key: r, property: value}}]\n",
		"no remote key":             "kind: ExternalSecret\nmetadata: {name: x}\nspec:\n  secretStoreRef: {name: port49-vault, kind: SecretStore}\n  data: [{secretKey: k, remoteRef: {}}]\n",
		"no data":                   "kind: ExternalSecret\nmetadata: {name: x}\nspec:\n  secretStoreRef: {name: port49-vault, kind: SecretStore}\n",
		"no ExternalSecret":         "kind: SecretStore\nmetadata: {name: port49-vault}\n",
	} {
		if _, err := ParseESOExample("f", []byte(doc)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestThePlanNamesEachMismatchBetweenTheExamplesAndTheStack(t *testing.T) {
	entries := []ESOEntry{{"s1", "a", "r/a", "value", false}, {"s1", "b", "r/b", "value", true}, {"s2", "c", "r/c", "tls_crt", false}, {"s2", "d", "r/c", "tls_key", false}}
	have := map[string]map[string]string{"s1": {"a": "/f/a", "b": "/f/b"}, "s2": {"c": "/f/c", "d": "/f/d"}}
	store, keys, err := ESOPlan(entries, have, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]ESOValue{"r/a": {"value": {"/f/a", false}}, "r/b": {"value": {"/f/b", true}}, "r/c": {"tls_crt": {"/f/c", false}, "tls_key": {"/f/d", false}}}
	if !reflect.DeepEqual(store, want) || !reflect.DeepEqual(keys["s1"], []string{"a", "b"}) {
		t.Errorf("store %v keys %v", store, keys)
	}
	// a key the example makes and the stack has no file for, unless it is made up
	more := append(append([]ESOEntry(nil), entries...), ESOEntry{"s2", "extra", "r/x", "value", false})
	if _, _, err := ESOPlan(more, have, nil); err == nil || !strings.Contains(err.Error(), "extra") {
		t.Errorf("an unknown key: %v", err)
	}
	if store, _, err := ESOPlan(more, have, func(s, k string) bool { return k == "extra" }); err != nil || store["r/x"]["value"].Path != "" {
		t.Errorf("a made-up key: %v %v", store, err)
	}
	// every field of one Vault secret is a file of the Secret
	all := append(append([]ESOEntry(nil), entries...), ESOEntry{"s4", esoAll, "r/ca", esoAll, false})
	have["s4"] = map[string]string{"x.pem": "/f/x", "x.key": "/f/y"}
	store, keys, err = ESOPlan(all, have, nil)
	if err != nil || !reflect.DeepEqual(store["r/ca"], map[string]ESOValue{"x.pem": {"/f/x", false}, "x.key": {"/f/y", false}}) || !reflect.DeepEqual(keys["s4"], []string{"x.key", "x.pem"}) {
		t.Errorf("an extract: %v %v %v", store["r/ca"], keys["s4"], err)
	}
	delete(have, "s4")
	// a Secret the install reads that no example makes
	have["s3"] = map[string]string{"z": "/f/z"}
	if _, _, err := ESOPlan(entries, have, nil); err == nil || !strings.Contains(err.Error(), "s3") {
		t.Errorf("a Secret no example makes: %v", err)
	}
	// one field, two files
	delete(have, "s3")
	clash := append(append([]ESOEntry(nil), entries...), ESOEntry{"s2", "e", "r/a", "value", false})
	have["s2"]["e"] = "/f/e"
	if _, _, err := ESOPlan(clash, have, nil); err == nil || !strings.Contains(err.Error(), "r/a") {
		t.Errorf("a clash: %v", err)
	}
}

// The encryption key goes through the store as base64 and is decoded by its entry; the parser says so, and refuses a decoding it does not know.
func TestTheEncryptionEntryIsReadAsBase64(t *testing.T) {
	ex, err := ParseESOExample("external-secret-install.yaml", shipped(t, "external-secret-install.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ex.Entries {
		if (e.Key == "encryption.key") != e.Base64 {
			t.Errorf("%s %s: Base64 is %v", e.Secret, e.Key, e.Base64)
		}
	}
	bad := "kind: ExternalSecret\nmetadata: {name: x}\nspec:\n  secretStoreRef: {name: port49-vault, kind: SecretStore}\n  data: [{secretKey: k, remoteRef: {key: r, property: value, decodingStrategy: Auto}}]\n"
	if _, err := ParseESOExample("f", []byte(bad)); err == nil {
		t.Error("an unknown decoding was accepted")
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

// The OnChange cell is only a test of OnChange if the encryption ExternalSecret has a short interval too: without it the default hour passes for
// any policy. The text of the cell must cut it, and wait for that edit to sync.
func TestTheOnChangeCellCutsTheEncryptionIntervalToo(t *testing.T) {
	b, err := os.ReadFile("eso_test.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, want := range []string{`[]string{ca, enc} {`, `"refreshInterval":"10s"`, "syncedResourceVersion"} {
		if !strings.Contains(src, want) {
			t.Errorf("eso_test.go no longer has %q: the cell would pass with refreshPolicy Periodic", want)
		}
	}
	if strings.Index(src, "syncedResourceVersion") > strings.Index(src, `s.setStoreValue(encRemote, "value", random())`) {
		t.Error("the cell changes the store before it has waited for the interval edit to sync")
	}
}

// Every file of the sign-in Secret that the stack's config names must come from the example, with what the eso group adds from the example's own
// comments. A file that nothing delivers made the eso group fail in its setup, which a cluster alone showed.
func TestEveryFileTheStackNamesInTheSignInSecretIsDeliveredByTheExample(t *testing.T) {
	src, err := os.ReadFile("stack.go")
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, m := range regexp.MustCompile(`/etc/port49/sign-in-ca/([A-Za-z0-9._-]+\.pem)`).FindAllStringSubmatch(string(src), -1) {
		named[m[1]] = true
	}
	if len(named) < 2 {
		t.Fatalf("the stack's config names %v: the pattern no longer finds them", named)
	}
	body, err := UseCommentedEntries("external-secret-install.yaml", string(shipped(t, "external-secret-install.yaml")))
	if err != nil {
		t.Fatal(err)
	}
	ex, err := ParseESOExample("external-secret-install.yaml", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	delivered := map[string]bool{}
	for _, e := range ex.Entries {
		if e.Secret == "port49-sign-in-ca" {
			delivered[e.Key] = true
		}
	}
	for k := range named {
		if !delivered[k] {
			t.Errorf("the stack's config names /etc/port49/sign-in-ca/%s, and neither the example nor what the eso group adds delivers it", k)
		}
	}
}

// ESOPlan refuses a Secret whose file the stack has and no entry makes, before any cluster is touched.
func TestAFileOfASecretThatNoEntryMakesIsRefused(t *testing.T) {
	ex, err := ParseESOExample("external-secret-install.yaml", shipped(t, "external-secret-install.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]map[string]string{"port49-sign-in-ca": {"people-ca.pem": "/x", "idp-ca.pem": "/y"}}
	var mine []ESOEntry
	for _, e := range ex.Entries {
		if e.Secret == "port49-sign-in-ca" {
			mine = append(mine, e)
		}
	}
	if _, _, err := ESOPlan(mine, have, nil); err == nil || !strings.Contains(err.Error(), "idp-ca.pem") {
		t.Errorf("a file that no entry makes was accepted: %v", err)
	}
}

// withoutStore is an example file without its SecretStore, the rest unchanged.
func withoutStore(t *testing.T, body string) string {
	t.Helper()
	var keep []string
	dropped := 0
	for _, doc := range strings.Split(body, "\n---\n") {
		if strings.Contains("\n"+doc+"\n", "\nkind: SecretStore\n") {
			dropped++
			continue
		}
		keep = append(keep, doc)
	}
	if dropped != 1 || len(keep) == 0 {
		t.Fatalf("the example has %d SecretStores and %d other documents, want one store and at least one other", dropped, len(keep))
	}
	return strings.Join(keep, "\n---\n")
}

// The page's `kubectl apply -f external-secret.yaml` must leave the stack's fake store as it is.
func TestTheCopyWithoutItsStoreKeepsTheExternalSecret(t *testing.T) {
	body := readFile(t, filepath.Join("..", "..", "deploy", "helm", "port49", "examples", "external-secret.yaml"))
	got := withoutStore(t, body)
	if strings.Contains(got, "\nkind: SecretStore\n") {
		t.Error("the store is still in the copy")
	}
	before, err := ParseESOExample("external-secret.yaml", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	after, err := ParseESOExample("external-secret.yaml", []byte(got))
	if err != nil {
		t.Fatal(err)
	}
	if len(after.ExternalSecrets) == 0 || len(after.ExternalSecrets) != len(before.ExternalSecrets) || len(after.Entries) != len(before.Entries) {
		t.Errorf("the copy has %d ExternalSecrets and %d entries, the example %d and %d",
			len(after.ExternalSecrets), len(after.Entries), len(before.ExternalSecrets), len(before.Entries))
	}
}
