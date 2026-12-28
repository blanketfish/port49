package helm

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// defaultNames is every Secret name the chart defaults, by the value that holds it. The first six are the
// install guide's six Secrets; the CA is made by `port49d key issuing-ca new`, whose --secret defaults to the same
// name; the last two are the NetBox and Nautobot guide's. tlsListener.existingSecret and
// broker.directory.keytabSecret stay empty: no guide gives them a name, and naming the second turns it on.
var defaultNames = map[string]string{
	"keys.existingSecret":                 "port49-device-keys",
	"encryption.existingSecret":           "port49-encryption",
	"etcd.caSecret":                       "port49-etcd-ca",
	"etcd.port49d.existingSecret":         "port49-etcd-port49d",
	"etcd.broker.existingSecret":          "port49-etcd-broker",
	"broker.tls.existingSecret":           "port49-broker-tls",
	"broker.issuingCA.existingSecret":     "port49-issuing-ca",
	"inventoryService.existingSecret":     "port49-inventory",
	"inventoryService.tls.existingSecret": "port49-inventory-tls",
}

func valueAt(v map[string]any, path string) any {
	var n any = v
	for _, k := range strings.Split(path, ".") {
		n = at(n, k)
	}
	return n
}

// The defaults are the names the guides create, in the namespace the guides use: every `kubectl create secret ... NAME` for the
// namespace port49 in the README and in the NetBox and Nautobot page is a default, and every default is created there or by
// `port49d key issuing-ca new`. So the guide and the chart can't drift apart.
func TestTheDefaultNamesAreTheGuidesNames(t *testing.T) {
	v := parseValuesFile(t, filepath.Join(chartDir, "values.yaml"))
	for path, want := range defaultNames {
		if got := str(valueAt(v, path)); got != want {
			t.Errorf("values.yaml %s is %q, want %q", path, got, want)
		}
	}
	for _, path := range []string{"tlsListener.existingSecret", "broker.directory.keytabSecret"} {
		if got := valueAt(v, path); got != "" {
			t.Errorf("values.yaml %s is %v: no guide names it, so it stays empty", path, got)
		}
	}
	created := map[string]string{} // name -> where
	re := regexp.MustCompile(`kubectl -n port49 create secret (?:generic|tls) ([a-z0-9][-a-z0-9.]*)`)
	for _, f := range []string{"deploy/helm/port49/README.md", "docs/site/install/devices/netbox-nautobot.md"} {
		for _, m := range re.FindAllStringSubmatch(read(t, f), -1) {
			created[m[1]] = f
		}
	}
	if !strings.Contains(read(t, "deploy/helm/port49/README.md"), "port49d key issuing-ca new | kubectl -n port49 create -f -") {
		t.Error("the README doesn't make the issuing CA with port49d key issuing-ca new | kubectl -n port49 create -f -")
	} else {
		created[defaultNames["broker.issuingCA.existingSecret"]] = "port49d key issuing-ca new"
	}
	have := map[string]bool{}
	for _, name := range defaultNames {
		have[name] = true
		if _, ok := created[name]; !ok {
			t.Errorf("the default %s is created by no guide", name)
		}
	}
	for name, where := range created {
		if name == "port49-sign-in-ca" {
			continue // a choice of sign-in, not a default: values.yaml leaves broker.signInCASecret empty
		}
		if !have[name] {
			t.Errorf("%s creates the Secret %s in the namespace port49, which is no default", where, name)
		}
	}
}

// The values.yaml keys that every install used to write are gone from the README's: only what has no default is there.
func TestTheDefaultsAreInTheChartAndNotRepeatedInTheCIValues(t *testing.T) {
	ci := parseValuesFile(t, filepath.Join(chartDir, "ci", "values.yaml"))
	for path := range defaultNames {
		if valueAt(ci, path) != nil {
			t.Errorf("ci/values.yaml sets %s, which the chart defaults", path)
		}
	}
	if valueAt(ci, "encryption.id") != nil {
		t.Error("ci/values.yaml sets encryption.id, which the chart defaults")
	}
}

// secretNamesIn is the Secrets that the notes name in their `kubectl get secret` line.
func secretNamesIn(t *testing.T, notes string) []string {
	t.Helper()
	m := regexp.MustCompile(`kubectl -n port49 get secret ([^\n]+)`).FindStringSubmatch(notes)
	if m == nil {
		t.Fatalf("the notes have no kubectl get secret line:\n%s", notes)
	}
	names := strings.Fields(m[1])
	sort.Strings(names)
	return names
}

// The notes name exactly the Secrets that the release's pods mount, taken from the same values, and say what a missing one does.
func TestTheNotesNameExactlyTheSecretsOfThePods(t *testing.T) {
	issuance := withIssuance("{}")
	for name, extra := range map[string]string{
		"the defaults":     "",
		"issuance":         issuance,
		"inventory sync":   inventoryOn(t),
		"a TLS listener":   "tlsListener: {enabled: true, existingSecret: devices-tls}\n",
		"names of its own": "keys: {existingSecret: my-keys}\nbroker: {tls: {existingSecret: my-broker-tls}}\n" + issuance,
		"a directory":      "broker: {directory: {keytabSecret: my-keytab}}\n",
	} {
		values := baseValues(t, extra)
		notes := goNotes(t, values...)
		want := map[string]bool{}
		for _, d := range of(render(t, goRender, extra), "StatefulSet") {
			for s := range secretsOf(pod(d)) {
				want[s] = true
			}
		}
		var wantNames []string
		for s := range want {
			wantNames = append(wantNames, s)
		}
		sort.Strings(wantNames)
		if got := secretNamesIn(t, notes); fmt.Sprint(got) != fmt.Sprint(wantNames) {
			t.Errorf("%s: the notes name %v, the pods mount %v", name, got, wantNames)
		}
		if !strings.Contains(notes, "ContainerCreating") || !strings.Contains(notes, "starts by itself") {
			t.Errorf("%s: the notes don't say what a missing Secret does:\n%s", name, notes)
		}
	}
}
