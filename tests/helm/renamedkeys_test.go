package helm

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/renames"
)

// renamedKey is one line of the chart's files/renamed-keys.yaml: an old key of port49d's or port49-broker's config, where it stood, and the
// sentence the chart refuses it with. Path steps are a key, `*` (any key) or `[]` (each item of a list).
type renamedKey struct {
	Scope string   `yaml:"scope"`
	Old   string   `yaml:"old"`
	Path  []string `yaml:"path"`
	Value string   `yaml:"value"`
	Say   string   `yaml:"say"`
}

func chartRenamedKeys(t *testing.T) []renamedKey {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(chartDir, "files", "renamed-keys.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var out []renamedKey
	if err := yaml.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// isConfigKey is whether a renames row is a key or value of the two config files, and so of config.port49d and config.broker.
func isConfigKey(e renames.Entry) bool {
	return strings.HasPrefix(e.Scope, "config.") || e.Scope == "broker.identity type"
}

// The chart's list is the table's: every old key of the server configs is in it with the table's sentence, and nothing else is, so that the
// two cannot drift.
func TestTheChartsRenamedKeysAreTheTables(t *testing.T) {
	want := map[string]string{}
	for _, e := range renames.Entries() {
		if isConfigKey(e) {
			want[e.Scope+"|"+e.Old] = e.Message()
		}
	}
	got := map[string]string{}
	for _, k := range chartRenamedKeys(t) {
		got[k.Scope+"|"+k.Old] = k.Say
		if len(k.Path) == 0 {
			t.Errorf("%s %s: no path", k.Scope, k.Old)
		}
	}
	for k, say := range want {
		if g, ok := got[k]; !ok {
			t.Errorf("the chart does not refuse %s", k)
		} else if g != say {
			t.Errorf("%s: the chart says %q, the table says %q", k, g, say)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("the chart refuses %s, which is not in the table", k)
		}
	}
}

// Each old key, in either file, stops the install at render with the new name. Before, the pods started and failed.
func TestAnOldConfigKeyIsRefusedAtRender(t *testing.T) {
	for _, k := range chartRenamedKeys(t) {
		for _, file := range []string{"port49d", "broker"} {
			// the list step is written out by hand: yaml cannot say a list under a key of its own
			where := k.Path[:len(k.Path)-1]
			text := listed(file, where, k.Path[len(k.Path)-1], k.Value)
			_, err := goRenderErr(t, baseValues(t, text)...)
			if err == nil || !strings.Contains(err.Error(), k.Say) || !strings.Contains(err.Error(), "config."+file+".") {
				t.Errorf("config.%s %v: %v, want a refusal with %q\n%s", file, k.Path, err, k.Say, text)
			}
		}
	}
}

// listed writes config.<file> with the key at the end of path, a list item for each `[]` and a key `x` for each `*`.
func listed(file string, where []string, key, value string) string {
	leaf := "x"
	if value != "" {
		leaf = value
	}
	var b strings.Builder
	fmt.Fprintf(&b, "config:\n  %s:\n", file)
	indent := "    "
	for _, p := range where {
		switch p {
		case "[]":
			// the item's first key goes on the dash's line, so the rest of the path is written after it
			b.WriteString(indent + "-\n")
			indent += "  "
		case "*":
			b.WriteString(indent + "x:\n")
			indent += "  "
		default:
			b.WriteString(indent + p + ":\n")
			indent += "  "
		}
	}
	b.WriteString(indent + key + ": " + leaf + "\n")
	return b.String()
}

// clientCAFileOwn is a values file from before the CA of people's certificates was named in broker.identity: the broker refuses it, so the
// chart does at render, and the message says what to write instead.
const clientCAFileOwn = "config:\n  broker:\n    broker:\n      client_ca_file: /etc/my-ca/ca.pem\n"

// clientCAFileWants are the words the refusal carries: the key, where it goes, and the entry to write.
var clientCAFileWants = []string{"config.broker.broker.client_ca_file", "broker.identity.humans", "type: certificate", "client_ca_file: PATH"}

func TestAClientCAFileInTheValuesIsRefusedAtRender(t *testing.T) {
	_, err := goRenderErr(t, baseValues(t, clientCAFileOwn)...)
	if err == nil {
		t.Fatal("a values file with config.broker.broker.client_ca_file rendered a broker config the broker refuses")
	}
	for _, w := range clientCAFileWants {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the refusal %q lacks %q", err, w)
		}
	}
}
