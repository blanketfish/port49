package docgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func helmInputs(t *testing.T) (values, schema []byte, desc map[string]Text) {
	t.Helper()
	values, err := os.ReadFile(filepath.Join(repoRoot, helmValuesFile))
	if err != nil {
		t.Fatal(err)
	}
	schema, err = os.ReadFile(filepath.Join(repoRoot, helmSchemaFile))
	if err != nil {
		t.Fatal(err)
	}
	if desc, err = LoadHelmDescriptions(repoRoot); err != nil {
		t.Fatal(err)
	}
	return values, schema, desc
}

// A value in values.yaml that the page does not describe fails the page, and so does a description for a
// value that is gone. Every value that is in the file has its row.
func TestEveryChartValueHasARow(t *testing.T) {
	values, schema, desc := helmInputs(t)
	r, err := HelmChartPage(values, schema, desc)
	if err != nil {
		t.Fatal(err)
	}
	vs, err := HelmValues(values)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) < 60 {
		t.Fatalf("read only %d values from values.yaml", len(vs))
	}
	for _, v := range vs {
		row := `<a id="` + helmAnchor(v.Path) + `"></a>` + "`" + v.Path + "`"
		if !strings.Contains(r.People, row) || !strings.Contains(r.Agents, row) {
			t.Errorf("a page has no row for %s", v.Path)
		}
	}
	added := append(append([]byte(nil), values...), "\nnewThing:\n  enabled: false\n"...)
	_, err = HelmChartPage(added, schema, desc)
	if err == nil || !strings.Contains(err.Error(), "no description for newThing.enabled") {
		t.Errorf("a value with no description was accepted: %v", err)
	}
	gone := map[string]Text{}
	for k, v := range desc {
		gone[k] = v
	}
	gone["old.value"] = Text{Full: "a value the chart no longer has"}
	_, err = HelmChartPage(values, schema, gone)
	if err == nil || !strings.Contains(err.Error(), "no value for description old.value") {
		t.Errorf("a description with no value was accepted: %v", err)
	}
}

// The values the schema requires and values.yaml leaves empty are marked Required (etcd.endpoints), and a value that has
// a default is not.
func TestRequiredChartValuesAreMarked(t *testing.T) {
	values, schema, desc := helmInputs(t)
	r, err := HelmChartPage(values, schema, desc)
	if err != nil {
		t.Fatal(err)
	}
	row := func(path string) string {
		for _, l := range strings.Split(r.People, "\n") {
			if strings.Contains(l, `<a id="`+helmAnchor(path)+`"></a>`) {
				return l
			}
		}
		t.Fatalf("no row for %s", path)
		return ""
	}
	// etcd.endpoints is the one value everybody writes. A Secret has the name that the install guide gives it: it
	// is required by the schema only to stay present and not empty, and not for you to set.
	if !strings.Contains(row("etcd.endpoints"), "| Required. ") {
		t.Error("etcd.endpoints is required by the schema and its row does not say so")
	}
	for _, p := range []string{"broker.tls.existingSecret", "keys.existingSecret", "encryption.existingSecret",
		"etcd.caSecret", "etcd.port49d.existingSecret", "etcd.broker.existingSecret", "broker.issuingCA.existingSecret"} {
		if strings.Contains(row(p), "Required.") {
			t.Errorf("%s has a default name and its row says it is Required", p)
		}
	}
	if strings.Contains(row("image.repository"), "Required.") {
		t.Error("image.repository has a default and is marked Required")
	}
}

// The scripts that ship with the chart are the scripts the page describes, with the usage and the flags
// the script itself has.
func TestEveryChartScriptIsDescribed(t *testing.T) {
	files, err := os.ReadDir(filepath.Join(repoRoot, helmScriptsDir))
	if err != nil {
		t.Fatal(err)
	}
	onDisk := map[string]string{}
	for _, f := range files {
		// lib.sh is sourced by the two scripts, not run.
		if strings.HasSuffix(f.Name(), ".sh") && f.Name() != "lib.sh" {
			b, err := os.ReadFile(filepath.Join(repoRoot, helmScriptsDir, f.Name()))
			if err != nil {
				t.Fatal(err)
			}
			onDisk[f.Name()] = string(b)
		}
	}
	for _, s := range chartScripts {
		src, ok := onDisk[s.Name]
		if !ok {
			t.Errorf("the page describes %s, which is not in %s", s.Name, helmScriptsDir)
			continue
		}
		delete(onDisk, s.Name)
		// The script's own usage line names its arguments in angle brackets.
		for _, a := range s.Args {
			if f := strings.Fields(a[0]); strings.HasPrefix(f[0], "--") && f[0] != "--" && !strings.Contains(src, f[0]) {
				t.Errorf("%s: the page documents %s, which the script does not read", s.Name, f[0])
			}
		}
		first := strings.Fields(s.Usage)
		if len(first) < 4 || first[0] != s.Name {
			t.Errorf("%s: the usage line does not start with the script's name: %s", s.Name, s.Usage)
		}
		if !strings.Contains(src, "usage: "+first[0]) {
			t.Errorf("%s: the script prints no usage for itself", s.Name)
		}
	}
	for name := range onDisk {
		t.Errorf("%s ships with the chart and the page does not describe it", name)
	}
}
