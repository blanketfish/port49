package helm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The schema refuses a key the chart doesn't define, at the top and in every block the chart defines, so a `sync:` at the top of someone's
// values is an error and not a setting that does nothing. Free-form blocks (config.*, resources, annotations, labels, global, ...) define no
// properties, so any key goes in them. helm enforces the schema; these tests walk it, so they run without helm, and the helm-tagged ones
// below see helm's own refusal.

func loadSchema(t *testing.T) map[string]any {
	t.Helper()
	var s map[string]any
	if err := json.Unmarshal([]byte(read(t, "deploy/helm/port49/values.schema.json")), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// unknownKeys lists the keys of v that the schema's closed blocks do not define, as paths.
func unknownKeys(schema map[string]any, v any, path string) []string {
	var out []string
	switch x := v.(type) {
	case map[string]any:
		props, _ := schema["properties"].(map[string]any)
		if len(props) == 0 {
			return nil // free-form
		}
		for k, child := range x {
			sub, ok := props[k].(map[string]any)
			if !ok {
				if schema["additionalProperties"] == false {
					out = append(out, path+k)
				}
				continue
			}
			out = append(out, unknownKeys(sub, child, path+k+".")...)
		}
	case []any:
		items, _ := schema["items"].(map[string]any)
		for i, e := range x {
			out = append(out, unknownKeys(items, e, fmt.Sprintf("%s%d.", path, i))...)
		}
	}
	sort.Strings(out)
	return out
}

func TestTheSchemaClosesEveryBlockItDefines(t *testing.T) {
	var walk func(n map[string]any, path string)
	walk = func(n map[string]any, path string) {
		props, _ := n["properties"].(map[string]any)
		if len(props) > 0 && n["additionalProperties"] != false {
			t.Errorf("%s defines properties but lets other keys through: add additionalProperties: false", path)
		}
		for k, c := range props {
			if m, ok := c.(map[string]any); ok {
				walk(m, path+"."+k)
			}
		}
		if items, ok := n["items"].(map[string]any); ok {
			walk(items, path+"[]")
		}
	}
	walk(loadSchema(t), "values")
}

// Every key of values.yaml, and every .Values path a template reads, is in the schema, or the closed schema would refuse the chart's own defaults.
func TestTheSchemaDefinesWhatTheChartDefaultsAndReads(t *testing.T) {
	s := loadSchema(t)
	if bad := unknownKeys(s, parseValuesFile(t, filepath.Join(chartDir, "values.yaml")), ""); len(bad) != 0 {
		t.Errorf("values.yaml has keys the schema does not define: %v", bad)
	}
	files, _ := filepath.Glob(filepath.Join(chartDir, "templates", "*"))
	read := regexp.MustCompile(`\.Values\.([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range read.FindAllStringSubmatch(string(b), -1) {
			var node any = s
			for _, k := range strings.Split(m[1], ".") {
				props, _ := node.(map[string]any)["properties"].(map[string]any)
				if len(props) == 0 {
					break // free-form below this point
				}
				next, ok := props[k]
				if !ok {
					t.Errorf("%s reads .Values.%s, which the schema does not define (at %s)", filepath.Base(f), m[1], k)
					break
				}
				node = next
			}
		}
	}
}

// valuesBlocks are the values.yaml blocks of the chart's README and of the docs: what an operator is told to write.
func valuesBlocks(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	var files []string
	files = append(files, filepath.Join("..", "..", "deploy", "helm", "port49", "README.md"))
	_ = filepath.Walk(filepath.Join("..", "..", "docs", "site"), func(p string, fi os.FileInfo, err error) error {
		if err == nil && strings.HasSuffix(p, ".md") {
			files = append(files, p)
		}
		return nil
	})
	fence := regexp.MustCompile("^( *)```yaml title=\"[^\"]*values\\.yaml\"$")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(b), "\n")
		for i := 0; i < len(lines); i++ {
			m := fence.FindStringSubmatch(lines[i])
			if m == nil {
				continue
			}
			var body []string
			j := i + 1
			for ; j < len(lines) && lines[j] != m[1]+"```"; j++ {
				body = append(body, strings.TrimPrefix(lines[j], m[1]))
			}
			out[fmt.Sprintf("%s:%d", filepath.ToSlash(f), i+1)] = strings.Join(body, "\n") + "\n"
			i = j
		}
	}
	return out
}

func TestEveryValuesFileAndBlockWeShipIsAcceptedByTheSchema(t *testing.T) {
	s := loadSchema(t)
	docs := map[string]string{}
	files, _ := filepath.Glob(filepath.Join(chartDir, "examples", "values-*.yaml"))
	files = append(files, filepath.Join(chartDir, "ci", "values.yaml"), filepath.Join(chartDir, "values.yaml"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		docs[filepath.ToSlash(f)] = string(b)
	}
	blocks := valuesBlocks(t)
	if len(blocks) < 5 {
		t.Fatalf("found %d values.yaml blocks in the README and the docs, want at least 5", len(blocks))
	}
	for k, v := range blocks {
		docs[k] = v
	}
	for name, body := range docs {
		var v any
		if err := yaml.Unmarshal([]byte(body), &v); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if bad := unknownKeys(s, v, ""); len(bad) != 0 {
			t.Errorf("%s has keys the schema refuses: %v", name, bad)
		}
	}
}

func TestAMisplacedOrMisspeltKeyIsFoundByTheCheck(t *testing.T) {
	s := loadSchema(t)
	for name, c := range map[string]struct{ body, want string }{
		"a sync: at the top":        {"sync: [{name: netbox, type: netbox}]\n", "sync"},
		"a misspelt nested key":     {"etcd: {caSecert: x}\n", "etcd.caSecert"},
		"a key in a doubly nested":  {"broker: {tls: {existingSecrt: x}}\n", "broker.tls.existingSecrt"},
		"a key in a spool":          {"port49d: {spool: {sise: 1Gi}}\n", "port49d.spool.sise"},
		"a key in the sync service": {"inventoryService: {state: {sise: 1Gi}}\n", "inventoryService.state.sise"},
	} {
		var v any
		if err := yaml.Unmarshal([]byte(c.body), &v); err != nil {
			t.Fatal(err)
		}
		if got := unknownKeys(s, v, ""); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: found %v, want [%s]", name, got, c.want)
		}
	}
	// free-form places take anything
	var v any
	_ = yaml.Unmarshal([]byte("enabled: true\nglobal: {a: 1}\nconfig: {broker: {any: 1}}\nport49d: {resources: {limits: {cpu: 1}}}\nservice: {annotations: {a/b: c}}\nprometheusRule: {labels: {x: y}}\n"), &v)
	if got := unknownKeys(s, v, ""); len(got) != 0 {
		t.Errorf("free-form blocks refused: %v", got)
	}
}
