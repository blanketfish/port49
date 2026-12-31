//go:build helm

package helm

// The same checks as chart_gorender_test.go, on the output of the pinned `helm template`. UNVERIFIED
// until helm runs: nothing in this file has been executed. It fails, never skips, when the pinned
// binary is absent (make helm-test builds it).

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func helmBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("HELM_BIN")
	if bin == "" {
		t.Fatal("HELM_BIN is not set: run make helm-test, which fetches the pinned helm")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("helm is absent at %s: run make helm-test", bin)
	}
	return bin
}

func helmRender(t *testing.T, valuesFiles ...string) []doc {
	t.Helper()
	docs, out, err := helmTemplate(t, valuesFiles...)
	if err != nil {
		t.Fatalf("helm template failed: %v\n%s", err, out)
	}
	return docs
}

func helmTemplate(t *testing.T, valuesFiles ...string) ([]doc, string, error) {
	t.Helper()
	args := []string{"template", "t", chartDir, "--namespace", "port49"}
	for _, f := range valuesFiles {
		args = append(args, "-f", f)
	}
	out, err := exec.Command(helmBin(t), args...).CombinedOutput()
	if err != nil {
		return nil, string(out), err
	}
	return decodeDocs(t, "helm template", out), string(out), nil
}

func TestChartChecksOnHelm(t *testing.T) {
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) { c.fn(t, helmRender) })
	}
	t.Run("NoSecretInAnEnvironmentAndNoSubPath", func(t *testing.T) { checkNoEnvSecretNoSubPath(t, helmRender) })
}

func TestHelmLintIsClean(t *testing.T) {
	out, err := exec.Command(helmBin(t), "lint", chartDir, "--strict", "-f", filepath.Join(chartDir, "ci", "values.yaml")).CombinedOutput()
	if err != nil {
		t.Fatalf("helm lint: %v\n%s", err, out)
	}
}

// The schema is helm's to enforce; each of these must be refused at template time.
func TestTheSchemaRefusesWhatTheChartCannotRun(t *testing.T) {
	dir := t.TempDir()
	ci := filepath.Join(chartDir, "ci", "values.yaml")
	for name, body := range map[string]string{
		"one etcd member":                     "etcd: {endpoints: [\"https://etcd-0:2379\"]}\n",
		"a repeated member":                   "etcd: {endpoints: [\"https://a:2379\", \"https://a:2379\", \"https://b:2379\"]}\n",
		"a plain http member":                 "etcd: {endpoints: [\"http://a:2379\", \"https://b:2379\", \"https://c:2379\"]}\n",
		"an empty keys secret":                "keys: {existingSecret: \"\"}\n",
		"tls without a secret":                "tlsListener: {enabled: true}\n",
		"a nonsense type":                     "service: {type: Bogus}\n",
		"an enrollments backup with no claim": "backup: {enrollments: {enabled: true}}\n",
	} {
		f := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".yaml")
		if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, out, err := helmTemplate(t, ci, f); err == nil {
			t.Errorf("%s: helm template succeeded\n%s", name, out)
		}
	}
	if _, out, err := helmTemplate(t); err == nil {
		t.Errorf("no values at all: helm template succeeded\n%s", out)
	}
}

func TestAGracePeriodShorterThanThePreStopAndTheDrainIsRefused(t *testing.T) {
	vals := baseValues(t, "port49d: {preStopSeconds: 40, terminationGracePeriodSeconds: 60}\n")
	_, out, err := helmTemplate(t, vals...)
	if err == nil || !strings.Contains(out, "terminationGracePeriodSeconds 60 must be at least port49d.preStopSeconds 40 plus 30") {
		t.Errorf("a grace period that cannot hold the sleep and the drain was rendered: %v\n%s", err, out)
	}
	if _, out, err := helmTemplate(t, baseValues(t, "port49d: {preStopSeconds: 30, terminationGracePeriodSeconds: 60}\n")...); err != nil {
		t.Errorf("the boundary (30 + 30) is refused: %v\n%s", err, out)
	}
}

func TestTheEnrollmentsBackupWithoutAPasswordVerifierIsRefusedAtRender(t *testing.T) {
	_, out, err := helmTemplate(t, baseValues(t, "backup: {enrollments: {enabled: true, claimName: backups}}\n")...)
	if err == nil || !strings.Contains(out, "no directory_password verifier") {
		t.Errorf("a CronJob that fails every night was rendered: %v\n%s", err, out)
	}
	with := "backup: {enrollments: {enabled: true, claimName: backups}}\nconfig:\n  broker:\n    broker:\n      identity:\n        humans:\n" +
		"          - {type: directory_password, second_factor: totp, principal_domains: [pw.example]}\n"
	if _, out, err := helmTemplate(t, baseValues(t, with)...); err != nil {
		t.Errorf("a configured verifier was refused: %v\n%s", err, out)
	}
}

func TestAnycastRefusalsOnRealHelm(t *testing.T) {
	for _, c := range anycastRefusals {
		_, out, err := helmTemplate(t, baseValues(t, c.values)...)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: want a refusal naming %q: %v\n%s", c.name, c.want, err, out)
		}
	}
	if _, out, err := helmTemplate(t, baseValues(t, anycastOn)...); err != nil {
		t.Errorf("the measured configuration was refused: %v\n%s", err, out)
	}
}

func TestAHalfDescribedPreviousEncryptionKeyIsRefusedAtRenderOnRealHelm(t *testing.T) {
	_, out, err := helmTemplate(t, baseValues(t, "encryption:\n  previous: {id: c0}\n")...)
	if err == nil || !strings.Contains(out, "encryption.previous") {
		t.Errorf("a previous key with no file was rendered: %v\n%s", err, out)
	}
	if _, out, err := helmTemplate(t, baseValues(t, rotateOn)...); err != nil {
		t.Errorf("a rotation was refused: %v\n%s", err, out)
	}
}

func TestAHalfFilledInventoryServiceIsRefusedOnRealHelm(t *testing.T) {
	for name, c := range inventoryRefusals(t) {
		_, out, err := helmTemplate(t, baseValues(t, c.values)...)
		checkRefused(t, name, c.want, strings.Join(strings.Fields(out), " "), err)
	}
}

// The values of an older release have no inventoryService, and --reuse-values keeps them so.
func TestValuesOfAnOlderChartStillRenderOnRealHelm(t *testing.T) {
	_, pub := signingKey(t)
	old := baseValues(t, "inventoryService: null\nconfig: {inventory: null}\n")
	helmRender(t, old...)
	docs := helmRender(t, append(old, baseValues(t, inventoryValues(t, map[string]any{"signingPublicKey": pub}))...)...)
	one(t, docs, "StatefulSet", "t-inventory")
}

// A key the chart doesn't define is refused by helm, and its message names the key.
func TestAMisplacedKeyIsRefusedByHelmAndNamed(t *testing.T) {
	for name, c := range map[string]struct{ body, want string }{
		"a sync: at the top":       {"sync: [{name: netbox, type: netbox}]\n", "sync"},
		"a misspelt nested key":    {"etcd: {caSecert: x}\n", "caSecert"},
		"a misspelt doubly nested": {"broker: {tls: {existingSecrt: x}}\n", "existingSecrt"},
		"a key in the spool":       {"port49d: {spool: {sise: 1Gi}}\n", "sise"},
	} {
		_, out, err := helmTemplate(t, baseValues(t, c.body)...)
		if err == nil || !strings.Contains(out, "additional properties '"+c.want+"' not allowed") {
			t.Errorf("%s: helm template (%v) did not name %q:\n%s", name, err, c.want, out)
		}
	}
	// the free-form places still take anything
	if _, out, err := helmTemplate(t, baseValues(t, "global: {a: 1}\nservice: {annotations: {a/b: c}}\nport49d: {resources: {limits: {cpu: 1}}}\nconfig: {port49d: {anything_at_all: 1}}\n")...); err != nil {
		t.Errorf("free-form blocks refused: %v\n%s", err, out)
	}
}

// Every values file the chart ships, over the CI values, renders on real helm.
func TestEveryShippedValuesFileRendersOnHelm(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(chartDir, "examples", "values-*.yaml"))
	if len(files) < 3 {
		t.Fatalf("found %d example values files", len(files))
	}
	for _, f := range files {
		vals := append(baseValues(t, ""), f)
		if strings.HasSuffix(f, "values-inventory.yaml") {
			vals = baseValues(t, inventoryOn(t)) // the example's values with a signing public key, which the README passes with --set-file
		}
		if _, out, err := helmTemplate(t, vals...); err != nil {
			t.Errorf("%s: %v\n%s", filepath.Base(f), err, out)
		}
	}
}

// In a string item, an unescaped template is Helm's own: it renders an empty value and says nothing, which is why the text says so.
func TestAnUnescapedTemplateInAStringItemIsEmptyAndTheEscapeKeepsIt(t *testing.T) {
	body := "extraObjects:\n  - |\n    apiVersion: v1\n    kind: ConfigMap\n    metadata: {name: x}\n    data:\n      bare: \"user={{ .password }}\"\n      escaped: \"{{`{{ .password }}`}}\"\n"
	docs, out, err := helmTemplate(t, baseValues(t, body)...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	cm := one(t, docs, "ConfigMap", "x")
	if str(at(cm, "data", "bare")) != "user=" || str(at(cm, "data", "escaped")) != "{{ .password }}" {
		t.Errorf("bare %q, escaped %q: want an empty value for the bare one and the braces kept for the escaped one", str(at(cm, "data", "bare")), str(at(cm, "data", "escaped")))
	}
}

// An item that is no manifest is refused, and a parent chart's `enabled` is accepted.
func TestExtraObjectsItemsMustBeManifestsAndAParentMaySwitchTheChart(t *testing.T) {
	for name, body := range map[string]string{
		"an empty map":       "extraObjects: [{}]\n",
		"a map with no kind": "extraObjects: [{foo: 1}]\n",
		"an empty string":    "extraObjects: [\"\"]\n",
	} {
		if _, out, err := helmTemplate(t, baseValues(t, body)...); err == nil {
			t.Errorf("%s: helm template succeeded\n%s", name, out)
		}
	}
	if _, out, err := helmTemplate(t, baseValues(t, "enabled: true\n")...); err != nil {
		t.Errorf("a parent chart's enabled is refused: %v\n%s", err, out)
	}
}

// The inventory service's refusals are the template's, so real helm must reach them: the schema may not stop the old key first
// with its own words.
func TestTheInventoryRefusalsAreReachedOnRealHelm(t *testing.T) {
	for name, c := range inventoryRefusals(t) {
		_, out, err := helmTemplate(t, baseValues(t, c.values)...)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: want a refusal naming %q: %v\n%s", name, c.want, err, out)
		}
	}
}

// Real helm refuses each old key of the server configs with its new name, as the Go renderer does.
func TestAnOldConfigKeyIsRefusedAtRenderOnRealHelm(t *testing.T) {
	for _, k := range chartRenamedKeys(t) {
		for _, file := range []string{"port49d", "broker"} {
			text := listed(file, k.Path[:len(k.Path)-1], k.Path[len(k.Path)-1], k.Value)
			_, out, err := helmTemplate(t, baseValues(t, text)...)
			if err == nil || !strings.Contains(out, k.Say) {
				t.Errorf("config.%s %v: %v, want a refusal with %q\n%s", file, k.Path, err, k.Say, out)
			}
		}
	}
}

func TestAClientCAFileInTheValuesIsRefusedAtRenderOnRealHelm(t *testing.T) {
	_, out, err := helmTemplate(t, baseValues(t, clientCAFileOwn)...)
	if err == nil {
		t.Fatalf("a values file with config.broker.broker.client_ca_file was rendered:\n%s", out)
	}
	for _, w := range clientCAFileWants {
		if !strings.Contains(out, w) {
			t.Errorf("the refusal lacks %q:\n%s", w, out)
		}
	}
}
