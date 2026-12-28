package helm

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/tests/ci/versions"
	"github.com/blanketfish/port49/tests/kind/kindtest"
)

func TestTheChartVersionsAgreeWithTheReleaseArtifacts(t *testing.T) {
	v, err := versions.Read(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if v.Chart == "" || v.ChartApp == "" {
		t.Fatalf("Chart.yaml has version %q appVersion %q", v.Chart, v.ChartApp)
	}
	if got := versions.Check(v, ""); len(got) != 0 {
		t.Errorf("versions disagree: %v", got)
	}
}

// helm enforces the schema; where helm is not installed these pin the parts the plan names.
func TestTheSchemaRequiresEveryMemberAndTheSecrets(t *testing.T) {
	var s map[string]any
	if err := json.Unmarshal([]byte(read(t, "deploy/helm/port49/values.schema.json")), &s); err != nil {
		t.Fatal(err)
	}
	ep := at(s, "properties", "etcd", "properties", "endpoints")
	if str(at(ep, "minItems")) != "3" || at(ep, "uniqueItems") != true {
		t.Errorf("etcd.endpoints schema is %v, want minItems 3 and uniqueItems", ep)
	}
	for path, want := range map[string][]string{
		"":     {"keys", "encryption", "etcd", "broker"},
		"etcd": {"endpoints", "caSecret", "port49d", "broker"},
	} {
		node := any(s)
		if path != "" {
			node = at(s, "properties", path)
		}
		have := map[string]bool{}
		for _, r := range list(at(node, "required")) {
			have[str(r)] = true
		}
		for _, w := range want {
			if !have[w] {
				t.Errorf("the schema does not require %s.%s", path, w)
			}
		}
	}
	// The inventory service's two Secrets are checked by the chart itself, when the service is on, with a message that names the setting
	// and the command: a schema message would name only a path and would also refuse them with the service off.
	for _, p := range [][]string{{"keys"}, {"encryption"}, {"etcd", "port49d"}, {"etcd", "broker"}, {"broker", "tls"}, {"broker", "issuingCA"}} {
		node := any(s)
		for _, k := range p {
			node = at(node, "properties", k)
		}
		if str(at(node, "properties", "existingSecret", "minLength")) != "1" {
			t.Errorf("%v.existingSecret may be empty in the schema", p)
		}
	}
}

func TestTheDefaultsAreTheDocumentedOnes(t *testing.T) {
	v := parseValuesFile(t, filepath.Join(chartDir, "values.yaml"))
	for path, want := range map[string]string{
		"port49d.replicas": "2", "broker.replicas": "2", "issuerDiscovery.enabled": "false",
		"autoscaling.enabled": "false", "tlsListener.enabled": "false", "service.externalTrafficPolicy": "Local",
		"encryption.id": "c1",
	} {
		var n any = v
		for _, k := range strings.Split(path, ".") {
			n = at(n, k)
		}
		if str(n) != want {
			t.Errorf("values.yaml %s is %v, want %s", path, n, want)
		}
	}
	// A Secret has the name that the install guide gives it (TestTheDefaultNamesAreTheGuidesNames); the schema refuses an empty one.
	if n := list(at(v, "etcd", "endpoints")); len(n) != 0 {
		t.Errorf("values.yaml defaults etcd.endpoints to %v", n)
	}
}

// Secrets are files: no container of either pod has a secret in its environment, and nothing is
// mounted by subPath (the kubelet updates a whole mount in place; a subPath mount never sees it).
func checkNoEnvSecretNoSubPath(t *testing.T, r renderer) {
	docs := render(t, r, "broker: {site: hq}\n")
	for _, name := range []string{"t-port49d", "t-broker"} {
		for _, c := range containers(pod(one(t, docs, "StatefulSet", name))) {
			for _, e := range list(at(c, "env")) {
				if str(at(e, "name")) != "PORT49_SITE" || at(e, "valueFrom") != nil {
					t.Errorf("%s container %s has environment entry %v: a secret is a file", name, str(at(c, "name")), at(e, "name"))
				}
			}
			for _, m := range list(at(c, "volumeMounts")) {
				if at(m, "subPath") != nil || at(m, "subPathExpr") != nil {
					t.Errorf("%s container %s mounts %v by subPath", name, str(at(c, "name")), at(m, "name"))
				}
			}
		}
	}
}

func TestNoSecretInAnEnvironmentAndNoSubPath(t *testing.T) { checkNoEnvSecretNoSubPath(t, goRender) }

var versionedKey = regexp.MustCompile(`^[a-z0-9_]+_v[0-9]+$`)

func TestTheExternalSecretOneKeyPerVersion(t *testing.T) {
	var es doc
	found := false
	dec := yaml.NewDecoder(strings.NewReader(read(t, "deploy/helm/port49/examples/external-secret.yaml")))
	for {
		var d doc
		if err := dec.Decode(&d); err != nil {
			break
		}
		if kindOf(d) == "ExternalSecret" {
			es, found = d, true
		}
	}
	if !found || str(es["apiVersion"]) != "external-secrets.io/v1" {
		t.Fatalf("no external-secrets.io/v1 ExternalSecret in the example: %v", es["apiVersion"])
	}
	keys, remotes := map[string]bool{}, map[string]bool{}
	for _, d := range list(at(es, "spec", "data")) {
		k, r := str(at(d, "secretKey")), str(at(d, "remoteRef", "key"))
		if !versionedKey.MatchString(k) {
			t.Errorf("secretKey %q is not <ref>_v<N>", k)
		}
		if keys[k] || remotes[r] || r == "" {
			t.Errorf("secretKey %q or remote key %q repeats: one key per version", k, r)
		}
		keys[k], remotes[r] = true, true
	}
	if len(keys) != 1 || !keys["core_v1"] {
		t.Errorf("the example has the keys %v, want core_v1 alone: nobody has a second key at install, and an entry with no value in the store keeps the Secret from being filled (the device key page adds the next)", keys)
	}
	if str(at(es, "spec", "target", "deletionPolicy")) != "Retain" || str(at(es, "spec", "refreshInterval")) != "1h" {
		t.Errorf("target %v, refreshInterval %v", at(es, "spec", "target"), at(es, "spec", "refreshInterval"))
	}
	// The README creates the Secret under that name, and the chart defaults it, so the example needs no values.
	target := str(at(es, "spec", "target", "name"))
	if !strings.Contains(read(t, "deploy/helm/port49/README.md"), "kubectl -n port49 create secret generic "+target+" ") ||
		str(valueAt(parseValuesFile(t, filepath.Join(chartDir, "values.yaml")), "keys.existingSecret")) != target {
		t.Errorf("the ExternalSecret's target %q is not the Secret the README creates and the chart defaults for the device keys", target)
	}
}

// A ClusterSecretStore with no conditions lets an ExternalSecret in any namespace read the device
// keys through the store's Vault role (Task 10 review I-2). The default example is a namespaced
// SecretStore, and the cluster-wide one names the release's namespace.
func TestNoExampleStoreIsOpenToEveryNamespace(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(chartDir, "examples", "external-secret*.yaml"))
	if len(files) < 2 {
		t.Fatalf("found %d external-secret examples, want the namespaced default and the cluster-wide option", len(files))
	}
	kinds := map[string]bool{}
	for _, f := range files {
		dec := yaml.NewDecoder(strings.NewReader(read(t, "deploy/helm/port49/examples/"+filepath.Base(f))))
		for {
			var d doc
			if err := dec.Decode(&d); err != nil {
				break
			}
			switch kindOf(d) {
			case "ClusterSecretStore":
				c := list(at(d, "spec", "conditions"))
				if len(c) == 0 {
					t.Errorf("%s: a ClusterSecretStore with no spec.conditions is open to every namespace", filepath.Base(f))
				}
				for _, cond := range c {
					if ns := list(at(cond, "namespaces")); len(ns) != 1 || str(ns[0]) != "port49" {
						t.Errorf("%s: a condition's namespaces are %v, want exactly the release namespace port49", filepath.Base(f), ns)
					}
				}
			case "SecretStore":
				if at(d, "metadata", "namespace") == nil {
					continue // applied into the release namespace by `kubectl -n`
				}
			case "ExternalSecret":
				kinds[str(at(d, "spec", "secretStoreRef", "kind"))+":"+filepath.Base(f)] = true
			}
		}
	}
	if !kinds["SecretStore:external-secret.yaml"] {
		t.Errorf("the default example's ExternalSecret does not use a namespaced SecretStore: %v", kinds)
	}
}

// No pod an example makes calls the Kubernetes API except the workload CronJob, whose token is projected
// for another audience: every other one drops the default token (review m-6).
func TestExamplePodsDropTheServiceAccountToken(t *testing.T) {
	for _, f := range []string{"backup-cronjob.yaml", "init-enrollments-job.yaml", "etcd/statefulset.yaml", "etcd/etcd-init-job.yaml"} {
		var d doc
		if err := yaml.Unmarshal([]byte(read(t, "deploy/helm/port49/examples/"+f)), &d); err != nil {
			t.Fatal(err)
		}
		spec := at(d, "spec", "template", "spec")
		if kindOf(d) == "CronJob" {
			spec = at(d, "spec", "jobTemplate", "spec", "template", "spec")
		}
		if at(spec, "automountServiceAccountToken") != false {
			t.Errorf("%s: automountServiceAccountToken is %v, want false", f, at(spec, "automountServiceAccountToken"))
		}
	}
}

// Every example decodes, and none sets a secret in an environment.
func TestTheExamplesDecode(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(chartDir, "examples", "*.yaml"))
	more, _ := filepath.Glob(filepath.Join(chartDir, "examples", "etcd", "*.yaml"))
	files = append(files, more...)
	if len(files) < 6 {
		t.Fatalf("found %d example files", len(files))
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(strings.NewReader(string(b)))
		n := 0
		for {
			var d map[string]any
			if err := dec.Decode(&d); err != nil {
				if err.Error() != "EOF" {
					t.Errorf("%s: %v", f, err)
				}
				break
			}
			n++
		}
		if n == 0 {
			t.Errorf("%s holds no document", f)
		}
		if strings.Contains(string(b), "admin_socket") {
			t.Errorf("%s names admin_socket", f)
		}
	}
	for _, f := range more {
		if strings.Contains(f, "statefulset") {
			var d map[string]any
			b, _ := os.ReadFile(f)
			_ = yaml.Unmarshal(b, &d)
			for _, c := range list(at(d, "spec", "template", "spec", "containers")) {
				for _, e := range list(at(c, "env")) {
					if n := str(at(e, "name")); secretNameRE.MatchString(n) && !strings.HasSuffix(n, "_FILE") && n != "ETCD_INITIAL_CLUSTER_TOKEN" {
						t.Errorf("%s sets %s in a container's environment", f, str(at(e, "name")))
					}
				}
			}
		}
	}
}

// a name ending _FILE holds a path, and ETCD_INITIAL_CLUSTER_TOKEN a public cluster name
var secretNameRE = regexp.MustCompile(`(?i)(SECRET|PASSWORD|PASSWD|PASSPHRASE|TOKEN|CREDENTIAL|PRIVATE|KEY)`)

func TestTheScriptsAreSoundBash(t *testing.T) {
	for _, name := range []string{"lib.sh", "forget-issuing-ca.sh", "revoke-offline.sh"} {
		p := filepath.Join(chartDir, "scripts", name)
		if out, err := exec.Command("bash", "-n", p).CombinedOutput(); err != nil {
			t.Errorf("bash -n %s: %v\n%s", name, err, out)
		}
		raw := read(t, "deploy/helm/port49/scripts/"+name)
		if regexp.MustCompile(`(?m)^\s*set\s+-[a-z]*x`).MatchString(raw) {
			t.Errorf("%s sets -x: a trace would print what it handles", name)
		}
		if name != "lib.sh" {
			if !strings.Contains(raw, "set -euo pipefail") {
				t.Errorf("%s does not set -euo pipefail", name)
			}
			if info, err := os.Stat(filepath.Join(chartDir, "scripts", name)); err != nil || info.Mode()&0o100 == 0 {
				t.Errorf("%s is not executable", name)
			}
		}
	}
}

// Both backups follow one pattern (plan 12b, Task 10 ruling): a stale-check that fails loudly, a
// writer that makes `<name>.new` 0600 (the port49 image with --out, the etcd image with etcdctl
// snapshot save), and an alpine finish step that does umask 077, renames to a dated name and prunes
// after 14 days. Neither image has a shell, and nothing sealed goes to a log.
func TestTheBackupCronJobsFollowOnePattern(t *testing.T) {
	const alpine = "alpine:3.22@sha256:"
	// The snapshot is an example; the enrollments CronJob is the chart's own (backup.enrollments).
	var rendered doc
	for _, d := range render(t, goRender, enrollmentsOn) {
		if kindOf(d) == "CronJob" {
			rendered = d
		}
	}
	for file, w := range map[string]struct{ image, name string }{
		"backup-cronjob.yaml":     {"gcr.io/etcd-development/etcd:v3.6.15@sha256:", "etcd-snapshot"},
		"enrollments (the chart)": {"ghcr.io/blanketfish/port49:", "enrollments"},
	} {
		var cj doc
		if file == "backup-cronjob.yaml" {
			if err := yaml.Unmarshal([]byte(read(t, "deploy/helm/port49/examples/"+file)), &cj); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
		} else {
			cj = rendered
		}
		job := at(cj, "spec", "jobTemplate", "spec")
		p := at(job, "template", "spec")
		if kindOf(cj) != "CronJob" || str(at(cj, "spec", "concurrencyPolicy")) != "Forbid" {
			t.Errorf("%s: not a CronJob with concurrencyPolicy Forbid", file)
		}
		if str(at(job, "backoffLimit")) != "0" || str(at(p, "restartPolicy")) != "Never" {
			t.Errorf("%s: a failed run must stay failed (backoffLimit 0, restartPolicy Never)", file)
		}
		// Secret files are root-owned 0440: only fsGroup lets uid 65532 read them.
		if str(at(p, "securityContext", "fsGroup")) != "65532" || str(at(p, "securityContext", "runAsUser")) != "65532" {
			t.Errorf("%s: the pod's securityContext %v, want runAsUser and fsGroup 65532 so the Secret mounts are readable", file, at(p, "securityContext"))
		}
		inits := list(at(p, "initContainers"))
		var stale, writer = -1, -1
		for i, c := range inits {
			switch str(at(c, "name")) {
			case "stale-check":
				stale = i
				if !strings.HasPrefix(str(at(c, "image")), alpine) {
					t.Errorf("%s: stale-check is %s, want the pinned alpine", file, str(at(c, "image")))
				}
				script := str(at(c, "command", 2))
				if !strings.Contains(script, "/backup/"+w.name+".new") || !strings.Contains(script, "exit 1") {
					t.Errorf("%s: stale-check does not refuse /backup/%s.new: %q", file, w.name, script)
				}
			case "snapshot", "export":
				writer = i
				if !strings.HasPrefix(str(at(c, "image")), w.image) {
					t.Errorf("%s: the writer is %s, want %s...", file, str(at(c, "image")), w.image)
				}
				var parts []string
				for _, a := range append(list(at(c, "command")), list(at(c, "args"))...) {
					parts = append(parts, str(a))
				}
				joined := strings.Join(parts, " ")
				if strings.Contains(joined, "sh -c") || strings.Contains(joined, ">") {
					t.Errorf("%s: the writer uses a shell or a redirect: %s", file, joined)
				}
				if !strings.Contains(joined, "/backup/"+w.name+".new") {
					t.Errorf("%s: the writer does not write /backup/%s.new: %s", file, w.name, joined)
				}
				if w.name == "enrollments" && !strings.Contains(joined, "--out /backup/enrollments.new") {
					t.Errorf("%s: the export does not use --out: %s", file, joined)
				}
			}
		}
		if stale < 0 || writer < 0 || stale > writer {
			t.Errorf("%s: the stale-check must exist and run before the writer (stale %d, writer %d)", file, stale, writer)
		}
		fin := at(p, "containers", 0)
		script := str(at(fin, "command", 2))
		for _, want := range []string{"umask 077", "mv \"$new\" \"$dated\"", "-mtime +14 -delete", "/backup/" + w.name + ".new", "chmod 0600"} {
			if !strings.Contains(script, want) {
				t.Errorf("%s: the finish step lacks %q:\n%s", file, want, script)
			}
		}
		if !strings.HasPrefix(str(at(fin, "image")), alpine) || len(list(at(p, "containers"))) != 1 {
			t.Errorf("%s: the one main container is %s, want the pinned alpine", file, str(at(fin, "image")))
		}
		// Neither pod calls the API; the snapshot pod holds etcd's root key (review m-6).
		if at(p, "automountServiceAccountToken") != false {
			t.Errorf("%s: automountServiceAccountToken is %v, want false", file, at(p, "automountServiceAccountToken"))
		}
		for _, c := range append(inits, list(at(p, "containers"))...) {
			if at(c, "env") != nil {
				t.Errorf("%s: container %s sets env: secrets are files", file, str(at(c, "name")))
			}
			if at(c, "securityContext", "readOnlyRootFilesystem") != true {
				t.Errorf("%s: container %s has no readOnlyRootFilesystem: true (the backup steps write only to their volumes)", file, str(at(c, "name")))
			}
		}
	}
}

// The kind smoke's post-renderer (tests/kind/kindtest.OldRoot) rewrites the chart's own rendered
// init command. If the chart's text drifts from the pattern, the RED run of the fsGroup cell would
// stop meaning anything: this fails first.
func TestTheKindPostRendererMatchesTheChartsInitCommands(t *testing.T) {
	var all strings.Builder
	for _, d := range render(t, goRender, "") {
		if kindOf(d) == "StatefulSet" {
			b, err := yaml.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			all.Write(b)
		}
	}
	out, err := kindtest.OldRoot([]byte(all.String()))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out), "&& chmod g-w "); n != 2 {
		t.Errorf("the post-renderer rewrote %d init commands, want both pods'", n)
	}
	if strings.Contains(string(out), "go-rwx") {
		t.Error("an owner init survived the post-renderer: it would repair the walked directory and turn the RED run green")
	}
	if strings.Contains(string(out), "chmod 3770") {
		t.Error("a 3770 root survived the post-renderer")
	}
}

func TestTheEnrollmentsBackupWithoutAPasswordVerifierIsRefusedAtRenderOnTheGoRender(t *testing.T) {
	_, err := goRenderErr(t, baseValues(t, "backup: {enrollments: {enabled: true, claimName: backups}}\n")...)
	if err == nil || !strings.Contains(err.Error(), "no directory_password verifier") {
		t.Errorf("a CronJob that fails every night was rendered: %v", err)
	}
	if _, err := goRenderErr(t, baseValues(t, enrollmentsOn)...); err != nil {
		t.Errorf("a configured verifier was refused: %v", err)
	}
	if _, err := goRenderErr(t, baseValues(t, "")...); err != nil {
		t.Errorf("the default (no enrollments backup) was refused: %v", err)
	}
}

// A values file that still sets config.broker.broker.client_ca_file is refused at render with a message
// that says what is wrong and what to set; an identity of your own with a humans list renders.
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
	own := "config:\n  broker:\n    broker:\n      identity:\n        humans:\n          - {type: x509, trust_anchor_file: /etc/my-ca/ca.pem}\n"
	if _, err := goRenderErr(t, baseValues(t, own)...); err != nil {
		t.Errorf("a humans list of your own was refused: %v", err)
	}
}

func TestAnycastRefusalsOnTheGoRender(t *testing.T) {
	for _, c := range anycastRefusals {
		_, err := goRenderErr(t, baseValues(t, c.values)...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want a refusal naming %q, got %v", c.name, c.want, err)
		}
	}
	if _, err := goRenderErr(t, baseValues(t, anycastOn)...); err != nil {
		t.Errorf("the measured configuration was refused: %v", err)
	}
	if _, err := goRenderErr(t, baseValues(t, anycastOn+"port49d: {preStopSeconds: 15}\n")...); err != nil {
		t.Errorf("the boundary (15) was refused: %v", err)
	}
}

func TestAHalfDescribedPreviousEncryptionKeyIsRefusedAtRender(t *testing.T) {
	for name, v := range map[string]string{
		"no key file":   "encryption:\n  previous: {id: c0}\n",
		"the same id":   "encryption:\n  previous: {id: c1, key: old.key}\n",
		"the same file": "encryption:\n  id: e2\n  key: encryption.key\n  previous: {id: c1, key: encryption.key}\n",
	} {
		if _, err := goRenderErr(t, baseValues(t, v)...); err == nil || !strings.Contains(err.Error(), "encryption.previous") {
			t.Errorf("%s: want a refusal naming encryption.previous, got %v", name, err)
		}
	}
	if _, err := goRenderErr(t, baseValues(t, rotateOn)...); err != nil {
		t.Errorf("a rotation was refused: %v", err)
	}
}

// NOTES.txt tells the person who just installed how the issuing CA is made, in the one command that works, and only
// when the brokers issue. `issuance: {}` is an empty map, which a template takes for false: it is the documented way, so it is tested.
func TestTheNotesGiveTheIssuingCACommandOnlyWithIssuance(t *testing.T) {
	const command = "port49d key issuing-ca new --secret port49-issuing-ca | kubectl -n port49 create -f -"
	for name, c := range map[string]struct {
		extra string
		want  bool
	}{
		"issuance: {}":   {withIssuance("{}"), true},
		"with options":   {withIssuance("{require_hardware_key_touch: true}"), true},
		"issuance: null": {withIssuance("null"), false},
		"no issuance":    {"", false},
	} {
		notes := goNotes(t, baseValues(t, c.extra)...)
		if got := strings.Contains(notes, command); got != c.want {
			t.Errorf("%s: the notes name the command: %v, want %v:\n%s", name, got, c.want, notes)
		}
		if strings.Contains(notes, "copy-issuer") {
			t.Errorf("%s: the notes name copy-issuer.sh, which is gone", name)
		}
	}
}

// No PrometheusRule renders by default; with prometheusRule.enabled one does, holding the alert
// file's groups, and the labels the operator's Prometheus selects on (plan 12c, Task 5).
func TestPrometheusRuleIsOffByDefault(t *testing.T) {
	for _, d := range render(t, goRender, "") {
		if kindOf(d) == "PrometheusRule" {
			t.Fatalf("a PrometheusRule renders by default: %v", nameOf(d))
		}
	}
	docs := render(t, goRender, "prometheusRule: {enabled: true, labels: {release: kube-prometheus}}\n")
	r := one(t, docs, "PrometheusRule", "t")
	if str(at(r, "metadata", "labels", "release")) != "kube-prometheus" {
		t.Errorf("the rule's labels: %v", at(r, "metadata", "labels"))
	}
	var want struct {
		Groups []any `yaml:"groups"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "deploy/alerts/port49.rules.yaml")), &want); err != nil {
		t.Fatal(err)
	}
	got := list(at(r, "spec", "groups"))
	if len(want.Groups) == 0 || len(got) != len(want.Groups) {
		t.Fatalf("the rule holds %d groups, the file %d", len(got), len(want.Groups))
	}
	for i := range got {
		if str(at(got[i], "name")) != str(at(want.Groups[i], "name")) || len(list(at(got[i], "rules"))) != len(list(at(want.Groups[i], "rules"))) {
			t.Errorf("group %d differs from the file's", i)
		}
	}
}

// The rules key on up{job="port49d"} and up{job="port49-broker"}, so the chart that renders them also
// renders the PodMonitors that set those job names. Nothing renders by default (pre-beta fixes, Task 14).
func TestPodMonitorRendersWithTheRulesAndSetsTheJobs(t *testing.T) {
	for _, d := range render(t, goRender, "") {
		if kindOf(d) == "PodMonitor" {
			t.Fatalf("a PodMonitor renders by default: %v", nameOf(d))
		}
	}
	docs := render(t, goRender, "prometheusRule: {enabled: true, labels: {release: kube-prometheus}}\n"+inventoryOn(t))
	for component, job := range map[string]string{"port49d": "port49d", "broker": "port49-broker", "inventory": "port49-inventory"} {
		m := one(t, docs, "PodMonitor", "t-"+component)
		if str(at(m, "metadata", "labels", "release")) != "kube-prometheus" {
			t.Errorf("%s: the monitor's labels: %v", component, at(m, "metadata", "labels"))
		}
		if str(at(m, "spec", "selector", "matchLabels", "app.kubernetes.io/component")) != component {
			t.Errorf("%s: selector %v", component, at(m, "spec", "selector"))
		}
		eps := list(at(m, "spec", "podMetricsEndpoints"))
		if len(eps) != 1 || str(at(eps[0], "port")) != "metrics" {
			t.Fatalf("%s: endpoints %v, want one on the metrics port", component, eps)
		}
		found := false
		for _, r := range list(at(eps[0], "relabelings")) {
			if str(at(r, "targetLabel")) == "job" && str(at(r, "replacement")) == job {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no relabeling sets job to %s: %v", component, job, at(eps[0], "relabelings"))
		}
	}
}

// autoscaling.averageConnections is half the peak port49_connections per replica
// at target, to the nearest 50 (plan 12c decision 7): beehive's real-disk cell b
// peaked at 62 with one replica; the GCE pd-ssd target cells peaked at 7 and 11, which round to 0,
// so 50 stands as the floor (tests/lab/results/load-p49-gce-n2s16.us-central1-a.c.port49.internal.md).
func TestHPAAverageConnections(t *testing.T) {
	v := parseValuesFile(t, filepath.Join(chartDir, "values.yaml"))
	if got := str(at(at(v, "autoscaling"), "averageConnections")); got != "50" {
		t.Fatalf("autoscaling.averageConnections is %s, want 50", got)
	}
}

// The restore's delete Job fetches no package when it runs: a restore at 3am cannot depend on a mirror
// or on egress. etcd-init still installs etcdctl from the Alpine mirror (it runs once, at install, and
// needs a shell etcd's image lacks), and its header says so, and that the kind stack runs it in every
// kind run. No shipped etcd Job uses a YAML anchor: an operator editing one container must see each.
func TestTheEtcdJobsFetchNothingAtRunTime(t *testing.T) {
	del := read(t, "deploy/helm/port49/examples/velero/restore-unspent.yaml")
	if strings.Contains(del, "apk ") || strings.Contains(del, "image: alpine") {
		t.Error("the restore's delete Job installs a package at run time")
	}
	init := read(t, "deploy/helm/port49/examples/etcd/etcd-init-job.yaml")
	if strings.Contains(init, "UNVERIFIED") || !strings.Contains(init, "tests/kind/stack.go:244") ||
		!strings.Contains(init, "every kind run") || !strings.Contains(init, "at install time") {
		t.Error("etcd-init's header does not say the kind stack runs it and that it fetches etcdctl at install time")
	}
	for name, body := range map[string]string{"restore-unspent.yaml": del, "etcd-init-job.yaml": init} {
		if regexp.MustCompile(`[&*][a-z][a-z0-9-]*\b`).MatchString(strings.Join(yamlValues(body), "\n")) {
			t.Errorf("%s uses a YAML anchor or alias", name)
		}
	}
}

// yamlValues is each line of a YAML file outside its comments and its block scalars' shell text, enough
// to find an anchor (&name) or an alias (*name) in a mapping value.
func yamlValues(body string) []string {
	var out []string
	for _, ln := range strings.Split(body, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "#") || !strings.Contains(t, ":") || strings.Contains(t, "$") {
			continue
		}
		out = append(out, t)
	}
	return out
}

// ---- One example for every Secret the chart reads (External Secrets) ----

var esoFiles = []string{"external-secret.yaml", "external-secret-install.yaml", "external-secret-inventory.yaml"}

// exampleDocs decodes one example file.
func exampleDocs(t *testing.T, file string) []doc {
	t.Helper()
	return decodeDocs(t, file, []byte(read(t, "deploy/helm/port49/examples/"+file)))
}

// readmeValues is the first values.yaml block of the README's step 4: what an operator who follows it installs with.
func readmeValues(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile("(?s)```yaml title=\"values.yaml\"\n(    etcd:\n.*?)\n    ```").FindStringSubmatch(read(t, "deploy/helm/port49/README.md"))
	if m == nil {
		t.Fatal("the README has no values.yaml block that starts with etcd:")
	}
	var out []string
	for _, l := range strings.Split(m[1], "\n") {
		out = append(out, strings.TrimPrefix(l, "    "))
	}
	return strings.Join(out, "\n") + "\n"
}

// secretKeysTheChartReads is, for every Secret that a pod of the README's install mounts (with the inventory service on),
// the files in it that the rendered configs and the starting policy name: Secret name -> file names.
func secretKeysTheChartReads(t *testing.T) map[string]map[string]bool {
	t.Helper()
	dir := t.TempDir()
	policy, err := yaml.Marshal(map[string]any{"policy": read(t, "deploy/helm/port49/examples/policy.yaml"),
		"inventory": read(t, "deploy/helm/port49/examples/inventory.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	_, pub := signingKey(t)
	files := map[string]string{"1-readme.yaml": readmeValues(t), "2-policy.yaml": string(policy),
		"3-inventory.yaml": inventoryValues(t, map[string]any{"signingPublicKey": pub}), "4-issuance.yaml": withIssuance("{}"), "5-people.yaml": "broker:\n  signInCASecret: port49-sign-in-ca\n"}
	var paths []string
	for _, n := range []string{"1-readme.yaml", "2-policy.yaml", "3-inventory.yaml", "4-issuance.yaml", "5-people.yaml"} {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte(files[n]), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	docs := goRender(t, paths...)
	var text strings.Builder
	for _, d := range of(docs, "ConfigMap") {
		for _, v := range at(d, "data").(map[string]any) {
			text.WriteString(str(v) + "\n")
		}
	}
	out := map[string]map[string]bool{}
	for _, sts := range of(docs, "StatefulSet") {
		p := pod(sts)
		secretOf := map[string]string{}
		for _, v := range list(at(p, "volumes")) {
			if s := str(at(v, "secret", "secretName")); s != "" {
				secretOf[str(at(v, "name"))] = s
			}
		}
		for _, c := range containers(p) {
			for _, m := range list(at(c, "volumeMounts")) {
				s, ok := secretOf[str(at(m, "name"))]
				if !ok {
					continue
				}
				if out[s] == nil {
					out[s] = map[string]bool{}
				}
				re := regexp.MustCompile(regexp.QuoteMeta(strings.TrimSuffix(str(at(m, "mountPath")), "/")) + `/([A-Za-z0-9_.-]+)`)
				for _, f := range re.FindAllStringSubmatch(text.String(), -1) {
					out[s][f[1]] = true
				}
			}
		}
	}
	// The config names the issuing CA's folder and no file in it: the broker reads two files there (and, in a rotation,
	// three more), which the Secret needs.
	if out["port49-issuing-ca"] == nil {
		t.Fatal("the brokers don't mount the issuing CA's Secret with issuance on")
	}
	out["port49-issuing-ca"]["issuing-ca.pem"], out["port49-issuing-ca"]["issuing-ca.key"] = true, true
	return out
}

// anyKey stands in a Secret's keys for an ExternalSecret that takes every entry of one secret in the manager (dataFrom, extract): the
// files are whatever that secret holds.
const anyKey = "*"

// secretsExamplesMake is Secret name -> keys, from the ExternalSecrets of the given files.
func secretsExamplesMake(t *testing.T, files ...string) map[string]map[string]bool {
	t.Helper()
	out := map[string]map[string]bool{}
	for _, f := range files {
		for _, d := range exampleDocs(t, f) {
			if kindOf(d) != "ExternalSecret" {
				continue
			}
			name := str(at(d, "spec", "target", "name"))
			if name == "" {
				name = nameOf(d)
			}
			if out[name] == nil {
				out[name] = map[string]bool{}
			}
			for _, e := range list(at(d, "spec", "data")) {
				out[name][str(at(e, "secretKey"))] = true
			}
			if len(list(at(d, "spec", "dataFrom"))) > 0 {
				out[name][anyKey] = true
			}
		}
	}
	return out
}

// Every Secret the README's install reads, and every file in it, comes out of the External Secrets examples, and the
// examples make no Secret and no file that the chart doesn't read.
func TestEveryChartSecretHasAnExternalSecretExample(t *testing.T) {
	want := secretKeysTheChartReads(t)
	for _, s := range []string{"port49-device-keys", "port49-encryption", "port49-etcd-ca", "port49-etcd-port49d", "port49-etcd-broker",
		"port49-broker-tls", "port49-sign-in-ca", "port49-inventory", "port49-inventory-tls"} {
		if want[s] == nil {
			t.Errorf("the chart does not read %s with the README's values and the inventory service: the test's list is out of date", s)
		}
	}
	got := secretsExamplesMake(t, esoFiles...)
	for s, keys := range want {
		if s == "port49-device-keys" {
			continue // its keys are the policy's versions; checked below
		}
		for k := range keys {
			if !got[s][k] && !got[s][anyKey] {
				t.Errorf("no ExternalSecret makes %s with the file %s that the chart reads", s, k)
			}
		}
	}
	if len(got["port49-device-keys"]) == 0 {
		t.Error("no ExternalSecret makes port49-device-keys")
	}
	for s, keys := range got {
		if want[s] == nil {
			t.Errorf("an ExternalSecret makes %s, which the chart never reads", s)
			continue
		}
		for k := range keys {
			if k == anyKey {
				// every entry of one secret in the manager: only the issuing CA's Secret takes them so, since its files
				// (the next and the previous too) come and go with a rotation, without an edit of the ExternalSecret
				if s != "port49-issuing-ca" {
					t.Errorf("an ExternalSecret takes every entry of one secret into %s: only port49-issuing-ca does that", s)
				}
				continue
			}
			if s == "port49-device-keys" {
				if !versionedKey.MatchString(k) {
					t.Errorf("%s has the key %s, which is not <ref>_v<N>", s, k)
				}
				continue
			}
			if !want[s][k] {
				t.Errorf("an ExternalSecret puts %s in %s, but the chart reads only %v", k, s, want[s])
			}
		}
	}
	// the policy's one starting version must be in the example's Secret
	if !got["port49-device-keys"]["core_v1"] {
		t.Errorf("port49-device-keys lacks core_v1, which examples/policy.yaml names: %v", got["port49-device-keys"])
	}
}

// Each ExternalSecret: the namespaced store of external-secret.yaml, the Owner and Retain policies, and the refresh that
// suits the value. The encryption key is the one a refresh must never change under a running port49: its entry is read
// again only when the ExternalSecret is edited (refreshPolicy OnChange), so a changed value in the manager reaches no pod.
func TestEveryExternalSecretExampleIsSafe(t *testing.T) {
	n := 0
	seen := map[string]string{}
	for _, f := range esoFiles {
		for _, d := range exampleDocs(t, f) {
			switch kindOf(d) {
			case "ExternalSecret":
				n++
				name := nameOf(d)
				if str(d["apiVersion"]) != "external-secrets.io/v1" {
					t.Errorf("%s/%s: apiVersion %v", f, name, d["apiVersion"])
				}
				if str(at(d, "spec", "secretStoreRef", "kind")) != "SecretStore" || str(at(d, "spec", "secretStoreRef", "name")) != "port49-vault" {
					t.Errorf("%s/%s: store %v, want the SecretStore port49-vault of external-secret.yaml", f, name, at(d, "spec", "secretStoreRef"))
				}
				// No owner: deleting the ExternalSecret, `helm uninstall` or a helm upgrade without it must not delete the Secret, the encryption key's above all.
				if str(at(d, "spec", "target", "deletionPolicy")) != "Retain" || str(at(d, "spec", "target", "creationPolicy")) != "CreateOrMerge" {
					t.Errorf("%s/%s: target %v, want creationPolicy CreateOrMerge and deletionPolicy Retain", f, name, at(d, "spec", "target"))
				}
				// A template with metadata alone: ESO then copies no labels from the ExternalSecret (Argo CD's tracking label would make the Secret
				// look like its own and prune it) and still writes the data as it is (no template data, templateFrom, type or merge policy).
				tpl, _ := at(d, "spec", "target", "template").(map[string]any)
				if str(at(tpl, "metadata", "annotations", "argocd.argoproj.io/sync-options")) != "Prune=false" || len(tpl) != 1 || len(at(tpl, "metadata").(map[string]any)) != 1 {
					t.Errorf("%s/%s: target.template is %v, want only metadata.annotations with argocd.argoproj.io/sync-options: Prune=false", f, name, tpl)
				}
				if at(d, "metadata", "namespace") != nil {
					t.Errorf("%s/%s names a namespace: the example is applied with kubectl -n", f, name)
				}
				pairKey := map[string]string{}
				if from := list(at(d, "spec", "dataFrom")); len(from) > 0 {
					// The issuing CA's files are the fields of one secret in the manager, all of them at once, so a refresh can't mix two
					// versions, and next and previous come and go with a rotation without an edit of this ExternalSecret.
					ex, _ := at(from[0], "extract").(map[string]any)
					if str(at(d, "spec", "target", "name")) != "port49-issuing-ca" || len(from) != 1 || len(list(at(d, "spec", "data"))) != 0 ||
						str(ex["key"]) == "" || ex["rewrite"] != nil || ex["decodingStrategy"] != nil || ex["property"] != nil || ex["version"] != nil {
						t.Errorf("%s/%s: dataFrom is for port49-issuing-ca alone, as one extract of one key, with no rewrite, decodingStrategy, property or version: %v", f, name, from)
					}
					if k := str(ex["key"]); seen[k+"#*"] != "" {
						t.Errorf("%s/%s: reads %s, which %s reads too", f, name, k, seen[k+"#*"])
					} else {
						seen[k+"#*"] = name
					}
				}
				for _, e := range list(at(d, "spec", "data")) {
					if str(at(e, "remoteRef", "key")) == "" {
						t.Errorf("%s/%s: entry %v has no remote key", f, name, at(e, "secretKey"))
					}
					key, prop, sk := str(at(e, "remoteRef", "key")), str(at(e, "remoteRef", "property")), str(at(e, "secretKey"))
					wantProp := "value" // one field in the Vault secret
					if sk == "tls.crt" || sk == "tls.key" {
						// a certificate and its key are one Vault secret with two fields, written by one command, so a refresh can't mix two renewals
						wantProp = strings.ReplaceAll(sk, ".", "_")
					}
					if prop != wantProp {
						t.Errorf("%s/%s: entry %s has property %q, want %q", f, name, sk, prop, wantProp)
					}
					if at(e, "remoteRef", "version") != nil {
						t.Errorf("%s/%s: entry %s names a version: a Vault KV v2 version is the store's business", f, name, sk)
					}
					if seen[key+"#"+prop] != "" {
						t.Errorf("%s/%s: entry %s reads %s %s, which %s reads too", f, name, sk, key, prop, seen[key+"#"+prop])
					}
					seen[key+"#"+prop] = name + "/" + sk
					pairKey[sk] = key
					if sk == "encryption.key" || strings.HasPrefix(sk, "encryption-") {
						if str(at(e, "remoteRef", "decodingStrategy")) != "Base64" {
							t.Errorf("%s/%s: %s has decodingStrategy %q: the key is 32 raw bytes, which Vault can't hold as text, so it is stored as base64 and decoded here", f, name, sk, at(e, "remoteRef", "decodingStrategy"))
						}
					} else if at(e, "remoteRef", "decodingStrategy") != nil {
						t.Errorf("%s/%s: %s decodes its value, but it is text", f, name, sk)
					}
				}
				if c, k := pairKey["tls.crt"], pairKey["tls.key"]; c != k {
					t.Errorf("%s/%s: tls.crt is read from %s and tls.key from %s: one Vault secret holds both", f, name, c, k)
				}
				enc := str(at(d, "spec", "target", "name")) == "port49-encryption"
				policy, interval := str(at(d, "spec", "refreshPolicy")), str(at(d, "spec", "refreshInterval"))
				if enc && (policy != "OnChange" || len(list(at(d, "spec", "data"))) == 0) {
					t.Errorf("%s/%s: refreshPolicy %q, want OnChange: a refresh must never change the encryption key under a running port49", f, name, policy)
				}
				if !enc && policy != "" && policy != "Periodic" {
					t.Errorf("%s/%s: refreshPolicy %q, want the default, so that a renewed certificate or a new key version arrives", f, name, policy)
				}
				if !enc && interval == "" {
					t.Errorf("%s/%s has no refreshInterval", f, name)
				}
			case "SecretStore":
				if str(at(d, "spec", "provider", "vault", "version")) != "v2" || str(at(d, "spec", "provider", "vault", "path")) != "secret" {
					t.Errorf("%s: the store reads %v, want KV version v2 at the mount secret (the `vault kv put -mount=secret` of the commands)", f, at(d, "spec", "provider", "vault"))
				}
			case "ClusterSecretStore":
				t.Errorf("%s holds a ClusterSecretStore: the cluster-wide store is external-secret-clusterstore.yaml only", f)
			}
		}
	}
	if n < 10 {
		t.Errorf("the examples hold %d ExternalSecrets, want one for each of the 10 Secrets", n)
	}
	// the cluster-wide option can serve any of them: its ExternalSecret names a ClusterSecretStore with conditions (checked above)
}

// The cluster-wide example is the same device-keys ExternalSecret as external-secret.yaml, apart from where it is and which store it names.
func TestTheClusterStoreExampleReadsTheSameDeviceKeys(t *testing.T) {
	pick := func(file string) doc {
		for _, d := range exampleDocs(t, file) {
			if kindOf(d) == "ExternalSecret" {
				return d
			}
		}
		t.Fatalf("%s has no ExternalSecret", file)
		return nil
	}
	a, b := pick("external-secret.yaml"), pick("external-secret-clusterstore.yaml")
	if !reflect.DeepEqual(at(a, "spec", "data"), at(b, "spec", "data")) || !reflect.DeepEqual(at(a, "spec", "target"), at(b, "spec", "target")) {
		t.Errorf("the cluster-store example reads %v into %v, but external-secret.yaml reads %v into %v",
			at(b, "spec", "data"), at(b, "spec", "target"), at(a, "spec", "data"), at(a, "spec", "target"))
	}
}

// The commented second key of the rotation is what people uncomment, so it carries the same decoding as the first.
func TestTheCommentedRotationEntryDecodesBase64Too(t *testing.T) {
	lines := strings.Split(read(t, "deploy/helm/port49/examples/external-secret-install.yaml"), "\n")
	found := false
	for i, l := range lines {
		if strings.Contains(l, "# - secretKey: encryption-e2") {
			found = true
			if i+1 >= len(lines) || !strings.Contains(lines[i+1], "remoteRef:") || !strings.Contains(lines[i+1], "decodingStrategy: Base64") {
				t.Errorf("the commented encryption-e2 entry has no decodingStrategy: Base64 on its remoteRef line: %q", lines[i+1])
			}
		}
	}
	if !found {
		t.Error("external-secret-install.yaml has no commented encryption-e2 entry")
	}
}

// The chart sets broker.issuing_ca_dir itself. A value of one's own, an empty one too, would have the brokers read their state_dir, and start with no
// CA or with a CA each of their own.
func TestAnIssuingCADirInTheValuesIsRefusedAtRender(t *testing.T) {
	for name, v := range map[string]string{"empty": "\"\"", "another folder": "/etc/elsewhere"} {
		_, err := goRenderErr(t, baseValues(t, "config:\n  broker:\n    broker:\n      issuing_ca_dir: "+v+"\n")...)
		if err == nil || !strings.Contains(err.Error(), "config.broker.broker.issuing_ca_dir is set") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
