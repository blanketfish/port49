package helm

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// extraObjects: manifests that the release renders (each through tpl), so that an ExternalSecret, a SecretStore or a Certificate can live in the
// same values.yaml under Argo CD or Flux. A map is one manifest; a string is one too, and may be a template whole.
const extraOn = `extraObjects:
  - apiVersion: external-secrets.io/v1
    kind: ExternalSecret
    metadata: {name: "{{ .Release.Name }}-es"}
    spec:
      target:
        template:
          data:
            pw: "{{` + "`{{ .password }}`" + `}}"
  - |
    apiVersion: v1
    kind: ConfigMap
    metadata:
      name: {{ .Release.Name }}-from-a-string
      namespace: {{ .Release.Namespace }}
    data:
      a: "{{` + "`{{ .kept }}`" + `}}"
`

func checkExtraObjects(t *testing.T, r renderer) {
	for _, d := range render(t, r, "") {
		if strings.Contains(nameOf(d), "-es") || strings.Contains(nameOf(d), "from-a-string") {
			t.Errorf("%s %s renders with no extraObjects", kindOf(d), nameOf(d))
		}
	}
	docs := render(t, r, extraOn)
	es := one(t, docs, "ExternalSecret", "t-es")
	if got := str(at(es, "spec", "target", "template", "data", "pw")); got != "{{ .password }}" {
		t.Errorf("the escaped template of the ExternalSecret rendered as %q, want {{ .password }} (a user's own braces survive with {{`{{ .x }}`}})", got)
	}
	cm := one(t, docs, "ConfigMap", "t-from-a-string")
	if str(at(cm, "metadata", "namespace")) != "port49" || str(at(cm, "data", "a")) != "{{ .kept }}" {
		t.Errorf("the manifest given as a string rendered as %v", cm)
	}
	// the chart's own objects are still all there
	one(t, docs, "StatefulSet", "t-port49d")
}

// Nothing in the chart is a hook or a Job, so on a first install the pods wait for a Secret that External Secrets Operator hasn't made yet
// (the kubelet retries the mount) and start when it appears; nothing fails in between. The one CronJob is off unless asked for.
func checkNoHooksAndNoJobs(t *testing.T, r renderer) {
	docs := render(t, r, enrollmentsOn+inventoryOn(t)+extraOn)
	for _, d := range docs {
		ann, _ := at(d, "metadata", "annotations").(map[string]any)
		for k := range ann {
			if strings.HasPrefix(k, "helm.sh/hook") {
				t.Errorf("%s %s is a Helm hook (%s)", kindOf(d), nameOf(d), k)
			}
		}
		if kindOf(d) == "Job" {
			t.Errorf("the chart renders the Job %s", nameOf(d))
		}
		if kindOf(d) == "StatefulSet" {
			for _, v := range list(at(pod(d), "volumes")) {
				if at(v, "secret", "optional") == true {
					t.Errorf("%s mounts the Secret %v as optional: the pod would start without it", nameOf(d), at(v, "secret", "secretName"))
				}
			}
		}
	}
}

// examples/values-external-secrets.yaml is the kubectl examples (external-secret*.yaml) as extraObjects: the same objects, so that either way gives the
// same cluster.
func TestTheExtraObjectsExampleIsTheKubectlExamples(t *testing.T) {
	norm := func(d doc) string { b, _ := yaml.Marshal(d); return string(b) }
	want := map[string]string{}
	for _, f := range esoFiles {
		for _, d := range exampleDocs(t, f) {
			want[kindOf(d)+"/"+nameOf(d)] = norm(d)
		}
	}
	var v struct {
		ExtraObjects []doc `yaml:"extraObjects"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "deploy/helm/port49/examples/values-external-secrets.yaml")), &v); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range v.ExtraObjects {
		got[kindOf(d)+"/"+nameOf(d)] = norm(d)
	}
	if len(want) != 9 {
		t.Fatalf("the kubectl examples hold %d objects, want the store and eight ExternalSecrets", len(want))
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s differs between the kubectl example and values-external-secrets.yaml:\n%s\nvs\n%s", k, w, got[k])
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("values-external-secrets.yaml has %s, which no kubectl example has", k)
		}
	}
}

func checkExtraObjectsExample(t *testing.T, r renderer) {
	docs := render(t, r, read(t, "deploy/helm/port49/examples/values-external-secrets.yaml"))
	if n := len(of(docs, "ExternalSecret")); n != 8 {
		t.Errorf("%d ExternalSecrets rendered, want 8", n)
	}
	one(t, docs, "SecretStore", "port49-vault")
}
