package helm

import (
	"strings"
	"testing"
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
