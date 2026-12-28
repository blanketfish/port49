package helm

import (
	"strings"
	"testing"
)

const issuingCAMount = "/etc/port49/issuing-ca"

// withIssuance is the values that turn issuance on, with what the key `issuance` holds written as the YAML text.
func withIssuance(issuance string) string {
	return "config:\n  broker:\n    broker:\n      identity:\n        issuance: " + issuance + "\n"
}

// issuingCAParts finds the broker's volume, mount and setting for the issuing CA.
func issuingCAParts(t *testing.T, docs []doc) (volume, mount any, dir string) {
	t.Helper()
	p := pod(one(t, docs, "StatefulSet", "t-broker"))
	for _, v := range list(at(p, "volumes")) {
		if str(at(v, "name")) == "issuing-ca" {
			volume = v
		}
	}
	for _, m := range list(at(p, "containers", 0, "volumeMounts")) {
		if str(at(m, "name")) == "issuing-ca" {
			mount = m
		}
	}
	return volume, mount, str(at(cfg(t, docs, "broker"), "broker", "issuing_ca_dir"))
}

// The brokers get the issuing CA from a Secret when they issue, and only then. `issuance: {}` is an empty map, which a
// template takes for false, so it is tested here on purpose; so is `issuance: null`.
func checkIssuingCASecret(t *testing.T, r renderer) {
	for name, c := range map[string]struct {
		extra string
		want  bool
	}{
		"issuance: {}":                    {withIssuance("{}"), true},
		"issuance with options":           {withIssuance("{require_hardware_key_touch: true}"), true},
		"issuance: null":                  {withIssuance("null"), false},
		"no issuance":                     {"", false},
		"an identity without issuance":    {"config:\n  broker:\n    broker:\n      identity:\n        humans: []\n", false},
		"a broker block without identity": {"config:\n  broker:\n    broker:\n      batch_max: 50\n", false},
	} {
		docs := render(t, r, c.extra)
		volume, mount, dir := issuingCAParts(t, docs)
		if !c.want {
			if volume != nil || mount != nil || dir != "" {
				t.Errorf("%s: the broker mounts the issuing CA (%v, %v, %q) though it issues nothing", name, volume, mount, dir)
			}
			continue
		}
		if str(at(volume, "secret", "secretName")) != "port49-issuing-ca" || str(at(volume, "secret", "defaultMode")) != "288" {
			t.Errorf("%s: the volume is %v, want the Secret port49-issuing-ca with defaultMode 288 (0440)", name, volume)
		}
		// A Secret that must be there: with optional, a restart after someone deleted it starts a broker without a CA,
		// it becomes ready, and the rolling restart goes on to the next one.
		secret, _ := at(volume, "secret").(map[string]any)
		if _, has := secret["optional"]; has {
			t.Errorf("%s: the issuing CA's Secret is optional: a restart without it would start a broker with no CA", name)
		}
		if str(at(mount, "mountPath")) != issuingCAMount || at(mount, "readOnly") != true || at(mount, "subPath") != nil {
			t.Errorf("%s: the mount is %v, want %s read-only with no subPath", name, mount, issuingCAMount)
		}
		if dir != issuingCAMount {
			t.Errorf("%s: broker.issuing_ca_dir is %q, want %s", name, dir, issuingCAMount)
		}
		// No other pod gets it: not port49d, not the enrollments CronJob.
		for _, d := range docs {
			if nameOf(d) == "t-broker" && kindOf(d) == "StatefulSet" {
				continue
			}
			for _, v := range list(at(pod(d), "volumes")) {
				if str(at(v, "secret", "secretName")) == "port49-issuing-ca" {
					t.Errorf("%s: %s %s mounts the issuing CA's Secret", name, kindOf(d), nameOf(d))
				}
			}
			for _, v := range list(at(d, "spec", "jobTemplate", "spec", "template", "spec", "volumes")) {
				if str(at(v, "secret", "secretName")) == "port49-issuing-ca" {
					t.Errorf("%s: the CronJob %s mounts the issuing CA's Secret", name, nameOf(d))
				}
			}
		}
	}
	// The enrollments CronJob renders with issuance on and has none of it.
	docs := render(t, r, enrollmentsOn+"        issuance: {}\n")
	for _, d := range of(docs, "CronJob") {
		spec := at(d, "spec", "jobTemplate", "spec", "template", "spec")
		for _, v := range list(at(spec, "volumes")) {
			if strings.Contains(str(at(v, "name")), "issuing-ca") {
				t.Errorf("the CronJob %s has the volume %v", nameOf(d), at(v, "name"))
			}
		}
		for _, c := range containers(spec) {
			for _, m := range list(at(c, "volumeMounts")) {
				if strings.Contains(str(at(m, "name"))+str(at(m, "mountPath")), "issuing-ca") {
					t.Errorf("the CronJob %s mounts %v", nameOf(d), m)
				}
			}
		}
	}
	if len(of(docs, "CronJob")) == 0 {
		t.Error("no CronJob rendered to check")
	}
	// The name is the value's.
	docs = render(t, r, withIssuance("{}")+"broker: {issuingCA: {existingSecret: my-ca}}\n")
	if v, _, _ := issuingCAParts(t, docs); str(at(v, "secret", "secretName")) != "my-ca" {
		t.Errorf("broker.issuingCA.existingSecret is not the volume's Secret: %v", v)
	}
}

// The rendered config, with the folder, loads (the folder need not be there).
func checkIssuingCAConfigLoads(t *testing.T, r renderer) {
	raw := read(t, "deploy/helm/port49/examples/values-issuance.yaml")
	_, b := newTree(t).load(render(t, r, raw))
	if b.Broker == nil || !strings.HasSuffix(b.Broker.IssuingCADir, issuingCAMount) {
		t.Fatalf("the broker does not load with issuing_ca_dir %s", issuingCAMount)
	}
}

// Every CA that decides who signs in is one Secret, broker.signInCASecret, and the pod mounts only the keys that the config names. Each of them
// has to be there (no `optional`, so a Secret without one makes the pod wait, and the events name the Secret and the key). Naming one with no
// Secret is refused at render. broker.tls.existingSecret is the HTTPS certificate alone.
func checkSignInCASecret(t *testing.T, r renderer) {
	items := func(docs []doc) (name string, keys []string, optional bool, mount string) {
		p := pod(one(t, docs, "StatefulSet", "t-broker"))
		for _, v := range list(at(p, "volumes")) {
			if str(at(v, "name")) == "sign-in-ca" {
				name = str(at(v, "secret", "secretName"))
				_, optional = at(v, "secret").(map[string]any)["optional"]
				for _, it := range list(at(v, "secret", "items")) {
					keys = append(keys, str(at(it, "key")))
				}
			}
		}
		for _, m := range list(at(p, "containers", 0, "volumeMounts")) {
			if str(at(m, "name")) == "sign-in-ca" {
				mount = str(at(m, "mountPath"))
			}
		}
		return
	}
	// the chart's own anchor, from the Secret named
	docs := render(t, r, "broker:\n  signInCASecret: sign-in\n")
	name, keys, optional, mount := items(docs)
	if name != "sign-in" || strings.Join(keys, " ") != "people-ca.pem" || optional || mount != "/etc/port49/sign-in-ca" {
		t.Errorf("with signInCASecret the volume is %q keys %v optional %v mount %q, want sign-in, [people-ca.pem], not optional, /etc/port49/sign-in-ca", name, keys, optional, mount)
	}
	// OIDC with a private CA, no certificate sign-in: only idp-ca.pem is named, so only it is mounted
	oidc := "broker:\n  signInCASecret: sign-in\nconfig:\n  broker:\n    broker:\n      identity:\n        humans:\n" +
		"          - {type: oidc, issuer: https://idp.example.com, client_id: x, principal_claim: email, principal_domains: [example.com], ca_file: /etc/port49/sign-in-ca/idp-ca.pem}\n"
	_, keys, _, _ = items(render(t, r, oidc))
	if strings.Join(keys, " ") != "idp-ca.pem" {
		t.Errorf("an OIDC verifier with a private CA mounts %v, want only idp-ca.pem", keys)
	}
	// the HTTPS Secret holds the certificate alone: nothing the config names is under its mount
	for _, d := range docs {
		if kindOf(d) == "ConfigMap" && strings.Contains(strings.Join(strings.Fields(str(at(d, "data", "port49-broker.yaml"))), " "), "/etc/port49/broker/ca.crt") {
			t.Error("the broker config names ca.crt in the HTTPS Secret's mount")
		}
	}
}
