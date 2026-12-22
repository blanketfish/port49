package helm

import (
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/docblocks"
)

// The Helm install guide's "How people sign in" part gives one values block for OIDC and one for a directory
// password. A reader who adds one of them, and leaves ca.crt out of the Secret port49-broker-tls as the guide
// says, must get a broker config that loads: no x509 entry (its trust anchor is that missing file), and issuance
// on. The guide's other claim is checked as text: it says to delete `username:` from the policy.
func checkSignInChoices(t *testing.T, r renderer) {
	readme := read(t, "deploy/helm/port49/README.md")
	i := strings.Index(readme, "### How people sign in")
	if i < 0 {
		t.Fatal("the Helm install guide has no \"### How people sign in\" part")
	}
	part := readme[i:]
	if j := strings.Index(part, "\n## "); j >= 0 {
		part = part[:j]
	}
	var oidc, password string
	for _, b := range docblocks.Lang(part, "yaml") {
		switch {
		case b.Title != "values.yaml":
			t.Errorf("the block at line %d is titled %q, want values.yaml", b.Line, b.Title)
		case strings.Contains(b.Body, "type: oidc"):
			oidc = b.Body
		case strings.Contains(b.Body, "directory_password"):
			password = b.Body
		}
	}
	if oidc == "" || password == "" {
		t.Fatalf("the sign-in part needs a values block for OIDC and one for directory password (OIDC %v, password %v)", oidc != "", password != "")
	}
	flat := strings.ToLower(strings.Join(strings.Fields(part), " "))
	for _, want := range []string{"leave `ca.crt` out", "delete `username:` from every subject"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the sign-in part does not say %q", want)
		}
	}
	for name, values := range map[string]string{"oidc": oidc, "directory password": password} {
		var v map[string]any
		if err := yaml.Unmarshal([]byte(values), &v); err != nil {
			t.Fatal(err)
		}
		brokerCfg := v["config"].(map[string]any)["broker"].(map[string]any)["broker"].(map[string]any)
		if name == "directory password" {
			// the guide has the reader add the directory block from The directory page
			var block string
			for _, b := range docblocks.Lang(read(t, "docs/site/install/sign-in/directory.md"), "yaml") {
				if strings.Contains(b.Body, "servers:") && strings.Contains(b.Body, "directory:") {
					block = b.Body
				}
			}
			var d map[string]any
			if err := yaml.Unmarshal([]byte(block), &d); err != nil || d["broker"] == nil {
				t.Fatalf("no broker.directory block on the directory page: %v", err)
			}
			mergeInto(brokerCfg, d["broker"].(map[string]any))
		}
		// ci/values.yaml sets a certificate_status for the trial's sake; a reader who has no certificate sign-in
		// has set none, and the broker refuses one without an x509 entry.
		brokerCfg["certificate_status"] = nil
		body, _ := yaml.Marshal(v)
		extra := string(body)
		tr := newTree(t)
		tr.write("/etc/port49/directory/ca.pem", "not-a-real-pem\n", 0o440)
		tr.write("/etc/port49/directory/svc-port49.keytab", "not-a-real-keytab\n", 0o440)
		tr.write("/etc/port49/directory/krb5.conf", "[libdefaults]\n", 0o440)
		_, b := tr.load(render(t, r, extra))
		if b.Broker == nil || b.Broker.Identity == nil || b.Broker.Identity.Issuance == nil {
			t.Errorf("%s: the broker has no issuance", name)
		}
		if b.Broker != nil && b.Broker.Identity != nil && b.Broker.Identity.X509AnchorFile != "" {
			t.Errorf("%s: the broker still trusts %s, a file the guide tells the reader not to make", name, b.Broker.Identity.X509AnchorFile)
		}
	}
}

// Step 5 of the Helm guide makes local copies of both configs with sed, so that `port49d store-roles` finds the
// etcd files on the reader's computer. No path inside the pod may be left, or the command stops with "no such
// file". A path the chart adds later fails this test, and the guide gets another replacement.
func checkRolesStepRewritesEveryEtcdPath(t *testing.T, r renderer) {
	readme := read(t, "deploy/helm/port49/README.md")
	i := strings.Index(readme, "## 5. Give port49 its etcd roles")
	j := strings.Index(readme, "## 6. Start port49")
	if i < 0 || j < i {
		t.Fatal("the Helm guide has no step 5 before step 6")
	}
	step := readme[i:j]
	docs := render(t, r, "")
	for file, want := range map[string]struct{ cm, key string }{
		"port49d":       {"t-port49d", "port49d.yaml"},
		"port49-broker": {"t-broker", "port49-broker.yaml"},
	} {
		// the yq line of this file, and the sed replacements that follow it
		start := strings.Index(step, `.data."`+want.key+`"`)
		if start < 0 {
			t.Fatalf("step 5 does not pick %s out of its ConfigMap", want.key)
		}
		block := step[start:]
		if end := strings.Index(block, "> "+want.key); end >= 0 {
			block = block[:end]
		}
		subs := regexp.MustCompile(`s#([^#]+)#([^#]+)#`).FindAllStringSubmatch(block, -1)
		if len(subs) == 0 {
			t.Fatalf("%s: step 5 has no sed replacements", file)
		}
		text := str(at(one(t, docs, "ConfigMap", want.cm), "data", want.key))
		for _, m := range subs {
			text = strings.ReplaceAll(text, m[1], strings.ReplaceAll(m[2], "$HOME", "/home/x"))
		}
		for _, l := range strings.Split(text, "\n") {
			if strings.Contains(l, "/etc/port49/etcd") {
				t.Errorf("%s: after step 5's replacements this line still names a path inside the pod: %s", file, strings.TrimSpace(l))
			}
		}
	}
}
