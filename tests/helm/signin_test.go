package helm

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/docblocks"
)

// The Helm install guide's "How people sign in" part gives one values block for OIDC and one for a directory
// password. A reader who adds one of them, and leaves ca.crt out of the Secret port49-broker-tls as the guide
// says, must get a broker config that loads: no certificate entry (its trust anchor is that missing file), and issuance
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
	for _, want := range []string{"a private ca of your provider goes in `port49-sign-in-ca`", "delete `username:` from every subject"} {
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
			for _, b := range docblocks.Lang(read(t, "docs/site/install/sign-in/groups.md"), "yaml") {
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
		// has set none, and the broker refuses one without a certificate entry.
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

// Step 5 of the Helm guide writes stores.yaml, the one file `port49d store-roles` reads there. It must have the shape
// store-roles accepts, name both etcd users' certificates, and those must be the certificates step 3 puts in the
// Secrets that the pods log in to etcd with: a role for another certificate's name leaves port49d unable to start.
func checkRolesStepNamesThePodsCertificates(t *testing.T, r renderer) {
	readme := read(t, "deploy/helm/port49/README.md")
	i := strings.Index(readme, "## 5. Give port49 its etcd roles")
	j := strings.Index(readme, "## 6. Start port49")
	if i < 0 || j < i {
		t.Fatal("the Helm guide has no step 5 before step 6")
	}
	var file string
	for _, b := range docblocks.Lang(readme[i:j], "sh") {
		if m := regexp.MustCompile(`(?s)cat > stores\.yaml <<EOF\n(.*?)\nEOF\n`).FindStringSubmatch(b.Body); m != nil {
			file = m[1]
		}
	}
	if file == "" {
		t.Fatal("step 5 does not write stores.yaml")
	}
	// store-roles reads the files the block names
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "port49-pki"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"etcd-ca.pem", "port49d.pem", "port49d-key.pem", "port49-broker.pem", "port49-broker-key.pem"} {
		if err := os.WriteFile(filepath.Join(home, "port49-pki", f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file = strings.ReplaceAll(file, "$HOME", home)
	s, err := config.StoresBlocks([]byte(file))
	if err != nil {
		t.Fatalf("store-roles would refuse step 5's stores.yaml: %v", err)
	}
	e := s.Directory.Etcd
	if e == nil || e.Port49d.CertFile == "" || e.Broker.CertFile == "" {
		t.Fatal("step 5's stores.yaml must name port49d's and the broker's certificates")
	}
	for secret, cert := range map[string]string{"port49-etcd-port49d": e.Port49d.CertFile, "port49-etcd-broker": e.Broker.CertFile} {
		want := `secret generic ` + secret + ` \\\n +--from-file=tls\.crt="` + regexp.QuoteMeta(strings.ReplaceAll(cert, home, "$HOME")) + `"`
		if !regexp.MustCompile(want).MatchString(readme[:i]) {
			t.Errorf("step 5 reads %s for the Secret %s, and step 3 does not make that Secret from the same file", cert, secret)
		}
	}
}
