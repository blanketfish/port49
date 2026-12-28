package ci

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Helm README is the install page and the troubleshooting page; the pages hold only the include, so the facts are checked in the README.
func TestTheHelmReadmeSaysWhatTheIssuingCASecretNeeds(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "helm", "port49", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"port49d key issuing-ca new | kubectl -n port49 create -f -", "--set broker.replicas=3",
		"Don't restart the brokers that still run", "forget-issuing-ca.sh", "If the Secret exists already, `kubectl` refuses"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the Helm README does not say %q", want)
		}
	}
	if strings.Contains(string(b), "copy-issuer") {
		t.Error("the Helm README still names copy-issuer.sh")
	}
}

// The issuing CA as a Secret: each string is a fact the page owes its reader.
func init() {
	mustSay["operate/keys/issuing-ca.md"] = append(mustSay["operate/keys/issuing-ca.md"],
		"port49d key issuing-ca stage", "port49d key issuing-ca switch", "port49d key issuing-ca finish", "forget-issuing-ca.sh",
	)
	mustSay["install/secret-managers.md"] = append(mustSay["install/secret-managers.md"],
		"port49-issuing-ca", "Who can read these Secrets", "-cas=0", "vault kv put", "issuing-ca-previous.pem",
	)
	mustSay["install/sign-in/which-one-is-yours.md"] = append(mustSay["install/sign-in/which-one-is-yours.md"],
		"A stolen CA key is not limited by a touch",
	)
	mustSay["install/velero.md"] = append(mustSay["install/velero.md"], "issuing CA's key")
}

// kubectl replace --force copies its standard input into a file in the temporary folder before it deletes and creates; the CA's key must not go
// through it. A lost CA is made with a delete, then a create, which stream.
func TestNoPageOrCellPutsTheIssuingCAKeyThroughReplaceForce(t *testing.T) {
	for _, dir := range []string{"docs/site", "deploy/helm", "tests/kind", "internal/port49d"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, filepath.FromSlash(dir)), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(p, "_test.go") && strings.Contains(p, "tests/ci") {
				return err
			}
			if ext := filepath.Ext(p); ext != ".md" && ext != ".go" && ext != ".yaml" && ext != ".sh" && ext != ".tpl" {
				return nil // no file that holds a key is read
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			text := string(b)
			if strings.Contains(text, "replace --force") || strings.Contains(text, `"replace", "--force"`) {
				t.Errorf("%s puts a key through kubectl replace --force", p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
