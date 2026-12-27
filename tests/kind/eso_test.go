//go:build kind

package kind

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// Cell eso_inventory: on a cluster whose chart Secrets the shipped examples made (the stack did it before any pod started), the
// two Secrets of the inventory service come from external-secret-inventory.yaml too, and the service, started alone as the page
// "Devices from NetBox or Nautobot" starts it, signs and publishes a list from the recorded NetBox. The login before it
// (eso_login) is the chart's own Secrets at work: port49d and the broker could not start without them.
func (s *smoke) cellESOInventory(t *testing.T) {
	nb := shapetest.NewNetBox(t, s.gateway, "18443")
	nb.Serve(2, s.gateway)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signing, public, err := edkey.EncodeEd25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	s.fillFromExamples(map[string]map[string]string{
		"port49-inventory": {"signing.key": s.writeTemp("signing.key", string(signing), 0o600),
			"source-token":  s.writeTemp("source-token", shapetest.NetBoxToken, 0o600),
			"source-ca.pem": s.writeTemp("source-ca.pem", string(nb.CA), 0o600)},
		"port49-inventory-tls": {"tls.crt": s.pkiFile("etcd/port49-inventory.pem"), "tls.key": s.pkiFile("etcd/port49-inventory-key.pem")},
	}, "external-secret-inventory.yaml")

	values, err := shapetest.WithNetBox(readFile(t, filepath.Join(s.root, "deploy", "helm", "port49", "examples", "values-inventory.yaml")), nb.URL)
	if err != nil {
		t.Fatal(err)
	}
	s.install("-f", s.writeTemp("values-inventory.yaml", values+"  state: {storageClassName: "+scName+"}\n", 0o600),
		"--set-file", "inventoryService.signingPublicKey="+s.writeTemp("signing.pub", string(public), 0o600),
		"--set", "inventoryService.startOnly=true")
	s.c.Kubectl("-n", ns, "rollout", "status", "statefulset/"+release+"-inventory", "--timeout=6m")
	shapetest.WaitFor(t, "the inventory service to publish a bundle", 3*time.Minute, func() bool {
		out, err := s.c.KubectlTry("", "-n", ns, "logs", release+"-inventory-0")
		return err == nil && strings.Contains(out, "published bundle")
	})
}

// Cell eso_encryption_key: what `refreshPolicy: OnChange` does to the encryption key's Secret, measured on the operator the Makefile pins.
//  1. A value changed in the store does not reach the Secret by itself. A control makes the wait mean something: the etcd CA's ExternalSecret
//     (the shipped one, with only its interval cut to 10 s) takes the change made at the same moment, and only then is the encryption
//     Secret looked at, 30 s later.
//  2. An edit of the ExternalSecret that adds a second entry, as the rotation does, brings the new file into the Secret and leaves the
//     first file's bytes as they were (the store has its first value back by then, so the edit changes nothing else).
//
// Values are compared by hash and never printed.
func (s *smoke) cellESOEncryptionKey(t *testing.T) {
	const enc, ca = "port49-encryption", "port49-etcd-ca"
	const encRemote, caRemote, e2Remote = "port49/encryption/c1", "port49/etcd/ca", "port49/encryption/e2"
	hash := func(secret, key string) string {
		out := s.c.Kubectl("-n", ns, "get", "secret", secret, "-o", "jsonpath={.data."+strings.ReplaceAll(key, ".", `\.`)+"}")
		h := sha256.Sum256([]byte(out))
		return hex.EncodeToString(h[:])
	}
	random := func() string {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b)
	}
	keyNames := func() string {
		return s.c.Kubectl("-n", ns, "get", "secret", enc, "-o", `go-template={{range $k, $v := .data}}{{$k}} {{end}}`)
	}
	original, caBefore := hash(enc, "encryption.key"), hash(ca, "ca.crt")
	firstValue, caValue := s.esoData[encRemote], s.esoData[caRemote]

	s.c.Kubectl("-n", ns, "patch", "externalsecret", ca, "--type", "merge", "-p", `{"spec":{"refreshInterval":"10s"}}`)
	s.setStoreValue(encRemote, random())
	s.setStoreValue(caRemote, caValue+"\n") // a certificate file with one more newline: the control's change
	shapetest.WaitFor(t, "the control ExternalSecret (10 s) to take the change made in the store", 3*time.Minute, func() bool {
		return hash(ca, "ca.crt") != caBefore
	})
	time.Sleep(30 * time.Second)
	if hash(enc, "encryption.key") != original {
		t.Fatal("a value changed in the store reached the encryption key's Secret with no edit of its ExternalSecret: OnChange does not hold")
	}

	// The rotation's edit: the same ExternalSecret with a second entry. The store has the first key's value back,.
	s.setStoreValue(encRemote, firstValue)
	s.esoData[e2Remote] = random()
	s.applyStore()
	ex, err := ParseESOExample("external-secret-install.yaml", []byte(readFile(t, filepath.Join(s.root, "deploy", "helm", "port49", "examples", "external-secret-install.yaml"))))
	if err != nil {
		t.Fatal(err)
	}
	var edited string
	for _, m := range ex.ExternalSecrets {
		var d map[string]any
		if err := json.Unmarshal(m, &d); err != nil {
			t.Fatal(err)
		}
		if d["metadata"].(map[string]any)["name"] != enc {
			continue
		}
		spec := d["spec"].(map[string]any)
		spec["data"] = append(spec["data"].([]any), map[string]any{"secretKey": "encryption-e2",
			"remoteRef": map[string]any{"key": e2Remote, "property": "value"}})
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		edited = string(b)
	}
	if edited == "" {
		t.Fatalf("external-secret-install.yaml has no ExternalSecret %s", enc)
	}
	if _, err := s.c.KubectlTry(edited, "-n", ns, "apply", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	shapetest.WaitFor(t, "the second entry to reach the Secret after the edit", 3*time.Minute, func() bool {
		return strings.Contains(keyNames(), "encryption-e2")
	})
	if hash(enc, "encryption.key") != original {
		t.Error("the first key's bytes changed when the second entry was added")
	}
	if hash(enc, "encryption-e2") == original {
		t.Error("the second entry holds the first key's bytes")
	}
}
