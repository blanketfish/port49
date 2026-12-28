//go:build kind

package kind

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
//  1. A value changed in the store does not reach the Secret by itself. Both ExternalSecrets are cut to a 10 s interval first, the encryption key's
//     too, so that only OnChange can hold it: with refreshPolicy Periodic this cell fails. The etcd CA's ExternalSecret (otherwise as shipped) is the
//     control: it takes the change made at the same moment, and only then is the encryption Secret looked at, 30 s later.
//
// The edit of the ExternalSecret that adds a second entry, as the rotation does, is in the cell eso_sealing_key, with the page's commands.
//
// Values are compared by hash and never printed.
func (s *smoke) cellESOEncryptionKey(t *testing.T) {
	const enc, ca = "port49-encryption", "port49-etcd-ca"
	const encRemote, caRemote = "port49/encryption/c1", "port49/etcd/ca"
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
		return base64.StdEncoding.EncodeToString(b) // the store holds this key as base64, as the example's entry decodes
	}
	synced := func(es string) string {
		return s.c.Kubectl("-n", ns, "get", "externalsecret", es, "-o", "jsonpath={.status.syncedResourceVersion}")
	}
	original, caBefore := hash(enc, "encryption.key"), hash(ca, "ca.crt")
	firstValue, caValue := s.esoData[encRemote]["value"], s.esoData[caRemote]["value"]

	// Make the interval 10 s on both, and wait until the encryption ExternalSecret has synced that edit (an edit is the one thing OnChange reads on).
	before := synced(enc)
	for _, es := range []string{ca, enc} {
		s.c.Kubectl("-n", ns, "patch", "externalsecret", es, "--type", "merge", "-p", `{"spec":{"refreshInterval":"10s"}}`)
	}
	shapetest.WaitFor(t, "the encryption ExternalSecret to sync the edit of its interval", 3*time.Minute, func() bool { return synced(enc) != before })
	if hash(enc, "encryption.key") != original {
		t.Fatal("the edit of the interval changed the encryption key's Secret")
	}
	caBefore = hash(ca, "ca.crt")

	s.setStoreValue(encRemote, "value", random())
	s.setStoreValue(caRemote, "value", caValue+"\n") // a certificate file with one more newline: the control's change
	shapetest.WaitFor(t, "the control ExternalSecret (10 s) to take the change made in the store", 3*time.Minute, func() bool {
		return hash(ca, "ca.crt") != caBefore
	})
	time.Sleep(30 * time.Second)
	if hash(enc, "encryption.key") != original {
		t.Fatal("a value changed in the store reached the encryption key's Secret with no edit of its ExternalSecret: OnChange does not hold")
	}

	// The store has the first key's value back. Adding the second entry, and taking the first out, are the cell eso_sealing_key.
	s.setStoreValue(encRemote, "value", firstValue)
	if hash(enc, "encryption.key") != original {
		t.Fatal("the first key's Secret is not what it was")
	}
}
