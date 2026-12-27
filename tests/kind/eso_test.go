//go:build kind

package kind

import (
	"crypto/ed25519"
	"crypto/rand"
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
