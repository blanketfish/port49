//go:build kind

package kind

import (
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const inventoryReadsCert = "new connections get the new certificate in"

// inventoryCommand is the install's command that makes the Secret port49-inventory-tls, with `--dry-run=client -o yaml | kubectl apply -f -` at its end:
// what operate/keys/etcd-certificates.md tells a Helm reader to run to replace port49-inventory's certificate.
func inventoryCommand(t *testing.T, blocks []string) string {
	t.Helper()
	var cmds []string
	for _, b := range blocks {
		if strings.Contains(b, "create secret tls port49-inventory-tls") && !strings.Contains(b, "--dry-run") {
			cmds = append(cmds, SecretCommands(b, "port49-inventory-tls")...)
		}
	}
	if len(cmds) != 1 {
		t.Fatalf("the docs have %d install commands for the Secret port49-inventory-tls, want one", len(cmds))
	}
	return cmds[0]
}

// inventoryCertificateRenewed is the last paragraph of operate/keys/etcd-certificates.md for Helm: a new certificate from the same CA with the names the service has,
// in the Secret port49-inventory-tls again by the install's command. The service reads it within a minute of the kubelet's update, with the same pod, and port49d goes on
// taking its inventory through it, and a login works. The old certificate is no longer the one in the service's log.
func (s *smoke) inventoryCertificateRenewed(t *testing.T, page pageCommands, home func(string) string, sync func(...string) (string, error),
	login func(when, device string), taken func(), nb *shapetest.NetBox) {
	t.Helper()
	cmd := inventoryCommand(t, page.blocks)
	pod := func() string {
		return s.c.Kubectl("-n", ns, "get", "pod", "t-inventory-0", "-o", "jsonpath={.metadata.uid} {.status.containerStatuses[0].restartCount}")
	}
	was, lines := pod(), strings.Count(s.c.Kubectl("-n", ns, "logs", "t-inventory-0"), inventoryReadsCert)
	end := time.Now().Add(30 * time.Hour).UTC().Truncate(time.Second)
	leaf, err := s.cas.Etcd.Issue(testpki.Leaf{CommonName: "port49-inventory",
		DNSNames: []string{"port49-inventory", "localhost", "*." + ns + ".svc", "*." + ns + ".svc.cluster.local"}, IPs: testpki.Loopback(),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: end})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := testpki.PEMs(leaf)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, home("../port49-inventory-tls/tls.crt"), string(certPEM))
	writeFile(t, home("../port49-inventory-tls/tls.key"), string(keyPEM))
	if out, err := page.sh(cmd); err != nil {
		t.Fatalf("the install's command for port49-inventory-tls, made again: %v: %s", err, kindtest.Filter(out))
	}
	shapetest.WaitFor(t, "port49-inventory to read the new certificate", 5*time.Minute, func() bool {
		log := s.c.Kubectl("-n", ns, "logs", "t-inventory-0")
		return strings.Count(log, inventoryReadsCert) > lines && strings.Contains(log, "valid until "+end.Format(time.RFC3339))
	})
	if got := pod(); got != was {
		t.Fatalf("the service's pod changed while it read the new certificate: %s, then %s", was, got)
	}
	// port49d takes the next inventory through the new certificate.
	nb.SetAddr(6, "10.5.9.7/32")
	if out, err := sync(); err != nil {
		t.Fatalf("sync with the new certificate: %v: %s", err, kindtest.Filter(out))
	}
	taken()
	login("after port49-inventory's certificate was replaced", "leaf-01")
}
