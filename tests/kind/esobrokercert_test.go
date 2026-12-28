//go:build kind

package kind

import (
	"crypto/sha256"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// Cell eso_broker_certificate: operate/keys/broker-certificate.md, "With the same CA", the External Secrets way, with the page's block. The new certificate and key, from
// the same CA, go into the store (port49/broker/tls, as the install saved them); the page's block makes the ExternalSecret port49-broker-tls sync now, and
// is run again until the Secret has the new time; every broker pod then serves the new certificate within the page's minutes, with the same UID and restart count, a
// connection opened before stays open, and a person signs in. The old certificate is no longer the one served.
func (s *smoke) cellESOBrokerCertificate(t *testing.T) {
	page := readFile(t, filepath.Join(s.root, "docs", "site", "operate", "keys", "broker-certificate.md"))
	same := page[strings.Index(page, "## With the same CA"):strings.Index(page, "## From another CA")]
	tab := s.newPageCommands(t, nestedHelm(t, same))
	force := pickBlock(t, tab, []string{"annotate externalsecret port49-broker-tls force-sync="})
	pods := []string{"t-broker-0", "t-broker-1"}
	refreshed := func() string {
		return strings.TrimSpace(s.c.Kubectl("-n", ns, "get", "externalsecret", "port49-broker-tls", "-o", "jsonpath={.status.refreshTime}"))
	}
	oldPrint := map[string]string{}
	opened := map[string]*shapetest.KeptConn{}
	for _, pod := range pods {
		oldPrint[pod], _ = servedBy(t, s.forward("pod/"+pod, 8443))
		opened[pod] = shapetest.OpenConn(t, s.brokerDir, s.forward("pod/"+pod, 8443))
		if st := opened[pod].Status(); st != 200 {
			t.Fatalf("before the change a connection to %s gets %d", pod, st)
		}
	}
	was, before := s.podIdentities(t, pods), refreshed()

	now := time.Now()
	leaf, err := s.cas.Broker.Issue(testpki.Leaf{CommonName: "port49 lab broker",
		DNSNames: []string{"port49-broker", "*." + ns + ".svc", "*." + ns + ".svc.cluster.local"}, IPs: testpki.Loopback(),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(20 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := testpki.PEMs(leaf)
	if err != nil {
		t.Fatal(err)
	}
	s.setStoreValue("port49/broker/tls", "tls_crt", string(certPEM))
	s.setStoreValue("port49/broker/tls", "tls_key", string(keyPEM))
	// "Run the second line again until the time is new."
	shapetest.WaitFor(t, "the ExternalSecret port49-broker-tls to be filled again", 3*time.Minute, func() bool {
		if out, err := tab.sh(force); err != nil {
			t.Fatalf("the page's force-sync block: %v: %s", err, kindtest.Filter(out))
		}
		time.Sleep(5 * time.Second)
		return refreshed() != before
	})
	want := sha256.Sum256(leaf.Certificate[0])
	for _, pod := range pods {
		shapetest.WaitFor(t, pod+" to serve the new certificate", 5*time.Minute, func() bool {
			got, _ := servedBy(t, s.forward("pod/"+pod, 8443))
			return got == string(want[:])
		})
		if got, _ := servedBy(t, s.forward("pod/"+pod, 8443)); got == oldPrint[pod] {
			t.Fatalf("%s still serves the old certificate", pod)
		}
		if st := opened[pod].Status(); st != 200 {
			t.Fatalf("the connection to %s that was open before the change gets %d", pod, st)
		}
	}
	if after := s.podIdentities(t, pods); after != was {
		t.Fatalf("the brokers were restarted: before\n%s\nafter\n%s", was, after)
	}
	addr := s.forward("pod/t-broker-0", 8443)
	p := shapetest.SignIn(t, s.idp, s.brokerDir, addr, person)
	if a := shapetest.MintAnswerWith(t, s.brokerDir, p, addr, "smoke1"); a.Status != 200 || !a.Login {
		t.Fatalf("with the new certificate from the store a person got no token: %s", a.Why())
	}
}
