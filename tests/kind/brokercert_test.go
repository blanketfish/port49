//go:build kind

package kind

import (
	"crypto/sha256"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// servedBy is the fingerprint of the certificate that the broker at addr presents, and its end. The chain is not checked: the question is which
// certificate comes, and a client that trusts the wrong CA is a question of its own.
func servedBy(t *testing.T, addr string) (fingerprint string, notAfter time.Time) {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("a connection to the broker at %s: %v", addr, err)
	}
	defer c.Close()
	leaf := c.ConnectionState().PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	return string(sum[:]), leaf.NotAfter
}

// Cell broker_certificate: operate/keys/broker-certificate.md, "With the same CA", on Helm, as the page writes it. The Secret port49-broker-tls
// is made again with the install's command and the page's `--dry-run=client -o yaml | kubectl apply -f -`; the brokers are restarted with the page's
// block; the page's check shows the new end date. The certificate is from a CA of its own (the lab CA's key is not kept), which is the page's other
// case, so the cell says only what both share: the served certificate is the new one, the old one is not served, a client that trusts the new CA signs in
// and gets a token, and a client that trusts only the old CA is refused. The Secret and the brokers are put back as they were.
func (s *smoke) cellBrokerCertificate(t *testing.T) {
	page := readFile(t, filepath.Join(s.root, "docs", "site", "operate", "keys", "broker-certificate.md"))
	same := page[strings.Index(page, "## With the same CA"):strings.Index(page, "## From another CA")]
	helm, ok := docblocks.Tabs(same, "Helm")
	if !ok {
		t.Fatal("the page has no Helm tab under \"With the same CA\"")
	}
	tab := s.newPageCommands(t, helm)
	secretCommand := brokerTLSCommand(t, readFile(t, filepath.Join(s.root, "deploy", "helm", "port49", "README.md"))) +
		" --dry-run=client -o yaml | kubectl apply -f -"
	var check string
	for _, b := range pageBlocks(same) {
		if strings.Contains(b, "openssl s_client -connect") {
			check = b
		}
	}
	if check == "" {
		t.Fatal("the page has no `openssl s_client -connect` check")
	}
	const pageHost = "broker.example.com:8443"
	if !strings.Contains(check, pageHost) {
		t.Fatalf("the page's check no longer connects to %s:\n%s", pageHost, check)
	}

	put := func(certPEM, keyPEM []byte) {
		t.Helper()
		dir := filepath.Join(tab.home, "port49-pki")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string][]byte{"broker.pem": certPEM, "broker-key.pem": keyPEM} {
			if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if out, err := tab.exec(secretCommand); err != nil {
			t.Fatalf("the install's command for port49-broker-tls, made again: %v: %s", err, kindtest.Filter(out))
		}
		tab.run("rollout restart")
	}
	served := func() (string, time.Time) { return servedBy(t, s.forward("pod/t-broker-0", 8443)) }

	oldPrint, _ := served()
	from, until := time.Now().Add(-time.Hour), time.Now().Add(72*time.Hour)
	ca, err := testpki.NewCA("broker certificate cell CA", from, until)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.Issue(testpki.Leaf{CommonName: "port49 broker", DNSNames: []string{"localhost", "*." + ns + ".svc", "*." + ns + ".svc.cluster.local"},
		IPs: testpki.Loopback(), NotBefore: from, NotAfter: until})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := testpki.PEMs(leaf)
	if err != nil {
		t.Fatal(err)
	}
	put(certPEM, keyPEM)
	newPrint, end := served()
	if newPrint == oldPrint {
		t.Fatal("after the page's restart the broker still serves the old certificate")
	}
	if sum := sha256.Sum256(leaf.Certificate[0]); string(sum[:]) != newPrint {
		t.Fatal("the broker serves a certificate that is neither the old one nor the new one")
	}
	out, err := tab.try("openssl s_client -connect", pageHost, s.forward("pod/t-broker-0", 8443))
	if err != nil || !strings.Contains(out, "notAfter="+end.UTC().Format("Jan _2 15:04:05 2006 GMT")) {
		t.Fatalf("the page's check does not show the new end date %s: %v: %s", end.UTC(), err, kindtest.Filter(out))
	}

	// The login that works, and the one that does not.
	newTrust := t.TempDir()
	if err := os.WriteFile(filepath.Join(newTrust, testpki.LabCA), ca.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := s.forward("pod/t-broker-0", 8443)
	p := shapetest.SignIn(t, s.idp, newTrust, addr, person)
	if a := shapetest.MintAnswerWith(t, newTrust, p, addr, "smoke1"); a.Status != 200 || !a.Login {
		t.Fatalf("with the new CA a person got no token: %s", a.Why())
	}
	if a := shapetest.MintAnswerWith(t, s.brokerDir, p, addr, "smoke1"); a.Status != 0 {
		t.Fatalf("a client that trusts only the old CA connected to the broker with the new certificate (status %d)", a.Status)
	}

	// Back as it was: the stack's own certificate, so that the cells after check the lab CA.
	oldCert, oldKey := readFile(t, filepath.Join(s.brokerDir, testpki.LabServerCert)), readFile(t, filepath.Join(s.brokerDir, testpki.LabServerKey))
	put([]byte(oldCert), []byte(oldKey))
	if back, _ := served(); back != oldPrint {
		t.Fatal("the broker does not serve the stack's own certificate again")
	}
}
