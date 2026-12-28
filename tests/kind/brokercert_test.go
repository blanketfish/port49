//go:build kind

package kind

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"github.com/blanketfish/port49/internal/docblocks"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
// is made again with the install's command and the page's `--dry-run=client -o yaml | kubectl apply -f -`; nothing is restarted, as the page says: every
// broker pod serves the new certificate within the page's three minutes (and a reserve for the kubelet), with the same UID and restart count, and a
// connection opened before the change still works; the page's check shows the new end date. The certificate is the lab CA's, so every client already trusts it and the cells after need no
// restoring: the served certificate is the new one, the old one is not served, and a person signs in and gets a token through it.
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
		if out, err := tab.sh(secretCommand); err != nil {
			t.Fatalf("the install's command for port49-broker-tls, made again: %v: %s", err, kindtest.Filter(out))
		}
	}
	served := func() (string, time.Time) { return servedBy(t, s.forward("pod/t-broker-0", 8443)) }

	oldPrint, _ := served()
	pods := []string{"t-broker-0", "t-broker-1"}
	before := s.podIdentities(t, pods)
	// A connection opened before the change, with the old certificate: it goes on working. It shows a client certificate, since the broker ends a
	// connection without one after its first answer.
	client, err := tls.LoadX509KeyPair(filepath.Join(s.brokerDir, testpki.LabClientCert), filepath.Join(s.brokerDir, testpki.LabClientKey))
	if err != nil {
		t.Fatal(err)
	}
	old, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", s.forward("pod/t-broker-0", 8443),
		&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{client}})
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	// It asks once before the change, as a client does: the broker hangs up on a new connection that sends no request within seconds, and keeps one
	// that has asked.
	answers := bufio.NewReader(old)
	ask := func(when string) {
		t.Helper()
		if _, err := old.Write([]byte("GET /v1/config HTTP/1.1\r\nHost: broker\r\n\r\n")); err != nil {
			t.Fatalf("the connection opened before the change broke %s: %v", when, err)
		}
		_ = old.SetReadDeadline(time.Now().Add(20 * time.Second))
		resp, err := http.ReadResponse(answers, nil)
		if err != nil {
			t.Fatalf("the connection opened before the change got no answer %s: %v", when, err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("the connection opened before the change got %d %s: %v", resp.StatusCode, when, err)
		}
	}
	ask("before it")
	ask("before it, for the second time")
	// The same CA, as the page's first case: a new certificate for the same names and a new key. The lab certificate's names: the broker's name,
	// the service names of the namespace, and the loopback address the port-forward is reached at.
	from, until := time.Now().Add(-time.Hour), time.Now().Add(20*time.Hour)
	leaf, err := s.cas.Broker.Issue(testpki.Leaf{CommonName: "port49 lab broker",
		DNSNames: []string{"port49-broker", "*." + ns + ".svc", "*." + ns + ".svc.cluster.local"}, IPs: testpki.Loopback(), NotBefore: from, NotAfter: until})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := testpki.PEMs(leaf)
	if err != nil {
		t.Fatal(err)
	}
	put(certPEM, keyPEM)
	// The page: the pods have the new Secret within about two minutes and each broker takes it within one more; up to three minutes, and a
	// reserve for the kubelet. Every pod, not only the first.
	want := sha256.Sum256(leaf.Certificate[0])
	deadline := time.Now().Add(4*time.Minute + 30*time.Second)
	for _, pod := range pods {
		for {
			got, _ := servedBy(t, s.forward("pod/"+pod, 8443))
			if got == string(want[:]) {
				break
			}
			if got != oldPrint {
				t.Fatalf("%s serves a certificate that is neither the old one nor the new one", pod)
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s still serves the old certificate %s after the page's three minutes", pod, time.Since(deadline.Add(-4*time.Minute-30*time.Second)))
			}
			time.Sleep(10 * time.Second)
		}
	}
	if after := s.podIdentities(t, pods); after != before {
		t.Fatalf("the brokers were restarted: before\n%s\nafter\n%s", before, after)
	}
	ask("after it")
	newPrint, end := served()
	if newPrint == oldPrint {
		t.Fatal("the broker serves the old certificate")
	}
	// The check is outside the tabs, so it comes from the whole section.
	out, err := s.newPageCommands(t, same).try("openssl s_client -connect", pageHost, s.forward("pod/t-broker-0", 8443))
	if err != nil || !strings.Contains(out, "notAfter="+end.UTC().Format("Jan _2 15:04:05 2006 GMT")) {
		t.Fatalf("the page's check does not show the new end date %s: %v: %s", end.UTC(), err, kindtest.Filter(out))
	}

	// The login that works: the same people's CA, so a person signs in and gets a token through the new certificate, and the old certificate
	// is no longer served (above). The CA is the same, so a client that trusted the old certificate trusts the new one.
	addr := s.forward("pod/t-broker-0", 8443)
	p := shapetest.SignIn(t, s.idp, s.brokerDir, addr, person)
	if a := shapetest.MintAnswerWith(t, s.brokerDir, p, addr, "smoke1"); a.Status != 200 || !a.Login {
		t.Fatalf("with the new certificate a person got no token: %s", a.Why())
	}
}

// podIdentities is each pod's UID and restart count: a pod that was restarted or made again shows a difference.
func (s *smoke) podIdentities(t *testing.T, pods []string) string {
	t.Helper()
	var b strings.Builder
	for _, pod := range pods {
		out, err := s.c.KubectlTry("", "-n", ns, "get", "pod", pod, "-o", "jsonpath={.metadata.uid} {range .status.containerStatuses[*]}{.name}={.restartCount} {end}")
		if err != nil {
			t.Fatalf("pod %s: %v", pod, err)
		}
		b.WriteString(pod + " " + strings.TrimSpace(out) + "\n")
	}
	return b.String()
}
