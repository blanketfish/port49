//go:build compose

package compose

import (
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const brokerCertAddr = "127.0.0.1:8443"

// brokerCert is the compose stack's broker certificate files, for a cell that puts others in their place and the first ones back.
type brokerCert struct {
	t                 *testing.T
	s                 stack
	r                 restoreRun
	same              string // the page's block for the Containers tab of "With the same CA": setup, then SIGHUP
	show              string // the page's openssl command, at this host's published port
	cert, key         string
	certMode, keyMode os.FileMode
	oldCert, oldKey   []byte
	good              struct{ cert, key []byte } // the pair put in place last
}

func newBrokerCert(t *testing.T, s stack, r restoreRun) *brokerCert {
	t.Helper()
	blocks, _, ok := containerBlocks(t, brokerCertificatePage, "## With the same CA {#with-the-same-ca}")
	if !ok || len(blocks) != 1 || !strings.Contains(blocks[0], "docker compose run --rm setup") || !strings.Contains(blocks[0], "kill -s HUP port49-broker") {
		t.Fatalf("the Containers tab of \"With the same CA\" has %d blocks (tab found: %t), want the one that runs setup and sends the broker SIGHUP", len(blocks), ok)
	}
	var show string
	for _, blk := range shBlocksOf(readText(t, brokerCertificatePage)) {
		if strings.Contains(blk, "openssl s_client -connect broker.example.com:8443") {
			show = replaced(t, blk, "broker.example.com:8443", brokerCertAddr)
		}
	}
	if show == "" {
		t.Fatal("the page has no openssl s_client block for broker.example.com:8443")
	}
	c := &brokerCert{t: t, s: s, r: r, same: blocks[0], show: show,
		cert: filepath.Join(s.local, "broker", "broker.pem"), key: filepath.Join(s.local, "broker", "broker-key.pem")}
	for _, f := range []struct {
		path string
		body *[]byte
		mode *os.FileMode
	}{{c.cert, &c.oldCert, &c.certMode}, {c.key, &c.oldKey, &c.keyMode}} {
		fi, err := os.Stat(f.path)
		if err != nil {
			t.Fatal(err)
		}
		*f.mode = fi.Mode().Perm()
		if *f.body, err = os.ReadFile(f.path); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// end is the page's openssl command's output, once the broker answers it.
func (c *brokerCert) end() string {
	c.t.Helper()
	var out string
	shapetest.WaitFor(c.t, "the page's openssl command to show a certificate", time.Minute, func() bool {
		o, err := exec.Command("sh", "-c", c.show).CombinedOutput()
		out = strings.TrimSpace(string(o))
		return err == nil && strings.HasPrefix(out, "notAfter=")
	})
	return out
}

// replace writes a new certificate from ca with the first one's names and a new key, and runs the page's block. The certificate ends before its CA does:
// port49 doesn't send a CA bundle whose CA ends in the middle of the certificate's life.
func (c *brokerCert) replace(ca *testpki.CA) {
	c.t.Helper()
	leaf, _ := shapetest.BrokerShows(c.t, brokerCertAddr, c.s.cas.Broker.PEM())
	pair, err := ca.Issue(testpki.Leaf{CommonName: leaf.Subject.CommonName, DNSNames: leaf.DNSNames, IPs: leaf.IPAddresses,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: ca.Cert.NotAfter.Add(-90 * time.Minute)})
	if err != nil {
		c.t.Fatal(err)
	}
	cp, kp, err := testpki.PEMs(pair)
	if err != nil {
		c.t.Fatal(err)
	}
	was := c.started()
	c.good.cert, c.good.key = cp, kp
	c.write(cp, kp)
	c.r.must("the page's block that puts the certificate in place", c.same)
	// The page says the broker takes the files at once on SIGHUP, with no restart.
	shapetest.WaitFor(c.t, "the broker to serve the new certificate", time.Minute, func() bool {
		now, _ := shapetest.BrokerShows(c.t, brokerCertAddr, c.s.cas.Broker.PEM())
		return now.SerialNumber.Cmp(leaf.SerialNumber) != 0
	})
	if got := c.started(); got != was {
		c.t.Fatalf("the broker's container restarted: started %s, then %s", was, got)
	}
}

// started is the broker container's start time: a restart changes it, a SIGHUP does not.
func (c *brokerCert) started() string {
	c.t.Helper()
	id, err := exec.Command("docker", "compose", "-p", project, "-f", c.s.file, "ps", "-q", "port49-broker").Output()
	if err != nil || strings.TrimSpace(string(id)) == "" {
		c.t.Fatalf("no broker container: %v", err)
	}
	out, err := exec.Command("docker", "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", strings.TrimSpace(string(id))).Output()
	if err != nil {
		c.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func (c *brokerCert) write(cert, key []byte) {
	c.t.Helper()
	for path, f := range map[string]struct {
		b    []byte
		mode os.FileMode
	}{c.cert: {cert, c.certMode}, c.key: {key, c.keyMode}} {
		if err := os.WriteFile(path, f.b, f.mode); err != nil {
			c.t.Fatal(err)
		}
	}
}

func (c *brokerCert) firstSerial() *big.Int {
	c.t.Helper()
	b, _ := pem.Decode(c.oldCert)
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		c.t.Fatal(err)
	}
	return cert.SerialNumber
}

// badPair puts a certificate that does not belong to the key beside it, runs the page's block, and checks that the broker goes on with the certificate it
// has and says in its log that the key belongs to another certificate.
func (c *brokerCert) badPair(ca *testpki.CA) {
	c.t.Helper()
	shown, _ := shapetest.BrokerShows(c.t, brokerCertAddr, c.s.cas.Broker.PEM())
	pair, err := ca.Issue(testpki.Leaf{CommonName: shown.Subject.CommonName, DNSNames: shown.DNSNames, IPs: shown.IPAddresses,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: ca.Cert.NotAfter.Add(-2 * time.Hour)})
	if err != nil {
		c.t.Fatal(err)
	}
	cp, _, err := testpki.PEMs(pair)
	if err != nil {
		c.t.Fatal(err)
	}
	logs := func() int {
		return strings.Count(c.s.run("logs", "--no-color", "port49-broker"), "can't be read again: tls: private key does not match public key")
	}
	was, started := logs(), c.started()
	c.write(cp, c.oldKey) // the new certificate with the first key: not a pair
	c.r.must("the page's block with a pair that does not belong together", c.same)
	shapetest.WaitFor(c.t, "the broker's log to say that the key belongs to another certificate", 3*time.Minute, func() bool { return logs() > was }) // said at the second look
	if now, _ := shapetest.BrokerShows(c.t, brokerCertAddr, c.s.cas.Broker.PEM()); now.SerialNumber.Cmp(shown.SerialNumber) != 0 {
		c.t.Fatal("the broker serves another certificate than the one it had, after a pair that does not belong together was put in place")
	}
	if c.started() != started {
		c.t.Fatal("the broker's container restarted")
	}
	// The good pair again: what was served before, which the caller's next step replaces anyway.
	c.write(c.good.cert, c.good.key)
	c.r.must("the page's block with the good pair again", c.same)
}

// back puts the first files in place again and runs the page's block.
func (c *brokerCert) back() {
	c.t.Helper()
	c.write(c.oldCert, c.oldKey)
	c.r.must("the first certificate put back", c.same)
	shapetest.WaitFor(c.t, "the broker to serve the first certificate again", time.Minute, func() bool {
		now, _ := shapetest.BrokerShows(c.t, brokerCertAddr, c.s.cas.Broker.PEM())
		return now.SerialNumber.Cmp(c.firstSerial()) == 0
	})
}

// brokerSameCACell is "With the same CA" (operate/keys/broker-certificate.md), Containers tab: a new certificate with the same names and a new key from the CA
// that the clients trust, the page's block, and the page's openssl command shows another end date; a login works before and after, and the certificate
// that was served before is not served now.
func brokerSameCACell(t *testing.T, s stack, dev shapetest.Device) {
	t.Helper()
	r := newRestoreRun(t, s)
	c := newBrokerCert(t, s, r)
	done := false
	t.Cleanup(func() {
		if !done {
			c.back()
		}
	})
	mint := func() string {
		return shapetest.MintAfterStart(t, filepath.Join(s.local, "broker"), brokerCertAddr, "smoke1")
	}
	loginOnceTheStoreAnswers(t, dev, mint)
	before := c.end()
	first, _ := shapetest.BrokerShows(t, brokerCertAddr, s.cas.Broker.PEM())
	open := shapetest.OpenConn(t, filepath.Join(s.local, "broker"), brokerCertAddr) // a connection made before the replacement
	if open.Status() != 200 {
		t.Fatal("the connection opened before the replacement does not answer")
	}
	c.replace(s.cas.Broker)
	if open.Status() != 200 {
		t.Fatal("the connection opened before the replacement stopped working")
	}
	c.badPair(s.cas.Broker)
	if after := c.end(); after == before {
		t.Fatalf("the page's openssl command shows the end date it showed before the new certificate: %s", before)
	}
	if now, ok := shapetest.BrokerShows(t, brokerCertAddr, s.cas.Broker.PEM()); !ok || now.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("the broker still serves the first certificate, or the new one is not from the CA the clients trust")
	}
	loginOnceTheStoreAnswers(t, dev, mint)
	c.back()
	done = true
	loginOnceTheStoreAnswers(t, dev, mint)
}

// brokerAnotherCARest is steps 2 to 4 of "From another CA", after step 1 has the broker sending the bundle of the old CA and `other`: the bundle the broker sends
// is read as a client's login reads it (GET /v1/config), the certificate comes from the new CA with the page's same-CA block, a client that holds the bundle
// goes on, one that holds only the old CA refuses, and a login with a device key works. It returns what puts the first certificate back and a mint for a
// client that holds the new CA alone.
func brokerAnotherCARest(t *testing.T, s stack, r restoreRun, dev shapetest.Device, other *testpki.CA) (back func(), onlyNew func() string) {
	t.Helper()
	c := newBrokerCert(t, s, r)
	brokerDir := filepath.Join(s.local, "broker")
	sent := shapetest.BrokerCABundle(t, brokerDir, brokerCertAddr)
	if strings.Count(sent, "BEGIN CERTIFICATE") != 2 || !strings.Contains(sent, strings.TrimSpace(string(s.cas.Broker.PEM()))) || !strings.Contains(sent, strings.TrimSpace(string(other.PEM()))) {
		t.Fatalf("the broker did not send both CAs: %d certificates in what it sent", strings.Count(sent, "BEGIN CERTIFICATE"))
	}
	holds := shapetest.TrustDir(t, brokerDir, []byte(sent))
	mint := func() string { return shapetest.MintAfterStart(t, holds, brokerCertAddr, "smoke1") }
	c.replace(other)
	if _, ok := shapetest.BrokerShows(t, brokerCertAddr, s.cas.Broker.PEM()); ok {
		t.Fatal("a client that holds only the old CA accepts the certificate from the new one")
	}
	if _, ok := shapetest.BrokerShows(t, brokerCertAddr, []byte(sent)); !ok {
		t.Fatal("a client that holds both CAs refuses the certificate from the new one")
	}
	loginOnceTheStoreAnswers(t, dev, mint)
	if again := shapetest.BrokerCABundle(t, holds, brokerCertAddr); !strings.Contains(again, strings.TrimSpace(string(other.PEM()))) {
		t.Fatal("the broker's bundle lost the new CA")
	}
	// Step 5 is the caller's: the setting comes out, and a client that kept the new CA alone must go on.
	only := shapetest.TrustDir(t, brokerDir, other.PEM())
	return c.back, func() string { return shapetest.MintAfterStart(t, only, brokerCertAddr, "smoke1") }
}
