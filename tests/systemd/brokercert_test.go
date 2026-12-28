//go:build systemd

package systemd

import (
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const brokerCertPage = "operate/keys/broker-certificate.md"

// brokerCertificateCell is operate/keys/broker-certificate.md's systemd steps, as the page writes them: "With the same CA" (new files with the same names and a
// new key, check-config and restart, then the page's openssl command shows the new end date), and "From another CA" (the old and the new CA in
// broker-ca-bundle.pem, named in the config; the broker sends it, a client that holds it keeps trusting the broker when the certificate comes from the new CA;
// the setting comes out again). A login with a device key works at the start of each part and at the end; the certificate the broker showed before is not
// the one it shows after, and a client that holds only the old CA refuses the new one. The cell puts the smoke's files and config back.
// Step 2 of "From another CA" (port49 login saves both CAs) is not the real client's: the cell reads GET /v1/config as the client's login does and trusts
// the bundle it is sent.
func brokerCertificateCell(t *testing.T, u stack) {
	t.Helper()
	b := u.b
	page := docPage(t, brokerCertPage)
	same, _ := systemdBlocks(t, page, "## With the same CA")
	other, otherText := systemdBlocks(t, page, "## From another CA")
	if len(same) != 1 || len(other) != 1 {
		t.Fatalf("the systemd tabs of %s have %d and %d blocks, want 1 and 1", brokerCertPage, len(same), len(other))
	}
	var show string
	for _, blk := range shBlocks(section(t, page, "## With the same CA")) {
		if strings.Contains(blk, "openssl s_client") {
			show = blk
		}
	}
	if show == "" {
		t.Fatal("the page's \"With the same CA\" has no openssl s_client block")
	}
	const addr = "127.0.0.1:8443"
	show = replaced(t, show, "broker.example.com:8443", addr)
	yml := yamlBlock(t, otherText)
	if !strings.Contains(yml, "tls_ca_bundle_file: /etc/port49/broker/broker-ca-bundle.pem") {
		t.Fatalf("the page's yaml does not name the bundle:\n%s", yml)
	}
	opensslEnd := func() string { // the page's command, run on this host against the container's published port
		t.Helper()
		var out string
		shapetest.WaitFor(t, "the page's openssl command to show a certificate", time.Minute, func() bool {
			o, err := exec.Command("sh", "-c", show).CombinedOutput()
			out = strings.TrimSpace(string(o))
			return err == nil && strings.HasPrefix(out, "notAfter=")
		})
		return out
	}

	oldCert, oldKey := b.sh("cat /etc/port49/broker/broker.pem"), b.sh("cat /etc/port49/broker/broker-key.pem")
	oldCfg := b.sh("cat /etc/port49/port49-broker.yaml")
	restore := func() {
		b.put("/etc/port49/broker/broker.pem", "root:root", "0644", oldCert)
		b.put("/etc/port49/broker/broker-key.pem", "port49-broker:port49-broker", "0400", oldKey)
		b.put("/etc/port49/port49-broker.yaml", "root:root", "0644", oldCfg)
		b.sh("rm -f /etc/port49/broker/broker-ca-bundle.pem; systemctl restart port49-broker")
		shapetest.Ready(t, "127.0.0.1:9050") // a port that isn't served yet may drop a connection, and a mint takes that for a finding
	}
	finished := false
	t.Cleanup(func() {
		if !finished {
			restore()
		}
	})
	mintAndLogin := func(dir, what string) {
		t.Helper()
		tok := shapetest.MintAfterStart(t, dir, addr, "smoke1")
		if st := u.dev.Login("alice", tok); st != 0x01 {
			t.Fatalf("%s: a device login with a token from the broker gave status %d", what, st)
		}
	}
	// The names the new certificates carry are the old one's.
	leaf0, _ := shapetest.BrokerShows(t, addr, u.cas.Broker.PEM())
	// Each ends the given time before its CA does. One that outlives its CA is no renewal: port49 doesn't send a CA bundle whose CA ends in the middle of
	// the certificate's life.
	issue := func(ca *testpki.CA, before time.Duration) (certPEM, keyPEM string) {
		t.Helper()
		pair, err := ca.Issue(testpki.Leaf{CommonName: leaf0.Subject.CommonName, DNSNames: leaf0.DNSNames, IPs: leaf0.IPAddresses,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: ca.Cert.NotAfter.Add(-before)})
		if err != nil {
			t.Fatal(err)
		}
		c, k, err := testpki.PEMs(pair)
		if err != nil {
			t.Fatal(err)
		}
		return string(c), string(k)
	}
	install := func(c, k string) {
		b.put("/etc/port49/broker/broker.pem", "root:root", "0644", c)
		b.put("/etc/port49/broker/broker-key.pem", "port49-broker:port49-broker", "0400", k)
	}
	mintAndLogin(u.brokerDir, "before")
	started := b.show("port49-broker", "MainPID", "ExecMainStartTimestamp")
	endBefore := opensslEnd()

	// With the same CA: a new certificate from the CA the clients trust, a new key.
	c1, k1 := issue(u.cas.Broker, 90*time.Minute)
	open := shapetest.OpenConn(t, u.brokerDir, addr) // a connection made before the new certificate, which has to go on working
	if open.Status() != 200 {
		t.Fatal("the connection opened before the replacement does not answer")
	}
	install(c1, k1)
	b.runPage(brokerCertPage, "same CA, check-config and SIGHUP", same[0])
	// The page says the broker takes the files at once on SIGHUP, with no restart: the end date changes and the process is the one that ran before.
	var endSame string
	shapetest.WaitFor(t, "the broker to show the new certificate after SIGHUP", time.Minute, func() bool { endSame = opensslEnd(); return endSame != endBefore })
	if got := b.show("port49-broker", "MainPID", "ExecMainStartTimestamp"); got["MainPID"] != started["MainPID"] || got["ExecMainStartTimestamp"] != started["ExecMainStartTimestamp"] {
		t.Fatalf("the broker restarted: main PID %s then %s", started["MainPID"], got["MainPID"])
	}
	mintAndLogin(u.brokerDir, "with the same CA")
	if open.Status() != 200 {
		t.Fatal("the connection opened before the replacement stopped working")
	}
	// A pair that doesn't belong together: check-config reads no private key, so it lets the pair through, as the page says. The broker goes on with the
	// certificate it has, and its log says why.
	badCert, _ := issue(u.cas.Broker, 2*time.Hour)
	install(badCert, k1)
	since := b.epoch()
	b.runPage(brokerCertPage, "same CA, a certificate with another key", same[0])
	shapetest.WaitFor(t, "the broker's log to say that the key belongs to another certificate", 3*time.Minute, func() bool { // said at the second look, a minute after the first
		return strings.Contains(b.journal("port49-broker", since), "can't be read again: tls: private key does not match public key")
	})
	if leaf, _ := shapetest.BrokerShows(t, addr, u.cas.Broker.PEM()); leaf.SerialNumber.Cmp(mustSerial(t, c1)) != 0 {
		t.Fatal("the broker serves another certificate than the good one after a bad pair was put in place")
	}
	install(c1, k1)
	b.runPage(brokerCertPage, "same CA, the good pair back", same[0])
	if leaf, ok := shapetest.BrokerShows(t, addr, u.cas.Broker.PEM()); !ok || leaf.SerialNumber.Cmp(leaf0.SerialNumber) == 0 {
		t.Fatal("the broker still shows the first certificate, or the new one is not from the CA the clients trust")
	}

	// From another CA.
	other2, err := testpki.NewCA("the broker's second CA", time.Now().Add(-time.Hour), time.Now().Add(400*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	bundle := append(append([]byte{}, u.cas.Broker.PEM()...), other2.PEM()...)
	// 1. The file, the setting, check-config and restart.
	b.put("/etc/port49/broker/broker-ca-bundle.pem", "root:root", "0644", string(bundle))
	b.put("/etc/port49/port49-broker.yaml", "root:root", "0644", replaced(t, oldCfg, "\nbroker:\n", "\nbroker:\n  tls_ca_bundle_file: /etc/port49/broker/broker-ca-bundle.pem\n"))
	b.runPage(brokerCertPage, "another CA, step 1", other[0])
	shapetest.Ready(t, "127.0.0.1:9050")
	// 2. A login reads the bundle the broker sends, and the client keeps it as the CAs it trusts.
	sent := shapetest.BrokerCABundle(t, u.brokerDir, addr)
	if strings.Count(sent, "BEGIN CERTIFICATE") != 2 || !strings.Contains(sent, strings.TrimSpace(string(u.cas.Broker.PEM()))) || !strings.Contains(sent, strings.TrimSpace(string(other2.PEM()))) {
		t.Fatalf("the broker did not send both CAs: %d certificates in what it sent", strings.Count(sent, "BEGIN CERTIFICATE"))
	}
	holds := shapetest.TrustDir(t, u.brokerDir, []byte(sent))
	// 3. The certificate from the new CA, put in place as in the steps above.
	c2, k2 := issue(other2, 90*time.Minute)
	install(c2, k2)
	b.runPage(brokerCertPage, "another CA, step 3 (the same-CA block, SIGHUP)", same[0])
	shapetest.WaitFor(t, "the broker to serve the certificate from the new CA after SIGHUP", time.Minute, func() bool {
		_, ok := shapetest.BrokerShows(t, addr, u.cas.Broker.PEM())
		return !ok
	})
	if _, ok := shapetest.BrokerShows(t, addr, []byte(sent)); !ok {
		t.Fatal("a client that holds both CAs refuses the certificate from the new one")
	}
	mintAndLogin(holds, "with both CAs held")
	// 4. People run login again and need no new file: what the broker sends now still holds the new CA. A client that never logged in refuses.
	again := shapetest.BrokerCABundle(t, holds, addr)
	if !strings.Contains(again, strings.TrimSpace(string(other2.PEM()))) {
		t.Fatal("the broker's bundle lost the new CA")
	}
	// 5. The setting comes out and the broker restarts: it sends no bundle, and the client that kept the new CA goes on.
	b.put("/etc/port49/port49-broker.yaml", "root:root", "0644", oldCfg)
	b.sh("rm -f /etc/port49/broker/broker-ca-bundle.pem")
	b.runPage(brokerCertPage, "another CA, step 5, the restart", other[0])
	shapetest.Ready(t, "127.0.0.1:9050")
	if got := shapetest.BrokerCABundle(t, shapetest.TrustDir(t, u.brokerDir, other2.PEM()), addr); got != "" {
		t.Fatal("the broker still sends a CA bundle after the setting was taken out")
	}
	mintAndLogin(shapetest.TrustDir(t, u.brokerDir, other2.PEM()), "with only the new CA held")
	restore()
	finished = true
	mintAndLogin(u.brokerDir, "once the smoke's certificate is back")
}

// mustSerial is the serial number of the certificate in a PEM file.
func mustSerial(t *testing.T, certPEM string) *big.Int {
	t.Helper()
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		t.Fatal("no certificate in the PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.SerialNumber
}
