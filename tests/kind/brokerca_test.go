//go:build kind

package kind

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// Cell broker_another_ca: operate/keys/broker-certificate.md, "From another CA", Helm by hand, step by step as the page writes it.
//
//	step 1  the file with both CAs goes into the Secret port49-broker-tls (the page's patch block), tls_ca_bundle_file is named in values.yaml and
//	        helm upgrade runs: the brokers send both CAs, and a person signs in with the old CA alone and with both.
//	step 2  a client that saves what the broker sent (both CAs) signs in.
//	step 3  the certificate is changed as in "With the same CA" (the install's command with --dry-run=client -o yaml | kubectl apply -f -), from the other CA. Nothing
//	        restarts; a connection opened before stays open, each broker serves the new certificate, the client with both CAs signs in, and the client
//	        with the old CA alone is refused.
//	step 4  the client with both CAs signs in again.
//	step 5  the setting is taken out of values.yaml and helm upgrade runs again: a client that holds the new CA alone signs in; the old alone doesn't.
//
// At the end the Secret has the lab certificate again, so the cells after trust it.
func (s *smoke) cellBrokerAnotherCA(t *testing.T) {
	page := readFile(t, filepath.Join(s.root, "docs", "site", "operate", "keys", "broker-certificate.md"))
	another := page[strings.Index(page, "## From another CA"):strings.Index(page, "## After a leak")]
	tab := s.newPageCommands(t, nestedHelm(t, another))
	secretCommand := brokerTLSCommand(t, readFile(t, filepath.Join(s.root, "deploy", "helm", "port49", "README.md"))) + " --dry-run=client -o yaml | kubectl apply -f -"
	pods := []string{"t-broker-0", "t-broker-1"}
	addr := func(pod string) string { return s.forward("pod/"+pod, 8443) }
	secretKeys := func() string {
		return s.c.Kubectl("-n", ns, "get", "secret", "port49-broker-tls", "-o", `go-template={{range $k, $v := .data}}{{$k}} {{end}}`)
	}
	signIn := func(dir, when string) {
		t.Helper()
		for _, pod := range pods {
			a := addr(pod)
			p := shapetest.SignIn(t, s.idp, dir, a, person)
			if m := shapetest.MintAnswerWith(t, dir, p, a, "smoke1"); m.Status != 200 || !m.Login {
				t.Fatalf("%s, at %s: a person got no token: %s", when, pod, m.Why())
			}
		}
	}

	oldCA := []byte(readFile(t, filepath.Join(s.brokerDir, testpki.LabCA)))
	now := time.Now()
	other, err := testpki.NewCA("port49 other broker CA", now.Add(-time.Hour), now.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	pki := filepath.Join(tab.home, "port49-pki")
	if err := os.MkdirAll(pki, 0o700); err != nil {
		t.Fatal(err)
	}
	labCert, labKey := readFile(t, filepath.Join(s.brokerDir, testpki.LabServerCert)), readFile(t, filepath.Join(s.brokerDir, testpki.LabServerKey))

	signIn(s.brokerDir, "before")
	if got := shapetest.BrokerCABundle(t, s.brokerDir, addr(pods[0])); got != "" {
		t.Fatalf("before step 1 the broker sends a CA bundle of %d certificates, want none", strings.Count(got, "BEGIN CERTIFICATE"))
	}

	// Step 1: the file, the Secret, the setting, helm upgrade.
	both := append(append([]byte{}, oldCA...), other.PEM()...)
	writeFile(t, filepath.Join(pki, "broker-ca-bundle.pem"), string(both))
	patch := pickBlock(t, tab, []string{"patch secret port49-broker-tls"})
	if out, err := tab.sh(patch); err != nil {
		t.Fatalf("step 1, the page's block that puts the file in the Secret: %v: %s", err, kindtest.Filter(out))
	}
	if keys := secretKeys(); !strings.Contains(keys, "broker-ca-bundle.pem") || !strings.Contains(keys, "tls.crt") || !strings.Contains(keys, "tls.key") {
		t.Fatalf("step 1: the Secret's entries are %q, want tls.crt, tls.key and broker-ca-bundle.pem", keys)
	}
	tab.upgrade("tls_ca_bundle_file", "helm upgrade", nil)
	sent := shapetest.BrokerCABundle(t, s.brokerDir, addr(pods[0]))
	if strings.Count(sent, "BEGIN CERTIFICATE") != 2 || !strings.Contains(sent, strings.TrimSpace(string(other.PEM()))) {
		t.Fatalf("step 1: the broker sends %d certificates, want the old and the new CA", strings.Count(sent, "BEGIN CERTIFICATE"))
	}
	signIn(s.brokerDir, "step 1, the old CA alone")

	// Step 2: a computer that has logged in once more holds what the broker sent.
	holds := shapetest.TrustDir(t, s.brokerDir, []byte(sent))
	signIn(holds, "step 2, both CAs")

	// Step 3: the same way as "With the same CA", with a certificate from the other CA, for the names of the lab certificate.
	opened := map[string]*shapetest.KeptConn{}
	for _, pod := range pods {
		opened[pod] = shapetest.OpenConn(t, s.brokerDir, addr(pod))
		if st := opened[pod].Status(); st != 200 {
			t.Fatalf("step 3, before the change: a connection to %s gets %d", pod, st)
		}
	}
	was := s.podIdentities(t, pods)
	var oldPrint [2][32]byte
	for i, pod := range pods {
		leaf, _ := shapetest.BrokerShows(t, addr(pod), oldCA)
		oldPrint[i] = sha256.Sum256(leaf.Raw)
	}
	leaf, err := other.Issue(testpki.Leaf{CommonName: "port49 lab broker", DNSNames: []string{"port49-broker", "*." + ns + ".svc", "*." + ns + ".svc.cluster.local"},
		IPs: testpki.Loopback(), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(20 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := testpki.PEMs(leaf)
	if err != nil {
		t.Fatal(err)
	}
	// A certificate with the key of another one (the lab's): the page says the log has "can't be read again" and the old certificate stays in use.
	writeFile(t, filepath.Join(pki, "broker.pem"), string(certPEM))
	writeFile(t, filepath.Join(pki, "broker-key.pem"), labKey)
	if out, err := tab.sh(secretCommand); err != nil {
		t.Fatalf("step 3, the install's command with a pair that does not belong together: %v: %s", err, kindtest.Filter(out))
	}
	for _, pod := range pods {
		// The kubelet brings the Secret within about two minutes, and the broker says so at its second look, up to a minute later.
		shapetest.WaitFor(t, "step 3, the log of "+pod+" to say that the pair can't be read again", 6*time.Minute, func() bool {
			return strings.Contains(s.c.Kubectl("-n", ns, "logs", pod), "can't be read again: tls: private key does not match public key")
		})
		if l, _ := shapetest.BrokerShows(t, addr(pod), oldCA); sha256.Sum256(l.Raw) != oldPrint[indexOf(pods, pod)] {
			t.Fatalf("step 3: %s serves another certificate after a pair that does not belong together", pod)
		}
	}
	writeFile(t, filepath.Join(pki, "broker.pem"), string(certPEM))
	writeFile(t, filepath.Join(pki, "broker-key.pem"), string(keyPEM))
	if out, err := tab.sh(secretCommand); err != nil {
		t.Fatalf("step 3, the install's command for port49-broker-tls, made again: %v: %s", err, kindtest.Filter(out))
	}
	if keys := secretKeys(); !strings.Contains(keys, "broker-ca-bundle.pem") {
		t.Fatalf("step 3: after the Secret was made again its entries are %q: broker-ca-bundle.pem is gone, and the broker that names it does not start again", keys)
	}
	want := sha256.Sum256(leaf.Certificate[0])
	for i, pod := range pods {
		shapetest.WaitFor(t, "step 3, "+pod+" to serve the new certificate", 5*time.Minute, func() bool {
			l, _ := shapetest.BrokerShows(t, addr(pod), oldCA)
			return sha256.Sum256(l.Raw) == want
		})
		if l, _ := shapetest.BrokerShows(t, addr(pod), oldCA); sha256.Sum256(l.Raw) == oldPrint[i] {
			t.Fatalf("step 3: %s still serves the old certificate", pod)
		}
		if _, ok := shapetest.BrokerShows(t, addr(pod), oldCA); ok {
			t.Fatalf("step 3: a client that holds the old CA alone accepts %s", pod)
		}
		if _, ok := shapetest.BrokerShows(t, addr(pod), []byte(sent)); !ok {
			t.Fatalf("step 3: a client that holds both CAs refuses %s", pod)
		}
	}
	if after := s.podIdentities(t, pods); after != was {
		t.Fatalf("step 3: the brokers restarted: before\n%s\nafter\n%s", was, after)
	}
	for _, pod := range pods {
		if st := opened[pod].Status(); st != 200 {
			t.Fatalf("step 3: the connection to %s that was open before the change gets %d", pod, st)
		}
	}
	signIn(holds, "step 3, both CAs")

	// Step 4: the sign-in again, with the CAs the computer saved.
	if again := shapetest.BrokerCABundle(t, holds, addr(pods[0])); !strings.Contains(again, strings.TrimSpace(string(other.PEM()))) {
		t.Fatal("step 4: the broker no longer sends the new CA")
	}
	signIn(holds, "step 4")

	// Step 5: the setting comes out of values.yaml, and helm upgrade runs again.
	step, err := oneStep(tab.steps, "tls_ca_bundle_file", "helm upgrade")
	if err != nil {
		t.Fatal(err)
	}
	tab.edit(func(values map[string]any) {
		if b, ok := nested(values, "config", "broker", "broker"); ok {
			delete(b, "tls_ca_bundle_file")
		} else {
			t.Fatal("step 5: values.yaml has no config.broker.broker to take the setting out of")
		}
	})
	if out, err := tab.sh(step.Commands); err != nil {
		t.Fatalf("step 5, the page's helm upgrade without the setting: %v: %s", err, kindtest.Filter(out))
	}
	if got := shapetest.BrokerCABundle(t, holds, addr(pods[0])); got != "" {
		t.Fatalf("step 5: the broker still sends %d CA certificates", strings.Count(got, "BEGIN CERTIFICATE"))
	}
	onlyNew := shapetest.TrustDir(t, s.brokerDir, other.PEM())
	signIn(onlyNew, "step 5, the new CA alone")
	if _, ok := shapetest.BrokerShows(t, addr(pods[0]), oldCA); ok {
		t.Fatal("step 5: a client that holds the old CA alone accepts the broker")
	}

	// Back to the lab certificate, for the cells after: the install's command again.
	writeFile(t, filepath.Join(pki, "broker.pem"), labCert)
	writeFile(t, filepath.Join(pki, "broker-key.pem"), labKey)
	if out, err := tab.sh(secretCommand); err != nil {
		t.Fatalf("the Secret with the lab certificate again: %v: %s", err, kindtest.Filter(out))
	}
	for _, pod := range pods {
		shapetest.WaitFor(t, pod+" to serve the lab certificate again", 5*time.Minute, func() bool {
			_, ok := shapetest.BrokerShows(t, addr(pod), oldCA)
			return ok
		})
	}
	signIn(s.brokerDir, "at the end, with the lab certificate")
}

func indexOf(list []string, want string) int {
	for i, v := range list {
		if v == want {
			return i
		}
	}
	return -1
}
