//go:build compose

package compose

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/oidc/oidctest"
	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const (
	composeGateway = "172.30.49.1" // the stack's network gateway: where the containers reach the host
	idpPort        = "18445"
)

// withSignIn gives the broker of s a sign-in through an identity provider that the test serves on the stack's gateway, with a certificate of the lab CA
// (which the broker's volume holds as client-ca.pem), and `issuance: {}`. It creates the containers and so the network first, because the gateway is an
// address of the host only when the network is there.
func (s stack) withSignIn() *oidctest.Issuer {
	s.t.Helper()
	p := filepath.Join(s.config, "port49-broker.yaml")
	b, err := os.ReadFile(p)
	if err != nil {
		s.t.Fatal(err)
	}
	cfg := string(b)
	const x509 = "      - {type: x509, trust_anchor_file: /etc/port49/broker/client-ca.pem}\n"
	if !strings.Contains(cfg, x509) || !strings.Contains(cfg, "    # issuance: {}") {
		s.t.Fatal("the shipped broker config no longer has the x509 entry and the commented issuance this test turns on")
	}
	// The stack's test configuration asks every sign-in for a security key's touch (shapetest.AdminBroker, for the admin cells). This test signs in
	// by OIDC with no key, so that line is left out; the page under test says nothing about it.
	touch := regexp.MustCompile(`(?m)^    per_login_mfa:\n      hardware_key_touch: \{[^\n]*\}\n`)
	if !touch.MatchString(cfg) {
		s.t.Fatal("the stack's broker config no longer has the per_login_mfa block that shapetest.AdminBroker adds")
	}
	cfg = touch.ReplaceAllString(cfg, "")
	s.run("build")
	s.run("create")
	from, until := time.Now().Add(-time.Hour), time.Now().Add(20*time.Hour)
	cert, err := s.cas.Broker.Issue(testpki.Leaf{CommonName: "idp", IPs: []net.IP{net.ParseIP(composeGateway)}, NotBefore: from, NotAfter: until})
	if err != nil {
		s.t.Fatal(err)
	}
	l, err := net.Listen("tcp", net.JoinHostPort(composeGateway, idpPort))
	if err != nil {
		s.t.Fatalf("an identity provider at %s:%s: %v", composeGateway, idpPort, err)
	}
	idp := oidctest.NewIssuerOn(s.t, l, tls.Certificate(cert))
	cfg = strings.Replace(cfg, x509, x509+"      - {type: oidc, issuer: "+idp.URL+", client_id: port49-cli, principal_claim: email, principal_domains: [example.com], ca_file: /etc/port49/broker/client-ca.pem}\n", 1)
	cfg = strings.Replace(cfg, "    # issuance: {}", "    issuance: {}", 1)
	if err := os.WriteFile(p, []byte(cfg), 0o644); err != nil {
		s.t.Fatal(err)
	}
	return idp
}

var composeIssuingAs = regexp.MustCompile(`issuing as .*sha256:([0-9a-f]+)`)

// lastFingerprint is the fingerprint of the last `issuing as` line in text, or "".
func lastFingerprint(text string) string {
	all := composeIssuingAs.FindAllStringSubmatch(text, -1)
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1][1]
}

// TestComposeIssuingCAIsLostAndMadeAgain is "If the CA is lost" (operate/keys/issuing-ca.md), Containers tab, run as written: the broker signs people in with
// OIDC and has a CA from step 7 of the README; the volume broker-state loses the CA's files and the broker, started again, refuses every sign-in; the
// page's three steps find the old fingerprint, make a new CA and have etcd forget the old one; then a sign-in works and the lost CA's certificate is refused.
func TestComposeIssuingCAIsLostAndMadeAgain(t *testing.T) {
	blocks, text, ok := containerBlocks(t, issuingCAPage, "## If the CA is lost {#if-the-ca-is-lost}")
	if !ok {
		t.Fatal("operate/keys/issuing-ca.md has no Containers tab under \"If the CA is lost\"")
	}
	_ = text
	var look, clear, forget string
	for _, blk := range blocks {
		switch {
		case strings.Contains(blk, "grep 'issuing as'"):
			look = blk
		case strings.Contains(blk, "docker compose stop port49-broker") && strings.Contains(blk, "init-issuing-ca"):
			clear = blk
		case strings.Contains(blk, "forget-issuing-ca"):
			forget = blk
		}
	}
	if look == "" || clear == "" || forget == "" {
		t.Fatalf("the Containers tab of \"If the CA is lost\" has the blocks:\n%s", strings.Join(blocks, "\n--\n"))
	}
	s := newStack(t)
	idp := s.withSignIn()
	r := newRestoreRun(t, s)
	brokerDir := filepath.Join(s.local, "broker")
	s.run("up", "-d")
	s.ready("127.0.0.1:9050")
	s.ready("127.0.0.1:9049")

	// Step 7 of the README makes the CA: the lines that make it run once, the look in the logs is repeated until the broker has said it.
	readme, err := os.ReadFile("../../deploy/compose/README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(string(readme), "## 7. Make the issuing CA")
	after, _, _ = strings.Cut(after, "\n## 8.")
	var once, ask []string
	for _, blk := range shBlocksOf(after) {
		for _, l := range strings.Split(strings.TrimSpace(blk), "\n") {
			if strings.Contains(l, "grep 'issuing as'") {
				ask = append(ask, l)
			} else {
				once = append(once, l)
			}
		}
	}
	if len(ask) != 1 || len(once) < 2 {
		t.Fatalf("step 7 of the compose README has %d look lines and %d others", len(ask), len(once))
	}
	r.must("step 7, make the CA", strings.Join(once, "\n"))
	shapetest.WaitFor(t, "the broker's log to say `issuing as`", 2*time.Minute, func() bool { _, err := r.sh(ask[0]); return err == nil })
	s.ready("127.0.0.1:9050")
	old := lastFingerprint(r.must("the old fingerprint", ask[0]))
	if old == "" {
		t.Fatal("no fingerprint in the broker's log")
	}
	c1 := shapetest.SignIn(t, idp, brokerDir, "127.0.0.1:8443", "alice@example.com")
	mints := func(p shapetest.Person) bool {
		a := shapetest.MintAnswerWith(t, brokerDir, p, "127.0.0.1:8443", "smoke1")
		return a.Status == 200 && a.Login
	}
	if a := shapetest.MintAnswerWith(t, brokerDir, c1, "127.0.0.1:8443", "smoke1"); a.Status != 200 || !a.Login {
		// The broker's JSON records, decoded; only four fixed fields are printed (closed values, no free text), and no line of the log as it is.
		reasons := ""
		for _, l := range strings.Split(s.run("logs", "--no-color", "port49-broker"), "\n") {
			var r struct {
				TS      string `json:"ts"`
				Event   string `json:"event"`
				Verdict string `json:"verdict"`
				Reason  string `json:"reason"`
			}
			if i := strings.Index(l, "{"); i >= 0 && json.Unmarshal([]byte(l[i:]), &r) == nil && r.Reason != "" {
				reasons += fmt.Sprintf("ts=%s event=%s verdict=%s reason=%s\n", r.TS, r.Event, r.Verdict, r.Reason)
			}
		}
		t.Fatalf("alice's certificate from the sign-in got no login credential before the CA was lost: %s\nthe broker's records with a reason (ts, event, verdict, reason):\n%s", a.Why(), reasons)
	}

	// The loss: the CA's files are gone from the volume, and the broker is started again.
	r.must("stopping the broker", "docker compose stop port49-broker")
	r.must("losing the CA", "docker run --rm -v "+project+"_broker-state:/a alpine:3.22 rm -f /a/issuing-ca.pem /a/issuing-ca.key /a/issuing-ca-previous.pem /a/issuing-ca-next.pem /a/issuing-ca-next.key")
	r.must("starting the broker", "docker compose start port49-broker")
	s.ready("127.0.0.1:9050")
	if status, _, _ := shapetest.TrySignIn(t, idp, brokerDir, "127.0.0.1:8443", "alice@example.com"); status == 200 {
		t.Fatal("a sign-in worked on a broker with no issuing CA")
	}

	// The page, with this project's volume and the fingerprint it asks for.
	fill := strings.NewReplacer("port49_broker-state", project+"_broker-state", "<the old fingerprint>", old)
	if out := r.must("the old fingerprint, as the page finds it", fill.Replace(look)); !strings.Contains(out, "sha256:"+old) {
		t.Fatalf("the page's look does not show the old fingerprint %s:\n%s", old, out)
	}
	r.must("stop, clear, make the new CA", fill.Replace(clear))
	// With no log, the page says: "sha256:" and 64 digits removes nothing and prints the fingerprint etcd has.
	var forgetLine string
	for _, l := range strings.Split(forget, "\n") {
		if strings.Contains(l, "forget-issuing-ca") {
			forgetLine = l
		}
	}
	if out, err := r.sh(strings.ReplaceAll(forgetLine, "sha256:<the old fingerprint>", "sha256:"+strings.Repeat("0", 64)) + " 2>&1"); err == nil ||
		!strings.Contains(out, "sha256:"+old) || !strings.Contains(out, "nothing removed") {
		t.Fatalf("forget-issuing-ca with 64 zeros should fail, print the fingerprint etcd has (%s) and say nothing was removed: %v\n%s", old, err, out)
	}
	r.must("forget the old CA, start", fill.Replace(forget))
	s.ready("127.0.0.1:9050")
	shapetest.WaitFor(t, "the broker to issue as a new CA", time.Minute, func() bool {
		out, _ := r.sh(look)
		now := lastFingerprint(out)
		return now != "" && now != old
	})
	if !mints(shapetest.SignIn(t, idp, brokerDir, "127.0.0.1:8443", "alice@example.com")) {
		t.Fatal("a new sign-in got no token after the page's steps")
	}
	if mints(c1) {
		t.Fatal("C1, a certificate of the lost CA, still gets a token")
	}
}

// shBlocksOf is the shell blocks of text, as written.
func shBlocksOf(text string) []string {
	var out []string
	for _, b := range docblocks.Lang(text, "sh") {
		out = append(out, b.Body)
	}
	return out
}
