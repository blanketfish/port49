package broker

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/internal/totp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// A certificate for a person needs a security key's touch when
// require_hardware_key_touch is on (spec §13 decision 77). Each test here runs
// the three ways a certificate is asked for, over a real TLS connection with no
// client certificate (the exporter value is the connection's own): an OIDC
// sign-in at POST /v1/certificate, a directory password at POST /v1/sign-in,
// and the end of an enrollment at POST /v1/sign-in/confirm. The signer is a
// software key and every certificate is the fixture's own. A failure names the
// field it found wrong, never a value.

// heldSource is the per-source count key of the test connections, which come from the loopback.
const heldSource = "source:127.0.0.1/32"

// touchRig is the mfaFixture with a directory sign-in beside its OIDC one, the
// setting on, and a key the certificate is for (sess) with its touch key's
// attestations.
type touchRig struct {
	*mfaFixture
	dir    *fakeDir
	secret []byte // alice's second factor
	sess   *ecdsa.PrivateKey
	touch  *ecdsa.PrivateKey
	atts   [][]byte
	roots  *pivattest.Anchors
}

func newTouchRig(t *testing.T) *touchRig {
	t.Helper()
	f := newMFAFixture(t, withIssuing(), withAdminRight())
	r := &touchRig{mfaFixture: f}
	f.b.RequireHardwareKeyTouch = true
	f.b.PasswordSignIn = &oidc.PasswordSignIn{PrincipalDomains: []string{"example.com"},
		NewEntriesFor: oidc.DefaultNewEntriesFor, ReopenFor: oidc.DefaultReopenFor,
		FailuresPerPrincipal: oidc.DefaultFailuresPerPrincipal, FailuresPerSource: oidc.DefaultFailuresPerSource,
		Window: oidc.DefaultSignInWindow, TOTPLabel: "port49 (broker.test)"}
	f.b.Enrollments = memory.NewEnrollments(f.b.Now)
	if err := f.b.Enrollments.CreateEnrollmentMark(context.Background(), store.EnrollmentMark{CreatedAt: f.now}); err != nil {
		t.Fatal(err)
	}
	if err := f.b.CheckEnrollmentStore(context.Background()); err != nil {
		t.Fatal(err)
	}
	person := func(name, entry string, created time.Time) fakePerson {
		return fakePerson{password: "right", entry: directory.SignInEntry{
			Identity: directory.Identity{DN: "uid=" + name + ",ou=Staff,dc=example,dc=com", EntryID: entry,
				Principal: "user:" + name + "@example.com", Username: name},
			Server: directory.Server{URI: "ldaps://dc-01.example.com"}, CreatedAt: created}}
	}
	r.dir = &fakeDir{people: map[string]fakePerson{
		"alice": person("alice", "uuid:alice", f.now.Add(-365*24*time.Hour)),
		"carol": person("carol", "uuid:carol", f.now.Add(-time.Hour)), // a new entry: enrollment is open
	}}
	f.b.SignInDirectory = r.dir
	r.secret = f.enrolled(t, alicePrincipal, "uuid:alice")
	r.sess = newECKey(t)
	r.touch, r.atts = f.newToken(t, r.sess.Public(), pivattest.TouchAlways)
	r.roots = f.b.AttestationRoots()
	return r
}

// dialBare is a held connection that presents no client certificate, as a
// sign-in's is.
func (r *touchRig) dialBare(t *testing.T) *mfaConn {
	t.Helper()
	c, err := tls.Dial("tcp", r.addr, &tls.Config{RootCAs: r.ca.Pool(), MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &mfaConn{c: c, br: bufio.NewReader(c)}
}

func exporterUnder(t *testing.T, c *mfaConn, label string) []byte {
	t.Helper()
	cs := c.c.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(label, nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	return ekm
}

// csrFor is a CSR of key whose subject is cn: another cn is another request for
// the same key.
func csrFor(t *testing.T, key *ecdsa.PrivateKey, cn string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// proof is what a touch is made from. Zero fields take the good value.
type proof struct {
	over  []byte                                // the CSR whose hash is signed, default the request's own
	ekm   []byte                                // the exporter value signed, default this connection's under the issue label
	msg   func(sha [32]byte, ekm []byte) []byte // what is signed, default api.IssueMessage
	key   *ecdsa.PrivateKey                     // the signer, default the touch key
	atts  [][]byte                              // the attestations, default the rig's
	label string                                // the exporter label of the default ekm
}

// touchFor is the touch object a request for csr on c carries.
func (r *touchRig) touchFor(t *testing.T, c *mfaConn, csr []byte, p proof) *api.IssueTouch {
	t.Helper()
	if p.over == nil {
		p.over = csr
	}
	if p.label == "" {
		p.label = api.IssueExporterLabel
	}
	if p.ekm == nil {
		p.ekm = exporterUnder(t, c, p.label)
	}
	if p.msg == nil {
		p.msg = func(sha [32]byte, ekm []byte) []byte { return api.IssueMessage(sha, ekm) }
	}
	if p.key == nil {
		p.key = r.touch
	}
	if p.atts == nil {
		p.atts = r.atts
	}
	sig, err := api.SignRefresh(p.key, p.msg(sha256.Sum256(p.over), p.ekm))
	if err != nil {
		t.Fatal(err)
	}
	out := &api.IssueTouch{Signature: b64(sig)}
	for _, a := range p.atts {
		out.Attestation = append(out.Attestation, b64(a))
	}
	return out
}

// issueRoute is one of the three ways to ask for a certificate: its request,
// what must be unmoved after a refusal, and where its refusals are recorded.
type issueRoute struct {
	name  string
	event string
	// post sends the request for csr, carrying touch (nil: none), on c.
	post func(c *mfaConn, csr []byte, touch *api.IssueTouch) (int, []byte)
	// begin takes the counts untouched compares against, as the route's turn begins.
	begin func()
	// untouched fails the test when a refusal spent, counted or asked of the
	// directory anything.
	untouched func()
}

func answerOf(t *testing.T, raw []byte) api.Error {
	t.Helper()
	var e api.Error
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("the answer is not JSON: %d bytes", len(raw))
	}
	return e
}

func (r *touchRig) bodyOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// routes makes the three routes over rig r, in the state each starts from: alice
// enrolled for the first two, and carol's enrollment started for the third (which
// takes a good touch of its own to start).
func (r *touchRig) routes(t *testing.T) []issueRoute {
	t.Helper()
	ctx := context.Background()
	var searches, binds int // the directory's counts as a route's turn begins
	begin := func() { searches, binds = r.dir.searchCount(), r.dir.bindCount() }
	// The OIDC route's one ID token is sent on every attempt, refused or not:
	// it is spent only by the certificate (the final good request).
	oidcTok := r.fixture.signInFor(t, r.iss, r.sess, nil)
	oidcRoute := issueRoute{name: "oidc", event: "issue", begin: begin,
		post: func(c *mfaConn, csr []byte, touch *api.IssueTouch) (int, []byte) {
			return c.post(t, "/v1/certificate", map[string]string{"Authorization": "Bearer " + oidcTok},
				r.bodyOf(t, api.IssueRequest{CSR: b64(csr), Touch: touch}))
		},
		untouched: func() {
			if _, err := r.b.Store.TakeOnce(ctx, issueKey(oidcTok)); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("oidc: the ID token was spent (%v)", err)
			}
		}}

	passwordRoute := issueRoute{name: "password", event: "issue", begin: begin,
		post: func(c *mfaConn, csr []byte, touch *api.IssueTouch) (int, []byte) {
			return c.post(t, "/v1/sign-in", nil, r.bodyOf(t, api.SignInRequest{Name: "alice", Password: "right",
				Code: codeAt(t, r.secret, r.now), CSR: b64(csr), Touch: touch}))
		},
		untouched: func() {
			if r.dir.searchCount() != searches || r.dir.bindCount() != binds {
				t.Errorf("password: the directory was asked (%d searches, %d binds)", r.dir.searchCount()-searches,
					r.dir.bindCount()-binds)
			}
			for _, k := range []string{heldSource, "principal:" + alicePrincipal} {
				if n := r.counted(t, k); n != 0 {
					t.Errorf("password: %s holds %d attempts", k, n)
				}
			}
			if f, err := r.b.Enrollments.GetSecondFactor(ctx, alicePrincipal); err != nil || f.LastStep != 0 {
				t.Errorf("password: the code's step was taken (%d, %v)", f.LastStep, err)
			}
		}}

	// Carol's enrollment is started with a good touch; the handle then waits for
	// the confirms under test.
	bare := r.dialBare(t)
	startCSR := csrFor(t, r.sess, "start")
	code, raw := bare.post(t, "/v1/sign-in", nil, r.bodyOf(t, api.SignInRequest{Name: "carol", Password: "right",
		CSR: b64(startCSR), Touch: r.touchFor(t, bare, startCSR, proof{})}))
	var er api.EnrollResponse
	if code != 202 || json.Unmarshal(raw, &er) != nil {
		t.Fatalf("carol's enrollment did not start with a good touch: %d %s", code, answerOf(t, raw).Error)
	}
	u, err := url.Parse(er.Enroll.URI)
	if err != nil {
		t.Fatal(err)
	}
	carolSecret, err := totp.DecodeSecret(u.Query().Get("secret"))
	if err != nil {
		t.Fatal(err)
	}
	carolP := "user:carol@example.com"
	r.counted(t, heldSource)
	r.counted(t, "principal:"+carolP)
	confirmRoute := issueRoute{name: "confirm", event: "enroll", begin: begin,
		post: func(c *mfaConn, csr []byte, touch *api.IssueTouch) (int, []byte) {
			return c.post(t, "/v1/sign-in/confirm", nil, r.bodyOf(t, api.ConfirmRequest{Handle: er.Enroll.Handle,
				Code: codeAt(t, carolSecret, r.now), CSR: b64(csr), Touch: touch}))
		},
		untouched: func() {
			if n := r.dir.searchCount(); n != searches || r.dir.bindCount() != binds {
				t.Errorf("confirm: the directory was asked (%d searches since the enrollment began)", n-searches)
			}
			for _, k := range []string{heldSource, "principal:" + carolP} {
				if n := r.counted(t, k); n != 0 {
					t.Errorf("confirm: %s holds %d attempts", k, n)
				}
			}
			if f, err := r.b.Enrollments.GetSecondFactor(ctx, carolP); err != nil || f.State == store.SecondFactorActive {
				t.Errorf("confirm: the second factor was confirmed (%v)", err)
			}
		}}
	return []issueRoute{oidcRoute, passwordRoute, confirmRoute}
}

// denies counts the deny records of event with reason.
func (r *touchRig) denies(t *testing.T, event, reason string) int {
	t.Helper()
	n := 0
	for _, rec := range r.recs(t) {
		if rec["event"] == event && rec["verdict"] == "deny" && rec["reason"] == reason {
			n++
		}
	}
	return n
}

// lastTouchWhy is certificate_touch.why on the last issue_touch_refused record of
// event: a fixed word, never the cause the answer gives.
func (r *touchRig) lastTouchWhy(t *testing.T, event string) string {
	t.Helper()
	recs := r.recs(t)
	for i := len(recs) - 1; i >= 0; i-- {
		rec := recs[i]
		if rec["event"] == event && rec["reason"] == "issue_touch_refused" {
			ct, _ := rec["certificate_touch"].(map[string]any)
			why, _ := ct["why"].(string)
			return why
		}
	}
	return "(no record)"
}

// A good touch is issued a certificate on each route, for the CSR's key, and the
// record says the touch was proved (ruling 4).
func TestAGoodTouchIsIssuedACertificate(t *testing.T) {
	r := newTouchRig(t)
	for _, rt := range r.routes(t) {
		c := r.dialBare(t)
		csr := csrFor(t, r.sess, "good")
		code, raw := rt.post(c, csr, r.touchFor(t, c, csr, proof{}))
		var resp api.IssueResponse
		if code != 200 || json.Unmarshal(raw, &resp) != nil {
			t.Fatalf("%s: %d %s", rt.name, code, answerOf(t, raw).Error)
		}
		blk, _ := pem.Decode([]byte(resp.Certificate))
		leaf, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || !r.sess.PublicKey.Equal(leaf.PublicKey) {
			t.Fatalf("%s: the certificate is not for the CSR's key (%v)", rt.name, err)
		}
		found := false
		for _, rec := range r.recs(t) {
			if cert, _ := rec["certificate"].(map[string]any); rec["event"] == "issue" && rec["verdict"] == "permit" &&
				cert != nil && cert["serial"] == resp.Serial {
				found = cert["touch_proved"] == true
			}
		}
		if !found {
			t.Errorf("%s: the issue record does not say the touch was proved", rt.name)
		}
	}
}

// Every proof that is not this request's, this connection's and a genuine
// key's own touch is refused with issue_touch_refused, and nothing is spent,
// counted or asked of the directory (rulings 2 and 3). No proof at all is
// issue_touch_required.
func TestAnIssueTouchThatIsNotRightIsRefusedBeforeAnythingIsSpent(t *testing.T) {
	r := newTouchRig(t)
	other := newECKey(t)
	rogue, err := testpki.NewCA("Rogue Root", r.now.Add(-time.Hour), r.now.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rogueDev, rogueDevKey := r.deviceCert(t, rogue.Cert, rogue.Key)
	rogueTouch, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDev, otherDevKey := r.deviceCert(t, r.root.Cert, r.root.Key)
	twoTouch, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	neverKey, neverAtts := r.newToken(t, r.sess.Public(), pivattest.TouchNever)
	cachedKey, cachedAtts := r.newToken(t, r.sess.Public(), pivattest.TouchCached)
	elseKey, elseAtts := r.newToken(t, other.Public(), pivattest.TouchAlways)

	perLoginMsg := func(sha [32]byte, ekm []byte) []byte { return api.MFAMessage(sha[:], ekm) }
	adminMsg := func(sha [32]byte, ekm []byte) []byte { return api.AdminMessage(sha[:], [32]byte{}, ekm) }

	type refused struct {
		name string
		p    func(t *testing.T, c *mfaConn) proof
		why  string // the fixed word the record carries as certificate_touch.why
	}
	cases := []refused{
		{"a proof for another request's CSR", func(t *testing.T, c *mfaConn) proof { return proof{over: csrFor(t, r.sess, "another")} }, "bad_signature"},
		{"a proof made on another connection", func(t *testing.T, c *mfaConn) proof {
			return proof{ekm: exporterUnder(t, r.dialBare(t), api.IssueExporterLabel)}
		}, "bad_signature"},
		{"a per-login proof's exporter value", func(t *testing.T, c *mfaConn) proof { return proof{label: api.MFAExporterLabel} }, "bad_signature"},
		{"an admin proof's exporter value", func(t *testing.T, c *mfaConn) proof { return proof{label: api.AdminExporterLabel} }, "bad_signature"},
		{"a per-login message replayed here", func(t *testing.T, c *mfaConn) proof {
			return proof{msg: perLoginMsg, label: api.MFAExporterLabel}
		}, "bad_signature"},
		{"a per-login message over this connection's issue exporter value", func(t *testing.T, c *mfaConn) proof {
			return proof{msg: perLoginMsg}
		}, "bad_signature"},
		{"an admin message replayed here", func(t *testing.T, c *mfaConn) proof {
			return proof{msg: adminMsg, label: api.AdminExporterLabel}
		}, "bad_signature"},
		{"an admin message over this connection's issue exporter value", func(t *testing.T, c *mfaConn) proof {
			return proof{msg: adminMsg}
		}, "bad_signature"},
		{"the signature of a key that is not the touch key", func(t *testing.T, c *mfaConn) proof { return proof{key: other} }, "bad_signature"},
		{"a touch policy of never", func(t *testing.T, c *mfaConn) proof { return proof{key: neverKey, atts: neverAtts} }, "touch_policy"},
		{"a touch policy of cached", func(t *testing.T, c *mfaConn) proof { return proof{key: cachedKey, atts: cachedAtts} }, "touch_policy"},
		{"two devices", func(t *testing.T, c *mfaConn) proof {
			return proof{key: twoTouch, atts: [][]byte{r.slotCert(t, otherDev, otherDevKey, &twoTouch.PublicKey, pivattest.TouchAlways),
				r.device.Raw, r.atts[2]}}
		}, "touch_slot_chain"},
		{"a session slot whose key is not the CSR's", func(t *testing.T, c *mfaConn) proof { return proof{key: elseKey, atts: elseAtts} }, "session_key"},
		{"a device the roots do not cover", func(t *testing.T, c *mfaConn) proof {
			return proof{key: rogueTouch, atts: [][]byte{r.slotCert(t, rogueDev, rogueDevKey, &rogueTouch.PublicKey, pivattest.TouchAlways),
				rogueDev.Raw, r.slotCert(t, rogueDev, rogueDevKey, r.sess.Public(), pivattest.TouchNever)}}
		}, "touch_slot_chain"},
		{"too few attestations", func(t *testing.T, c *mfaConn) proof { return proof{atts: r.atts[:2]} }, "malformed_proof"},
		{"an attestation that is not a certificate", func(t *testing.T, c *mfaConn) proof {
			return proof{atts: [][]byte{r.atts[0], []byte("not a certificate"), r.atts[2]}}
		}, "malformed_proof"},
	}
	for _, rt := range r.routes(t) {
		rt.begin()
		secretsSeen := map[string]bool{}
		for _, tc := range cases {
			c := r.dialBare(t)
			csr := csrFor(t, r.sess, "good")
			touch := r.touchFor(t, c, csr, tc.p(t, c))
			secretsSeen[touch.Signature] = true
			before := r.denies(t, rt.event, "issue_touch_refused")
			code, raw := rt.post(c, csr, touch)
			if e := answerOf(t, raw); code != 401 || e.Error != "issue_touch_refused" || e.Detail == "" {
				t.Errorf("%s, %s: answered %d %s, want 401 issue_touch_refused with a cause", rt.name, tc.name, code, e.Error)
			}
			if n := r.denies(t, rt.event, "issue_touch_refused"); n != before+1 {
				t.Errorf("%s, %s: %d new deny records, want 1", rt.name, tc.name, n-before)
			}
			if got := r.lastTouchWhy(t, rt.event); got != tc.why {
				t.Errorf("%s, %s: the record's certificate_touch.why is %q, want %q", rt.name, tc.name, got, tc.why)
			}
			rt.untouched()
		}
		// No proof at all.
		c := r.dialBare(t)
		before := r.denies(t, rt.event, "issue_touch_required")
		code, raw := rt.post(c, csrFor(t, r.sess, "good"), nil)
		if e := answerOf(t, raw); code != 401 || e.Error != "issue_touch_required" || e.Detail == "" {
			t.Errorf("%s, no proof: answered %d %s, want 401 issue_touch_required", rt.name, code, e.Error)
		} else if !strings.Contains(e.Detail, "update port49") || !strings.Contains(e.Detail, "port49 hwkey setup") {
			// An older client cannot send a touch, so setting its key up does not help it.
			t.Errorf("%s, no proof: the answer %q does not say to set up the key and then to update port49", rt.name, e.Detail)
		}
		if n := r.denies(t, rt.event, "issue_touch_required"); n != before+1 {
			t.Errorf("%s, no proof: %d new deny records, want 1", rt.name, n-before)
		}
		rt.untouched()
		// The same request, now with a good proof, is issued: what the refusals
		// left unspent is still there to spend.
		c = r.dialBare(t)
		csr := csrFor(t, r.sess, "good")
		if code, raw := rt.post(c, csr, r.touchFor(t, c, csr, proof{})); code != 200 {
			t.Errorf("%s: after the refusals a good proof was answered %d %s", rt.name, code, answerOf(t, raw).Error)
		}
		// Nothing a proof holds is ever in the log.
		for sig := range secretsSeen {
			if strings.Contains(r.logs.String(), sig) {
				t.Errorf("%s: the log holds a signature", rt.name)
			}
		}
		for _, a := range r.atts {
			if strings.Contains(r.logs.String(), b64(a)) {
				t.Errorf("%s: the log holds an attestation", rt.name)
			}
		}
	}
}

// port49_issue_touch_total counts each outcome of a certificate request's touch,
// on every route, with a fixed word and nothing else: no person, source or device.
func TestTheIssueTouchCounterCountsEachOutcomeWithItsWord(t *testing.T) {
	r := newTouchRig(t)
	count := func(outcome, why string) int {
		return int(testutil.ToFloat64(r.b.Metrics.IssueTouch.WithLabelValues(outcome, why)))
	}
	routes := r.routes(t)
	for _, rt := range routes {
		rt.begin()
		c := r.dialBare(t)
		csr := csrFor(t, r.sess, "good")
		rt.post(c, csr, r.touchFor(t, c, csr, proof{}))
		c = r.dialBare(t)
		rt.post(c, csr, r.touchFor(t, c, csr, proof{over: csrFor(t, r.sess, "another")}))
		rt.post(r.dialBare(t), csr, nil)
		neverKey, neverAtts := r.newToken(t, r.sess.Public(), pivattest.TouchNever)
		c = r.dialBare(t)
		rt.post(c, csr, r.touchFor(t, c, csr, proof{key: neverKey, atts: neverAtts}))
		r.b.SetAttestationRoots(nil)
		rt.post(r.dialBare(t), csr, nil)
		r.b.SetAttestationRoots(r.roots)
	}
	// The confirm route's start is a sign-in with a good touch of its own.
	n := len(routes)
	for _, want := range []struct {
		outcome, why string
		n            int
	}{{"proved", "none", n + 1}, {"required", "none", n}, {"refused", "bad_signature", n}, {"refused", "touch_policy", n},
		{"unavailable", "none", n}, {"refused", "session_key", 0}} {
		if got := count(want.outcome, want.why); got != want.n {
			t.Errorf("port49_issue_touch_total{outcome=%q,why=%q} is %d, want %d", want.outcome, want.why, got, want.n)
		}
	}
	// Every series exists from the first scrape, so an alert has a zero to start from.
	reg := prometheus.NewRegistry()
	metrics.New(reg)
	if n, err := testutil.GatherAndCount(reg, "port49_issue_touch_total"); err != nil || n != 12 {
		t.Errorf("a fresh broker exports %d issue-touch series (%v), want 12", n, err)
	}
}

// A request whose body never arrives while the setting is on (a missed touch, Ctrl-C, a dropped
// connection) is no bad credential: it has a count of its own, and a record that no touch came only where an OIDC
// sign-in names the person.
func TestARequestWhoseBodyNeverArrivesIsNoBadCredential(t *testing.T) {
	r := newTouchRig(t)
	tok := r.fixture.signInFor(t, r.iss, r.sess, nil)
	for _, c := range []struct {
		path string
		hdr  map[string]string
	}{{"/v1/certificate", map[string]string{"Authorization": "Bearer " + tok}}, {"/v1/sign-in", nil}, {"/v1/sign-in/confirm", nil}} {
		before := len(r.recs(t))
		was := testutil.ToFloat64(r.b.Metrics.IssueTouch.WithLabelValues("abandoned", "none"))
		conn := r.dialBare(t)
		var h strings.Builder
		for k, v := range c.hdr {
			h.WriteString(k + ": " + v + "\r\n")
		}
		// Headers, the start of a chunk, and the connection dropped.
		if _, err := conn.c.Write([]byte("POST " + c.path + " HTTP/1.1\r\nHost: broker\r\nContent-Type: application/json\r\n" +
			h.String() + "Transfer-Encoding: chunked\r\n\r\n20\r\n{\"csr\":\"")); err != nil {
			t.Fatal(err)
		}
		conn.c.Close()
		deadline := time.Now().Add(5 * time.Second)
		for testutil.ToFloat64(r.b.Metrics.IssueTouch.WithLabelValues("abandoned", "none")) == was && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := testutil.ToFloat64(r.b.Metrics.IssueTouch.WithLabelValues("abandoned", "none")); got != was+1 {
			t.Errorf("%s: abandoned is %v, want %v", c.path, got, was+1)
		}
		if c.hdr == nil { // nobody was named, so there is nobody to record
			if n := len(r.recs(t)); n != before {
				t.Errorf("%s: %d records were written for a body that never arrived: %v", c.path, n-before, r.recs(t)[before:])
			}
			continue
		}
		// The bearer's sign-in verified, so whoever holds it leaves a trace: a touch was needed and none came. It is no bad credential.
		for len(r.recs(t)) == before && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		recs := r.recs(t)[before:]
		if len(recs) != 1 || recs[0]["event"] != "issue" || recs[0]["verdict"] != "deny" ||
			recs[0]["reason"] != "issue_touch_required" || recs[0]["principal"] == nil {
			t.Errorf("%s: want one issue deny issue_touch_required naming the person, got %d records", c.path, len(recs))
		}
	}
}

// With no attestation roots in force at run time, the broker issues nothing, and
// spends and counts nothing: 503 issuance_unavailable, not the person's refusal.
// A proof with no roots to judge it is no reason to let a certificate through.
func TestWithNoRootsAtRunTimeNothingIsIssued(t *testing.T) {
	r := newTouchRig(t)
	for _, rt := range r.routes(t) {
		rt.begin()
		r.b.SetAttestationRoots(nil)
		for name, withProof := range map[string]bool{"with a proof": true, "with no proof": false} {
			c := r.dialBare(t)
			csr := csrFor(t, r.sess, "good")
			var touch *api.IssueTouch
			if withProof {
				touch = r.touchFor(t, c, csr, proof{})
			}
			code, raw := rt.post(c, csr, touch)
			if e := answerOf(t, raw); code != 503 || e.Error != "issuance_unavailable" {
				t.Errorf("%s, %s: answered %d %s, want 503 issuance_unavailable", rt.name, name, code, e.Error)
			}
			rt.untouched()
		}
		r.b.SetAttestationRoots(r.roots)
		c := r.dialBare(t)
		csr := csrFor(t, r.sess, "good")
		if code, raw := rt.post(c, csr, r.touchFor(t, c, csr, proof{})); code != 200 {
			t.Errorf("%s: with the roots back a good proof was answered %d %s", rt.name, code, answerOf(t, raw).Error)
		}
	}
}

// With the setting off, a proof that is sent is ignored and nothing else changes:
// the answers are the ones a request with no proof gets, byte for byte, and no
// record says a touch was proved.
func TestWithTheSettingOffAProofIsIgnored(t *testing.T) {
	r := newTouchRig(t)
	r.b.RequireHardwareKeyTouch = false
	junk := &api.IssueTouch{Signature: "x", Attestation: []string{"y"}}
	// A wrong password answers the same with and without the proof.
	send := func(touch *api.IssueTouch, password string) (int, string) {
		r.advance(time.Minute) // a fresh code each time: a step is taken even by a wrong password
		c := r.dialBare(t)
		code, raw := c.post(t, "/v1/sign-in", nil, r.bodyOf(t, api.SignInRequest{Name: "alice", Password: password,
			Code: codeAt(t, r.secret, r.now), CSR: b64(csrFor(t, r.sess, "x")), Touch: touch}))
		return code, string(raw)
	}
	c1, b1 := send(nil, "wrong")
	r.counted(t, heldSource)
	r.counted(t, "principal:"+alicePrincipal)
	c2, b2 := send(junk, "wrong")
	r.counted(t, heldSource)
	r.counted(t, "principal:"+alicePrincipal)
	if c1 != c2 || b1 != b2 || c1 != 401 {
		t.Fatalf("a proof changed the answer to a refusal:\n%d %s\n%d %s", c1, b1, c2, b2)
	}
	r.advance(time.Minute)
	// And a good request with a junk proof is issued, with no touch recorded.
	for _, rt := range r.routes(t) {
		c := r.dialBare(t)
		code, raw := rt.post(c, csrFor(t, r.sess, "good"), junk)
		if code != 200 {
			t.Errorf("%s: a junk proof with the setting off was answered %d %s", rt.name, code, answerOf(t, raw).Error)
		}
	}
	for _, rec := range r.recs(t) {
		if cert, _ := rec["certificate"].(map[string]any); cert != nil && cert["touch_proved"] != nil {
			t.Fatalf("a touch is recorded as proved with the setting off: %v", cert)
		}
	}
	if strings.Contains(r.logs.String(), "issue_touch") {
		t.Fatal("a touch reason is in the log with the setting off")
	}
	// And with no roots at all, which a setting off never needed.
	r.b.SetAttestationRoots(nil)
	r.advance(time.Minute)
	c := r.dialBare(t)
	if code, _ := c.post(t, "/v1/sign-in", nil, r.bodyOf(t, api.SignInRequest{Name: "alice", Password: "right",
		Code: codeAt(t, r.secret, r.now), CSR: b64(csrFor(t, r.sess, "z"))})); code != 200 {
		t.Fatalf("with the setting off and no roots a sign-in was answered %d", code)
	}
}

// An issue proof is no proof for anything else: it is not accepted at POST
// /v1/mfa, and not as an admin proof (ruling 2). Both are tried with the
// strongest forgery there is: the issue message over the challenge the call was
// given, signed by alice's own touch key on her own connection.
func TestAnIssueSignatureProvesNothingElse(t *testing.T) {
	r := newTouchRig(t)
	alice := r.alice

	var sha [32]byte
	for name, label := range map[string]string{"at the per-login label": api.MFAExporterLabel, "at the issue label": api.IssueExporterLabel} {
		ch := r.ask(t, alice, "core-sw01") // a refused proof spends its challenge
		copy(sha[:], mfaChallengeBytes(t, ch))
		sig, err := api.SignRefresh(alice.touchKey, api.IssueMessage(sha, exporterUnder(t, alice.conn, label)))
		if err != nil {
			t.Fatal(err)
		}
		code, body := r.postTouchAs(t, alice.conn, alice.agent, ch, sig, alice.atts)
		if code != 401 || !strings.Contains(body, "per_login_mfa_refused") {
			t.Errorf("an issue signature %s at /v1/mfa: %d %s", name, code, answerOf(t, []byte(body)).Error)
		}
	}

	for name, label := range map[string]string{"at the admin label": api.AdminExporterLabel, "at the issue label": api.IssueExporterLabel} {
		adminCh := r.adminAsk(t, alice.conn, revokePath, bobBody)
		copy(sha[:], mfaChallengeBytes(t, adminCh.Challenge))
		sig, err := api.SignRefresh(alice.touchKey, api.IssueMessage(sha, exporterUnder(t, alice.conn, label)))
		if err != nil {
			t.Fatal(err)
		}
		code, raw := r.adminSend(t, alice.conn, revokePath, bobBody, adminHeader(t, adminCh.Challenge, sig, alice.atts))
		if code != 401 || decodeAdminAnswer(t, raw).Error != "admin_touch_refused" {
			t.Errorf("an issue signature %s as an admin proof: %d %s", name, code, decodeAdminAnswer(t, raw).Error)
		}
	}
	if r.marked(t, bobKey) {
		t.Fatal("an issue signature revoked bob")
	}
}

// A refused touch is never a reason for the person to be told more than it
// says: the answer to a refusal carries no attestation, no signature and no
// token the request sent.
func TestAnIssueRefusalEchoesNothingSent(t *testing.T) {
	r := newTouchRig(t)
	rt := r.routes(t)[1]
	c := r.dialBare(t)
	csr := csrFor(t, r.sess, "good")
	touch := r.touchFor(t, c, csr, proof{over: csrFor(t, r.sess, "another")})
	_, raw := rt.post(c, csr, touch)
	for _, secret := range append([]string{touch.Signature, "right"}, touch.Attestation...) {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("the answer echoes what the request sent: %s", raw)
		}
	}
}
