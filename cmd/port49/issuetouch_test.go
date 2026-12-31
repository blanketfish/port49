package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/hwkey"
	"github.com/blanketfish/port49/internal/hwkey/hwfake"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/internal/testpki"
)

// `port49 login` at a broker that issues a certificate only with a security
// key's touch (spec §13 decision 77): it reads that from the config, checks
// the keys before a browser or a password, and touches last, on the connection
// the proof is for. The keys are fakes (hwfake) and the broker's check is the
// real signature check over its own connection's exporter value.

// touchWorld is a token with a login key and a touch key, and the attestation
// roots a broker would serve.
type touchWorld struct {
	piv            *testpki.PIV
	session, touch *hwfake.Key
	rootsPEM       string
	// events is what happened, in order: the prompts, the touch, the broker's receipt.
	mu     sync.Mutex
	events []string
}

func (w *touchWorld) note(e string) {
	w.mu.Lock()
	w.events = append(w.events, e)
	w.mu.Unlock()
}

func (w *touchWorld) log() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.events...)
}

func newTouchWorld(t *testing.T, touchPolicy byte) *touchWorld {
	t.Helper()
	piv, err := testpki.NewPIV(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	mk := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	sk, tk := mk(), mk()
	a9, _ := piv.Slot(&sk.PublicKey, pivattest.TouchNever)
	a9c, _ := piv.Slot(&tk.PublicKey, touchPolicy)
	w := &touchWorld{piv: piv, rootsPEM: string(piv.Anchors())}
	w.session = hwfake.New(sk, "/usr/lib/libykcs11.so", "12345678")
	w.touch = hwfake.New(tk, "/usr/lib/libykcs11.so", "12345678")
	for _, k := range []*hwfake.Key{w.session, w.touch} {
		k.SetCertificates(piv.Device, a9, a9c)
	}
	w.touch.OnSign(func() error { w.note("touch"); return nil })
	savedOpen := openKeyRef
	// The login key is the reference with id %01, the touch key any other.
	openKeyRef = func(ref string, _ []byte) (hwkey.Key, error) {
		if strings.Contains(ref, "id=%01") {
			return w.session, nil
		}
		return w.touch, nil
	}
	savedHas := hasPKCS11
	hasPKCS11 = true
	t.Cleanup(func() { openKeyRef, hasPKCS11 = savedOpen, savedHas })
	return w
}

// config is the broker's /v1/config for a broker that asks for the touch, with
// the roots it serves.
func (w *touchWorld) config(touch bool) api.Config {
	c := api.Config{Methods: []string{"directory_password"}, SignIn: &api.SignInConfig{SecondFactor: "totp"},
		Issuance: &api.Issuance{CertificateLifetimeSeconds: 3600, HardwareKeyTouchRequired: touch}}
	if touch {
		c.HardwareKeyTouch = &api.HardwareKeyTouchConfig{AttestationRootsPEM: w.rootsPEM}
	}
	return c
}

func touchFlags(b *signInBroker) *sessionFlags {
	sf := signInFlags(b)
	sf.issuedKey = "pkcs11:token=YubiKey;id=%01"
	sf.touchKey = "pkcs11:token=YubiKey;id=%02"
	return sf
}

// A fake broker that judges a touch as the real one does for the signature: the
// touch key signed api.IssueMessage over the SHA-256 of the CSR sent and this
// connection's exporter value under the issue label. It records which
// connection each request came on. It keeps every connection open, which the
// real broker does not (see issuetouch_real_linux_test.go, which uses it), so
// nothing here says the login works at a real one.
type touchBroker struct {
	*signInBroker
	w      *touchWorld
	mu     sync.Mutex
	conns  map[string][]string // path to the remote addresses it came from
	judged []string            // what each request carrying a touch came to
}

func newTouchBroker(t *testing.T, w *touchWorld, enroll bool) *touchBroker {
	t.Helper()
	tb := &touchBroker{w: w, conns: map[string][]string{}}
	judge := func(r *http.Request, csrB64 string, touch *api.IssueTouch) string {
		if touch == nil {
			return "none"
		}
		der, err := base64.RawURLEncoding.DecodeString(csrB64)
		if err != nil {
			return "bad csr"
		}
		sig, err := base64.RawURLEncoding.DecodeString(touch.Signature)
		if err != nil || len(touch.Attestation) != 3 {
			return "malformed"
		}
		ekm, err := r.TLS.ExportKeyingMaterial(api.IssueExporterLabel, nil, 32)
		if err != nil {
			return "no exporter"
		}
		sum := sha256.Sum256(api.IssueMessage(sha256.Sum256(der), ekm))
		if !ecdsa.VerifyASN1(&w.touch.PrivateKey.PublicKey, sum[:], sig) {
			return "bad signature"
		}
		return "ok"
	}
	note := func(r *http.Request) {
		tb.mu.Lock()
		tb.conns[r.URL.Path] = append(tb.conns[r.URL.Path], r.RemoteAddr)
		tb.mu.Unlock()
	}
	config := func(rw http.ResponseWriter, r *http.Request) {
		note(r)
		jsonAnswer(200, w.config(true))(rw, r)
	}
	signIn := func(rw http.ResponseWriter, r *http.Request) {
		note(r)
		var req api.SignInRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		got := judge(r, req.CSR, req.Touch)
		tb.mu.Lock()
		tb.judged = append(tb.judged, "sign-in "+got)
		tb.mu.Unlock()
		w.note("post sign-in")
		if got != "ok" {
			answerWith(401, "issue_touch_required", "a touch is needed")(rw, r)
			return
		}
		if enroll && req.Code == "" {
			enrollAnswer()(rw, r)
			return
		}
		issuedAnswer()(rw, r)
	}
	confirm := func(rw http.ResponseWriter, r *http.Request) {
		note(r)
		var req api.ConfirmRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		got := judge(r, req.CSR, req.Touch)
		tb.mu.Lock()
		tb.judged = append(tb.judged, "confirm "+got)
		tb.mu.Unlock()
		w.note("post confirm")
		if got != "ok" {
			answerWith(401, "issue_touch_required", "a touch is needed")(rw, r)
			return
		}
		issuedAnswer()(rw, r)
	}
	tb.signInBroker = newSignInBroker(t, config, signIn, confirm)
	return tb
}

func (tb *touchBroker) judgements() []string {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return append([]string(nil), tb.judged...)
}

// typingInto is typing, recording each prompt in w's event log.
func typingInto(t *testing.T, w *touchWorld, line string, secrets ...string) {
	t.Helper()
	asked := typing(t, line, secrets...)
	inner := readSecret
	readSecret = func(prompt string, s io.Writer) (string, error) {
		w.note("prompt")
		return inner(prompt, s)
	}
	_ = asked
}

// newTouchSigner for a broker that serves roots, with keys of one token that
// the roots cover: it opens the touch key, finds both on one token, and holds
// three attestations.
func TestATouchSignerChecksTheKeysAndTheBrokersRoots(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	sf := &sessionFlags{broker: "https://broker.example.com:4950", touchKey: "pkcs11:x"}
	ts, err := newTouchSigner(sf, w.session, w.config(true), io.Discard)
	if err != nil || len(ts.chain) != 3 {
		t.Fatalf("a good pair: %v", err)
	}
	ts.close()

	// Another token's touch key, a touch policy that is not always, a broker with
	// no roots, and a touch key that does not open: each is said, with what to do,
	// before anything else.
	other := newTouchWorld(t, pivattest.TouchAlways)
	never := newTouchWorld(t, pivattest.TouchNever)
	other.touch = hwfake.New(other.touch.PrivateKey, "/usr/lib/libykcs11.so", "99999999")
	for name, c := range map[string]struct {
		world   *touchWorld
		session hwkey.Key
		conf    api.Config
		open    func(string, []byte) (hwkey.Key, error)
		want    []string
	}{
		"touch key on another token": {other, other.session, other.config(true),
			func(string, []byte) (hwkey.Key, error) { return other.touch, nil },
			[]string{"sign_in_key", "touch_key", "not on one security key", "port49 hwkey setup"}},
		"touch policy never": {never, never.session, never.config(true), nil,
			[]string{"would not be accepted", "touch", "port49 hwkey status"}},
		"no roots served": {w, w.session, w.config(false), nil, []string{"cannot check security keys", "tell its operator"}},
		"the key does not open": {w, w.session, w.config(true),
			func(string, []byte) (hwkey.Key, error) { return nil, io.ErrUnexpectedEOF },
			[]string{"touch key did not open", "plug in your security key", "port49 hwkey setup"}},
	} {
		if c.open != nil {
			saved := openKeyRef
			openKeyRef = c.open
			t.Cleanup(func() { openKeyRef = saved })
		} else {
			saved := openKeyRef
			openKeyRef = func(string, []byte) (hwkey.Key, error) { return c.world.touch, nil }
			t.Cleanup(func() { openKeyRef = saved })
		}
		c.conf.HardwareKeyTouch = ifRoots(c.conf, c.world)
		_, err := newTouchSigner(sf, c.session, c.conf, io.Discard)
		if err == nil {
			t.Errorf("%s: no refusal", name)
			continue
		}
		for _, want := range c.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q lacks %q", name, err, want)
			}
		}
	}
}

func ifRoots(c api.Config, w *touchWorld) *api.HardwareKeyTouchConfig {
	if c.HardwareKeyTouch == nil {
		return nil
	}
	return &api.HardwareKeyTouchConfig{AttestationRootsPEM: w.rootsPEM}
}

// With a touch asked for, a computer set up for no security key is told so
// before anything is asked: no prompt, no request.
func TestNoSecurityKeyIsSaidBeforeAnythingIsAsked(t *testing.T) {
	for name, c := range map[string]struct {
		set    func(sf *sessionFlags)
		module bool
		want   string
	}{
		"no touch_key":      {func(sf *sessionFlags) { sf.touchKey = "" }, true, "sign_in_key and touch_key"},
		"no sign_in_key":    {func(sf *sessionFlags) { sf.issuedKey = "" }, true, "sign_in_key and touch_key"},
		"the TPM":           {func(sf *sessionFlags) { sf.issuedKeyStore = storeTPM }, true, "sign_in_key_store is tpm"},
		"a file":            {func(sf *sessionFlags) { sf.issuedKeyStore = storeFile }, true, "sign_in_key_store is file"},
		"not a pkcs11 key":  {func(sf *sessionFlags) { sf.issuedKey = "tpm:handle=0x81000001" }, true, "not a security key"},
		"no token support":  {func(sf *sessionFlags) {}, false, "built without security key support"},
		"set up and pkcs11": {func(sf *sessionFlags) { sf.issuedKeyStore = storePKCS }, true, ""},
		"set up and auto":   {func(sf *sessionFlags) {}, true, ""},
	} {
		sf := &sessionFlags{broker: "https://broker.example.com:4950", issuedKey: "pkcs11:token=YubiKey;id=%01",
			touchKey: "pkcs11:token=YubiKey;id=%02"}
		c.set(sf)
		err := requireSecurityKey(sf, c.module)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", name, err, c.want)
		case err != nil && !strings.Contains(err.Error(), "broker.example.com"):
			t.Errorf("%s: the refusal does not say which broker: %v", name, err)
		}
		if err != nil && c.module && !strings.Contains(err.Error(), "port49 hwkey setup") {
			t.Errorf("%s: no word on what to do: %v", name, err)
		}
	}

	// Through issueCertificate: the config says a touch is needed, the computer
	// has no security key set up, and nothing is asked or sent after it.
	w := newTouchWorld(t, pivattest.TouchAlways)
	tb := newTouchBroker(t, w, false)
	typingInto(t, w, "")
	sf := signInFlags(tb.signInBroker) // no sign_in_key, no touch_key
	var out, errb bytes.Buffer
	opened := 0
	savedOpen := openKeyRef
	openKeyRef = func(ref string, pin []byte) (hwkey.Key, error) { opened++; return savedOpen(ref, pin) }
	t.Cleanup(func() { openKeyRef = savedOpen })
	_, code, err := issueCertificate(context.Background(), sf, tb.pool, &out, &errb)
	// The words of the first check, made from the configuration alone: the later check (the login's key is
	// not on a security key) says other words, so a login that skipped this one fails here.
	if err == nil || code != 1 || !strings.Contains(err.Error(), "touch of your security key") ||
		!strings.Contains(err.Error(), "names no security key for it (sign_in_key and touch_key)") ||
		!strings.Contains(err.Error(), "port49 hwkey setup") {
		t.Fatalf("%d %v", code, err)
	}
	if opened != 0 || errb.Len() != 0 {
		t.Fatalf("a key was opened %d times, and %q was said, before the refusal", opened, errb.String())
	}
	if ev := w.log(); len(ev) != 0 {
		t.Fatalf("something happened before the refusal: %v", ev)
	}
	if n := len(tb.to("/v1/sign-in")) + len(tb.to("/v1/sign-in/confirm")); n != 0 {
		t.Fatalf("%d sign-in requests were sent", n)
	}
}

// A directory sign-in at such a broker: the name, the password and the code
// are asked first, and the touch is last, right before the request, which
// goes on the connection the touch was signed for.
func TestADirectorySignInTouchesLastOnTheConnectionItSigned(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	tb := newTouchBroker(t, w, false)
	typingInto(t, w, "", fakePassword, fakeCode)
	sf := touchFlags(tb.signInBroker)
	ts, err := newTouchSigner(sf, w.session, w.config(true), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	sf.touch = ts
	var stderr bytes.Buffer
	ts.say = func(s string) { w.note("say " + s); stderr.WriteString(s + "\n") }
	resp, err := directorySignIn(context.Background(), sf, tb.pool, nil, fakeCSRFunc, io.Discard, &stderr)
	if err != nil || resp.Certificate != fakeCertPEM {
		t.Fatalf("%v", err)
	}
	want := []string{"prompt", "prompt", "say port49: touch your key now", "touch", "post sign-in"}
	if got := w.log(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("the order was %v, want %v", got, want)
	}
	if j := tb.judgements(); len(j) != 1 || j[0] != "sign-in ok" {
		t.Fatalf("the broker judged %v", j)
	}
	// One request, on one connection, and no other request first: the proof is
	// for the exporter value of the connection the POST itself came on, which
	// the broker's judgement above checked.
	if post := tb.conns["/v1/sign-in"]; len(post) != 1 || len(tb.conns["/v1/config"]) != 0 {
		t.Fatalf("sign-in came %v times, config %v times", post, tb.conns["/v1/config"])
	}
	if strings.Contains(stderr.String(), fakePassword) || strings.Contains(stderr.String(), fakeCode) {
		t.Fatal("a secret was printed")
	}
}

// An enrollment ends in a certificate too, and asks for its own touch: the
// first request and the confirm each carry one.
func TestAnEnrollmentTouchesAtTheSignInAndAtTheConfirm(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	tb := newTouchBroker(t, w, true)
	typingInto(t, w, "", fakePassword, "", fakeCode)
	sf := touchFlags(tb.signInBroker)
	ts, err := newTouchSigner(sf, w.session, w.config(true), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	sf.touch = ts
	if _, err := directorySignIn(context.Background(), sf, tb.pool, nil, fakeCSRFunc, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := tb.judgements(); strings.Join(got, "|") != "sign-in ok|confirm ok" {
		t.Fatalf("the broker judged %v", got)
	}
	if w.touch.Signs() != 2 {
		t.Fatalf("the key was touched %d times, want 2", w.touch.Signs())
	}
}

// A touch that is not made (the key times out or is pulled) posts nothing, says
// so, and does not take the broker for down.
func TestATouchNotMadePostsNothing(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	w.touch.OnSign(func() error { return hwkey.ErrTouchTimeout })
	tb := newTouchBroker(t, w, false)
	typingInto(t, w, "", fakePassword, fakeCode)
	sf := touchFlags(tb.signInBroker)
	ts, err := newTouchSigner(sf, w.session, w.config(true), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	sf.touch = ts
	_, err = directorySignIn(context.Background(), sf, tb.pool, nil, fakeCSRFunc, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "touch was not made") || strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("%v", err)
	}
	// The headers went first and the connection was then dropped: a request may have
	// been seen, and none carries a body (the password and the proof are in the body).
	for _, sent := range tb.to("/v1/sign-in") {
		if len(bytes.TrimSpace(sent.body)) != 0 {
			t.Fatal("a body reached the broker after a touch that was not made")
		}
	}
	for _, j := range tb.judgements() { // the broker may have seen the headers and judged an empty body
		if j != "sign-in none" {
			t.Fatalf("the broker judged %q after a touch that was not made", j)
		}
	}
}

// The OIDC path carries the same proof, and a login with no touch asked for
// sends the body it always did: no touch member.
func TestTheCertificateRequestCarriesTheTouchOnlyWhenAsked(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	var mu sync.Mutex
	var bodies []string
	var seenToken []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/config" {
			jsonAnswer(200, w.config(true))(rw, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var req api.IssueRequest
		_ = json.Unmarshal(raw, &req)
		mu.Lock()
		bodies = append(bodies, string(raw))
		seenToken = append(seenToken, r.Header.Get("Authorization"))
		mu.Unlock()
		if req.Touch != nil {
			der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
			sig, _ := base64.RawURLEncoding.DecodeString(req.Touch.Signature)
			ekm, _ := r.TLS.ExportKeyingMaterial(api.IssueExporterLabel, nil, 32)
			sum := sha256.Sum256(api.IssueMessage(sha256.Sum256(der), ekm))
			if !ecdsa.VerifyASN1(&w.touch.PrivateKey.PublicKey, sum[:], sig) {
				answerWith(401, "issue_touch_refused", "no")(rw, r)
				return
			}
		}
		issuedAnswer()(rw, r)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	sf := &sessionFlags{broker: srv.URL, touchKey: "pkcs11:x"}
	ts, err := newTouchSigner(sf, w.session, w.config(true), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	csr := []byte("fake-csr")
	if _, err := requestCertificateTouched(context.Background(), srv.URL, pool, "an-id-token", csr, nil, ts); err != nil {
		t.Fatalf("with a touch: %v", err)
	}
	if _, err := requestCertificate(context.Background(), srv.URL, pool, "an-id-token", csr, nil); err != nil {
		t.Fatalf("with none: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 || !strings.Contains(bodies[0], `"touch":{"signature":`) || strings.Contains(bodies[1], "touch") ||
		bodies[1] != `{"csr":"`+base64.RawURLEncoding.EncodeToString(csr)+`"}` {
		t.Fatalf("the bodies were %v", bodies)
	}
	if seenToken[0] != "Bearer an-id-token" || seenToken[1] != "Bearer an-id-token" {
		t.Fatalf("the ID token did not travel as the bearer: %v", seenToken)
	}
}

// A broker that does not say a touch is needed (an older one, or the setting
// off) is asked as it always was.
func TestABrokerThatAsksForNoTouchIsAskedForNone(t *testing.T) {
	for name, c := range map[string]api.Config{
		"no issuance":          {},
		"an older broker":      {Issuance: &api.Issuance{CertificateLifetimeSeconds: 3600}},
		"the setting off":      {Issuance: &api.Issuance{HardwareKeyTouchRequired: false}},
		"asked for, and asked": {Issuance: &api.Issuance{HardwareKeyTouchRequired: true}},
	} {
		if got, want := touchRequired(c), name == "asked for, and asked"; got != want {
			t.Errorf("%s: touchRequired is %v", name, got)
		}
	}
	// The sign-in at a broker that asked for nothing sends the body it always did.
	b := newSignInBroker(t, nil, issuedAnswer(), nil)
	typing(t, "", fakePassword, fakeCode)
	if _, err := directorySignIn(context.Background(), signInFlags(b), b.pool, nil, fakeCSRFunc, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	sent := b.to("/v1/sign-in")
	if len(sent) != 1 || strings.Contains(string(sent[0].body), "touch") || len(b.to("/v1/config")) != 0 {
		t.Fatalf("the sign-in was %v, with %d config requests", sent, len(b.to("/v1/config")))
	}
}

// A key the broker's roots do not cover is told the cause in plain words, before any browser or password:
// not "run port49 hwkey setup", and not a check that was "not checked".
func TestAKeyNewerThanTheBrokersRootsIsToldTheCause(t *testing.T) {
	other := newTouchWorld(t, pivattest.TouchAlways)
	w := newTouchWorld(t, pivattest.TouchAlways) // the key under test, whose opener is the one in force
	conf := w.config(true)
	conf.HardwareKeyTouch = &api.HardwareKeyTouchConfig{AttestationRootsPEM: other.rootsPEM}
	sf := &sessionFlags{broker: "https://broker.example.com:4950", touchKey: "pkcs11:x"}
	_, err := newTouchSigner(sf, w.session, conf, io.Discard)
	if err == nil {
		t.Fatal("a key the roots do not cover was accepted")
	}
	for _, want := range []string{"does not know the certificate this key's maker used", "newer than the broker's list",
		"update attestation_roots_file", "broker.example.com"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message lacks %q: %v", want, err)
		}
	}
	for _, bad := range []string{"hwkey setup", "not checked"} {
		if strings.Contains(err.Error(), bad) {
			t.Errorf("the message says %q: %v", bad, err)
		}
	}
}

// The touched request follows no redirect: the ID token and the CSR go to the broker named and nowhere else.
func TestTheTouchedRequestFollowsNoRedirect(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	var hits int32
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		issuedAnswer()(rw, r)
	}))
	t.Cleanup(elsewhere.Close)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		http.Redirect(rw, r, elsewhere.URL+"/v1/certificate", http.StatusSeeOther)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	pool.AddCert(elsewhere.Certificate())
	sf := &sessionFlags{broker: srv.URL, touchKey: "pkcs11:x"}
	ts, err := newTouchSigner(sf, w.session, w.config(true), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer ts.close()
	_, err = requestCertificateTouched(context.Background(), srv.URL, pool, "an-id-token", []byte("fake-csr"), nil, ts)
	if err == nil {
		t.Fatal("a redirect was taken for an answer")
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("the redirect was followed: %d requests reached the other server", hits)
	}
}
