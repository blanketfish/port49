package main

import (
	"os"

	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"golang.org/x/term"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/clientkey"
	"github.com/blanketfish/port49/internal/hwkey"
	"github.com/blanketfish/port49/internal/hwkeysetup"
	"github.com/blanketfish/port49/internal/mfatouch"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/internal/printsafe"
)

// A broker with require_hardware_key_touch on issues a certificate only with a
// security key's touch (spec §13 decision 77). `port49 login` reads that from
// GET /v1/config (issuance.hardware_key_touch_required), checks the keys before
// a browser is opened or a password asked, and touches last: right before the
// request that carries the proof, on the connection the proof is for. A broker
// that does not say it (an older one, or the setting off) is asked as before.

// openKeyRef opens a key reference with no PIN, as the agent opens its touch
// key: a var so a test gives it a token.
var openKeyRef = clientkey.Open

// hasPKCS11 is whether this build can talk to a security key, a var so a test
// with a fake one runs in the default build.
var hasPKCS11 = clientkey.HasPKCS11

// hwkeySetupAdvice is what to do when this computer is not set up for a
// security key.
const hwkeySetupAdvice = "run `port49 hwkey setup` with your security key plugged in (it checks the key and writes " +
	"sign_in_key and touch_key to your config file), then run `port49 login` again"

// touchRequired is whether the broker asked for a touch with every certificate.
func touchRequired(c api.Config) bool {
	return c.Issuance != nil && c.Issuance.HardwareKeyTouchRequired
}

// requireSecurityKey is the first check of a login at a broker that needs a
// touch, made from the configuration alone, before the key is opened and before
// any prompt: the login key must be a security key's (sign_in_key, in a pkcs11
// store) with a touch_key beside it. hasModule is whether this port49 can talk
// to a security key (hasPKCS11).
func requireSecurityKey(sf *sessionFlags, hasModule bool) error {
	lead := fmt.Sprintf("the broker at %s issues a certificate only with a touch of your security key, and ", sf.broker)
	named := cmp.Or(sf.issuedKeyStore, storeAuto)
	switch {
	case !hasModule:
		return errors.New(lead + "this port49 was built without security key support (the static build, as in the " +
			"container image); use the client release")
	case named != storeAuto && named != storePKCS:
		return fmt.Errorf("%ssign_in_key_store is %s, which keeps your login key off your security key: set it to auto "+
			"or pkcs11, and %s", lead, named, hwkeySetupAdvice)
	case sf.issuedKey == "" || sf.touchKey == "":
		return fmt.Errorf("%syour config file names no security key for it (sign_in_key and touch_key): %s", lead, hwkeySetupAdvice)
	case !strings.HasPrefix(sf.issuedKey, "pkcs11:"):
		return fmt.Errorf("%ssign_in_key is not a security key (a pkcs11: reference): %s", lead, hwkeySetupAdvice)
	}
	return nil
}

// touchSigner proves a security key's touch for a certificate request. It
// holds the touch key, open, and the attestations that show it and the session
// key are one device's.
type touchSigner struct {
	key   hwkey.Key
	chain []string
	say   func(string)
	// signing counts the touches in progress; idle is done when none is.
	signing atomic.Int32
	idle    sync.WaitGroup
}

func (t *touchSigner) close() {
	if t == nil || t.key == nil {
		return
	}
	// A key waiting for its touch holds its token's lock, and Close would wait for it: the person would see
	// no answer until the key gives up (15 s on a YubiKey). Closed when the touch ends instead.
	if t.signing.Load() > 0 {
		go func() {
			t.idle.Wait()
			_ = t.key.Close()
		}()
		return
	}
	_ = t.key.Close()
}

// newTouchSigner is the second check of a login at a broker that needs a
// touch, made once the login key is open and unlocked and still before any
// browser or password: the touch key opens, sits on the login key's own
// token, and shows attestations the broker would accept under the roots it
// serves. Nothing is touched and no PIN is needed (a locked key still lists its
// public key and attestations): the touch key is unlocked later, by unlock,
// once the login has asked the PIN. On any failure it says what to do.
func newTouchSigner(sf *sessionFlags, session hwkey.Key, conf api.Config, stderr io.Writer) (*touchSigner, error) {
	fail := func(format string, a ...any) (*touchSigner, error) {
		return nil, fmt.Errorf(format, a...)
	}
	if conf.HardwareKeyTouch == nil || conf.HardwareKeyTouch.AttestationRootsPEM == "" {
		return fail("the broker at %s cannot check security keys now (it has no attestation roots loaded), so it issues "+
			"no certificates; tell its operator", sf.broker)
	}
	anchors, err := pivattest.ParseAnchors([]byte(conf.HardwareKeyTouch.AttestationRootsPEM))
	if err != nil || anchors.Roots == nil {
		return fail("the broker at %s cannot check security keys now (the roots it serves do not load); tell its operator",
			sf.broker)
	}
	tk, err := openKeyRef(sf.touchKey, nil)
	if err != nil {
		return fail("your touch key did not open: %s; plug in your security key, or %s", printsafe.Line(unprefixed(err), 300),
			hwkeySetupAdvice)
	}
	ok := false
	defer func() {
		if !ok {
			_ = tk.Close()
		}
	}()
	if same, why := agent.SameToken(session, tk); !same {
		return fail("the key you sign in with (sign_in_key) and the key you touch (touch_key) are not on one security "+
			"key (%s); %s", printsafe.Line(why, 200), hwkeySetupAdvice)
	}
	keys := hwkeysetup.Keys{Session: session, Touch: tk, SessionSlot: "", RootsFrom: sf.broker}
	if report := hwkeysetup.Inspect(keys, &anchors, time.Now()); !report.Ready {
		if words := report.ChainFailure(); words != "" {
			return fail("your security key would not be accepted by the broker at %s: %s", sf.broker, words)
		}
		if c, ok := report.FirstFailure(); ok {
			return fail("your security key would not be accepted by the broker (%s: %s); run `port49 hwkey status` "+
				"to see each check, and `port49 hwkey setup` to fix it", c.Name, printsafe.Line(c.Why, 300))
		}
		return fail("your security key would not be accepted by the broker; run `port49 hwkey status`")
	}
	certs := tokenCertificates(session, tk)
	chain, err := mfatouch.Chain(certs, tk.Public(), session.Public())
	if err != nil {
		return fail("your security key shows no attestation the broker could check; %s", hwkeySetupAdvice)
	}
	ok = true
	st := styleOf(stderr)
	return &touchSigner{key: tk, chain: chain, say: func(s string) { fmt.Fprintln(stderr, st.BoldYellow(s)) }}, nil
}

// unlock opens the touch key with the PIN the login asked, once every
// credential is in: a Locked touch key is unlocked with a copy of pin, or, when
// the login asked none (the token was logged in by another session of this
// process), told to re-read its login state. Nothing is sent to the token when
// the key is not Locked.
func (t *touchSigner) unlock(pin []byte) error {
	if t.key.State() != hwkey.Locked {
		return nil
	}
	if len(pin) > 0 {
		if err := t.key.Unlock(slices.Clone(pin)); err != nil {
			return fmt.Errorf("your touch key stayed locked: %s", printsafe.Line(unprefixed(err), 300))
		}
		return nil
	}
	if r, can := t.key.(interface{ ReadLogin() }); can {
		r.ReadLogin() // the token was logged in by the sign-in key's PIN
	}
	return nil
}

// tokenCertificates are the certificate objects the keys' tokens list, the
// attestations among them.
func tokenCertificates(keys ...hwkey.Key) []*x509.Certificate {
	var out []*x509.Certificate
	for _, k := range keys {
		if c, ok := k.(mfatouch.Certificates); ok {
			if list, err := c.Certificates(); err == nil {
				out = append(out, list...)
			}
		}
	}
	return out
}

// touchFailed is the touch itself failing (a key that was not touched in time,
// a wrong PIN, a key pulled, or the login cancelled), as distinct from the
// broker not answering.
type touchFailed struct{ err error }

func (e *touchFailed) Error() string { return e.err.Error() }
func (e *touchFailed) Unwrap() error { return e.err }

// tlsStateOf is the TLS state of a connection the transport dialed.
func tlsStateOf(c net.Conn) (tls.ConnectionState, bool) {
	tc, ok := c.(*tls.Conn)
	if !ok {
		return tls.ConnectionState{}, false
	}
	return tc.ConnectionState(), true
}

// do sends req, which has no body yet, with a touch for the CSR csr. The
// request's headers go first, on a connection of its own; the exporter value
// is read from the connection the request got (httptrace GotConn); then the key
// signs (the touch is made here, with the request open and its headers sent,
// so the broker has a request to wait on and not a silent connection it would
// drop after ReadHeaderTimeout); then body builds the body with that proof,
// which is sent on that connection, chunked since its length is not known
// before the signature is. The real broker closes a connection that showed no
// client certificate after one answer, so there is no first request to learn
// the exporter value from and no second to carry the proof.
//
// The request is never retried on another connection (its body cannot be
// replayed) and no redirect is followed. A touch not made, a wrong PIN or a
// cancelled login ends the request at once with nothing sent after the headers.
// If the broker answers before the body (a 401 for the token, say), that answer
// is returned, and the touch in progress is let go of. It returns the response
// as http.Client.Do would, and a transport failure as http.Client.Do would.
func (t *touchSigner) do(ctx context.Context, pool *x509.CertPool, verify func(tls.ConnectionState) error,
	req *http.Request, csr []byte, body func(*api.IssueTouch) ([]byte, error)) (*http.Response, error) {
	c := &http.Client{CheckRedirect: mfatouch.NoRedirect, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, VerifyConnection: verify}}}
	defer c.CloseIdleConnections()

	type exporter struct {
		ekm []byte
		err error
	}
	got := make(chan exporter, 1)
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		state, ok := tlsStateOf(i.Conn)
		if !ok {
			got <- exporter{err: errors.New("the connection to the broker is not TLS")}
			return
		}
		ekm, err := mfatouch.IssueExporter(state)
		got <- exporter{ekm, err}
	}}
	pr, pw := io.Pipe()
	r := req.Clone(httptrace.WithClientTrace(ctx, trace))
	r.Body, r.GetBody, r.ContentLength = pr, nil, -1 // headers first; the body when the touch is made
	type answer struct {
		resp *http.Response
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		resp, err := c.Do(r)
		done <- answer{resp, err}
	}()
	// abort ends the request: the body's reader fails, and the transport drops
	// the connection with nothing but the headers sent.
	abort := func(err error) {
		_ = pw.CloseWithError(err)
		if a := <-done; a.err == nil {
			_ = a.resp.Body.Close()
		}
	}

	var ekm []byte
	select {
	case g := <-got:
		if g.err != nil {
			abort(g.err)
			return nil, g.err
		}
		ekm = g.ekm
	case a := <-done: // no connection: the dial or the TLS handshake failed
		_ = pw.Close()
		return a.resp, a.err
	}

	if t.say != nil {
		t.say("port49: touch your key now")
	}
	type signed struct {
		sig []byte
		err error
	}
	sign := make(chan signed, 1)
	t.signing.Add(1)
	t.idle.Add(1)
	go func() {
		defer t.idle.Done()
		defer t.signing.Add(-1)
		sig, err := mfatouch.SignIssue(t.key, sha256.Sum256(csr), ekm)
		sign <- signed{sig, err}
	}()
	select {
	case s := <-sign:
		if s.err != nil {
			abort(s.err)
			return nil, &touchFailed{fmt.Errorf("the touch was not made: %w", s.err)}
		}
		b, err := body(&api.IssueTouch{Signature: base64.RawURLEncoding.EncodeToString(s.sig), Attestation: t.chain})
		if err != nil {
			abort(err)
			return nil, err
		}
		go func() {
			_, err := pw.Write(b)
			clear(b)
			_ = pw.CloseWithError(err)
		}()
	case a := <-done:
		// The broker answered before it had the body. The key may still be
		// waiting for its touch: its result is dropped, and the request's
		// body ends then, so the transport does not wait on it.
		go func() { <-sign; _ = pw.CloseWithError(errors.New("the broker answered first")) }()
		return a.resp, a.err
	case <-ctx.Done():
		go func() { <-sign; _ = pw.CloseWithError(ctx.Err()) }()
		_ = pw.CloseWithError(ctx.Err())
		return nil, &touchFailed{fmt.Errorf("the touch was not made: %w", ctx.Err())}
	}
	a := <-done
	return a.resp, a.err
}

// issueFailureIsTouch says whether err is a touch that was not made or a
// connection that changed, which a login says as it is and does not take for
// an unreachable broker.
func issueFailureIsTouch(err error) bool {
	var tf *touchFailed
	return errors.As(err, &tf)
}

// A touch not made in time may be tried again, at a terminal, with the sign-in that is still good: a
// new request on a new connection, with a new exporter value and a new signature. The broker has spent
// nothing on the first (it never got its body). Only a missed touch is retried: a wrong PIN, a pulled
// key, a changed connection, Ctrl-C and any answer of the broker end the login, and a request whose body
// was sent is never sent again.
const touchTries = 3

// touchRetryWindow is how long after a request's first try a retry is still offered. It bounds how long a
// password and a code the person typed stay in memory while they wait: until the last try, at most this
// long after the first, plus the touch's own 15 s.
var touchRetryWindow = 2 * time.Minute

// A typed authenticator code is taken by the broker for a step either side of its own (totp.Window 1), so
// at least one 30 s step after it was typed, whatever second of its step that was. The broker reads its clock
// when a request's HEADERS arrive (newSignInAttempt, before readSignInBody), and the body that carries the
// code follows after the touch, so the touch does not age the code: only what passes before the request
// opens does. A code counts from when it appeared on the authenticator's screen, not from Enter: read in the last
// second of its step and entered up to 8 s later, it is taken until 22 s after Enter. codeMargin (10 s) covers that,
// the connection and a clock that is a little off. The tests that run the
// real broker handler (codeage_linux_test.go) fail if the broker ever reads its clock after the body.
const (
	codeTakenFor = 30 * time.Second
	codeMargin   = 10 * time.Second
)

// codeStillTaken is whether a code typed at typed is surely still taken by the broker when a request that
// opens at now reaches it. When it is not, a fresh one is asked before the touch prompt.
func codeStillTaken(typed, now time.Time) bool {
	return now.Sub(typed)+codeMargin <= codeTakenFor
}

// touchNow is the clock of the retries, a var so a test moves it.
var touchNow = time.Now

const noTouchPrompt = "port49: No touch in time. Press Enter to try again, or Ctrl-C to stop. "

// missedTouch is whether err is a touch that was not made in time, as distinct from every other way a
// touch or its request fails.
func missedTouch(err error) bool {
	var tf *touchFailed
	return errors.As(err, &tf) && errors.Is(tf.err, hwkey.ErrTouchTimeout)
}

// tokenFreshForRetry is nil while an ID token received at received is surely still taken by the broker
// (api.IssueTokenFresh after the provider issued it), with a margin for the next touch.
func tokenFreshForRetry(received, now time.Time) error {
	if now.Sub(received)+30*time.Second >= api.IssueTokenFresh {
		return fmt.Errorf("your sign-in is too old for the broker to take again (it takes one for %s): run `port49 login` again",
			api.IssueTokenFresh)
	}
	return nil
}

// withTouchRetries runs attempt, a request that carries a touch. When the touch was missed, at a terminal,
// within the window and under the limit of touchTries, it asks the person to press Enter, calls ready (which
// may refuse the retry, or ask for what went stale), and runs attempt again.
func withTouchRetries[T any](stderr io.Writer, ready func() error, attempt func() (T, error)) (T, error) {
	start := touchNow()
	// A prompt left behind when the window closes may have turned the terminal's echo off (a hidden code, read by
	// readSecret in its own goroutine, whose own restore then never runs because the login exits). The terminal's
	// state is saved before each prompt and put back on every way out while one is still open.
	var restore func()
	open := false
	defer func() {
		if open && restore != nil {
			restore()
		}
	}()
	for try := 1; ; try++ {
		v, err := attempt()
		if err == nil || !missedTouch(err) || try >= touchTries || !loginStdinIsTerminal() ||
			touchNow().Sub(start) > touchRetryWindow {
			return v, err
		}
		// The prompt ends itself when the window closes, and the window is checked again after Enter: the
		// password and code kept for the retry are not held for a person who left.
		restore, open = saveStdinTerminal(), true
		answered := make(chan error, 1)
		ask := readLine
		go func() { _, rerr := ask(noTouchPrompt, stderr); answered <- rerr }()
		select {
		case rerr := <-answered:
			open = false
			if rerr != nil {
				return v, err
			}
		case <-time.After(max(touchRetryWindow-touchNow().Sub(start), 0)):
			fmt.Fprintln(stderr, "\nport49: it has been too long since you signed in to try the touch again: run `port49 login` again")
			return v, err
		}
		if touchNow().Sub(start) > touchRetryWindow {
			fmt.Fprintln(stderr, "port49: it has been too long since you signed in to try the touch again: run `port49 login` again")
			return v, err
		}
		// ready may ask for a fresh code: that prompt is inside the window too, and the window is checked after it.
		restore, open = saveStdinTerminal(), true
		readied := make(chan error, 1)
		go func() { readied <- ready() }()
		select {
		case rerr := <-readied:
			open = false
			if rerr != nil {
				var zero T
				return zero, rerr
			}
		case <-time.After(max(touchRetryWindow-touchNow().Sub(start), 0)):
			fmt.Fprintln(stderr, "\nport49: it has been too long since you signed in to try the touch again: run `port49 login` again")
			return v, err
		}
		if touchNow().Sub(start) > touchRetryWindow {
			fmt.Fprintln(stderr, "port49: it has been too long since you signed in to try the touch again: run `port49 login` again")
			return v, err
		}
	}
}

// saveStdinTerminal saves the state of the terminal on stdin and returns what puts it back: nothing to do when
// stdin is not a terminal.
func saveStdinTerminal() func() {
	fd := int(os.Stdin.Fd())
	saved, err := term.GetState(fd)
	if err != nil {
		return func() {}
	}
	return func() { _ = term.Restore(fd, saved) }
}
