//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/hwkey"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/internal/testpki"
)

// The login's touch against the real broker (decision 77). The fake brokers of
// issuetouch_test.go keep every connection open, which the real one does not:
// it closes a connection that showed no client certificate after one answer,
// and drops one that sends no request headers in ReadHeaderTimeout (10 s). A
// client that opened a connection, read its exporter value off a first request
// and touched afterward lost every real login. These tests drive the client's
// real code (issueCertificate, so the OIDC request and both directory-password
// calls) against the real broker.Server over real TLS, with a key whose touch
// takes as long as a person's.

// tooSlowForAHeaderTimeout is longer than the broker's ReadHeaderTimeout (10 s)
// and shorter than the YubiKey's own wait for a touch (about 15 s).
const tooSlowForAHeaderTimeout = 12 * time.Second

// realTouchLogin is one login, on one route, at a real broker that asks for a
// touch. It returns what issueCertificate answered and what it printed.
type realTouchLogin func(t *testing.T, w *touchWorld) (code int, err error, stdout, stderr string)

func touchRoutes() map[string]realTouchLogin {
	return map[string]realTouchLogin{
		"oidc": func(t *testing.T, w *touchWorld) (int, error, string, string) {
			o := newOIDCLabPIV(t, true, w.piv)
			o.b.RequireHardwareKeyTouch = true
			driveBrowser(t, o.iss)
			sf := realFlags(t, o.url, o.dir, w)
			sf.oidc, sf.oidcCAPEM = true, o.iss.CertPEM()
			return issueAt(t, sf, &lockedBuffer{})
		},
		"directory password": func(t *testing.T, w *touchWorld) (int, error, string, string) {
			d := newDirectoryLabPIV(t, w.piv)
			d.enrolled(t)
			d.b.RequireHardwareKeyTouch = true
			var so lockedBuffer
			driveLogin(t, labDirName, so.String, signingIn(t, labDirPassword, d.nextCode(t, labSecret)))
			sf := realFlags(t, d.url, d.dir, w)
			sf.directory, sf.signInName = true, labDirName
			return issueAt(t, sf, &so)
		},
		"enrollment": func(t *testing.T, w *touchWorld) (int, error, string, string) {
			d := newDirectoryLabPIV(t, w.piv)
			d.initEnrollments(t)
			d.b.RequireHardwareKeyTouch = true
			var so lockedBuffer
			driveLogin(t, labDirName, so.String, enrollingBy(t, labDirPassword, func(secret []byte, _ int) string {
				return codeAt(t, secret, d.now())
			}))
			sf := realFlags(t, d.url, d.dir, w)
			sf.directory, sf.signInName = true, labDirName
			return issueAt(t, sf, &so)
		},
	}
}

func realFlags(t *testing.T, url, dir string, w *touchWorld) *sessionFlags {
	t.Helper()
	return &sessionFlags{broker: url, brokerCA: filepath.Join(dir, testpki.LabCA), brokerCRL: "off",
		issuedKey: "pkcs11:token=YubiKey;id=%01", touchKey: "pkcs11:token=YubiKey;id=%02"}
}

// issueHook, when set, runs after a route has set its prompts and browser up and before the login starts: a
// test wraps them there to record what was asked, and in what order.
var issueHook func()

func issueAt(t *testing.T, sf *sessionFlags, out *lockedBuffer) (int, error, string, string) {
	t.Helper()
	if issueHook != nil {
		issueHook()
	}
	caPEM, err := os.ReadFile(sf.brokerCA)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	var errb bytes.Buffer
	_, code, err := issueCertificate(context.Background(), sf, pool, out, &errb)
	return code, err, out.String(), errb.String()
}

// A touch that takes as long as a person's, on each route: the broker answers,
// and the certificate is kept.
func TestARealLoginTouchesAtARealBroker(t *testing.T) {
	for name, login := range touchRoutes() {
		for _, delay := range []time.Duration{0, tooSlowForAHeaderTimeout} {
			t.Run(name+"/touch after "+delay.String(), func(t *testing.T) {
				if delay > 0 && testing.Short() {
					t.Skip("a touch of over 10 seconds")
				}
				w := newTouchWorld(t, pivattest.TouchAlways)
				w.touch.OnSign(func() error { w.note("touch"); time.Sleep(delay); return nil })
				start := time.Now()
				code, err, stdout, stderr := login(t, w)
				if err != nil || code != 0 {
					t.Fatalf("code %d: %v (stderr %q)", code, err, stderr)
				}
				if !strings.Contains(stdout, "signed in") && !strings.Contains(stdout, "Signed in") {
					t.Fatalf("no sign-in line: %q", stdout)
				}
				if !strings.Contains(stderr, "touch your key now") {
					t.Fatalf("no touch prompt: %q", stderr)
				}
				if delay > 0 && time.Since(start) < delay {
					t.Fatalf("the login took %v, shorter than the touch", time.Since(start))
				}
				want := 1
				if name == "enrollment" {
					want = 2
				}
				if w.touch.Signs() != want {
					t.Fatalf("the key was touched %d times, want %d", w.touch.Signs(), want)
				}
			})
		}
	}
}

// A touch that never comes (the key times out, a wrong PIN, the key pulled)
// ends the login at once, says so, and does not take the broker for down.
func TestARealLoginWithNoTouchEndsAtOnce(t *testing.T) {
	for name, login := range touchRoutes() {
		t.Run(name, func(t *testing.T) {
			w := newTouchWorld(t, pivattest.TouchAlways)
			w.touch.OnSign(func() error { return hwkey.ErrTouchTimeout })
			start := time.Now()
			code, err, stdout, _ := login(t, w)
			if err == nil || code == 0 || !strings.Contains(err.Error(), "touch was not made") ||
				strings.Contains(err.Error(), "unreachable") {
				t.Fatalf("code %d: %v", code, err)
			}
			if time.Since(start) > 5*time.Second {
				t.Fatalf("the login took %v to end", time.Since(start))
			}
			if strings.TrimSpace(stdout) != "" {
				t.Fatalf("a login that failed said %q", stdout)
			}
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%v", err)
			}
		})
	}
}

// A broker that answers before the body (a refused token) is heard: the person
// sees its answer, not a connection error, and the touch in progress is let go
// of.
func TestARealBrokersEarlyAnswerIsWhatThePersonSees(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	release := make(chan struct{})
	w.touch.OnSign(func() error { <-release; return nil })
	t.Cleanup(func() { close(release) })
	o := newOIDCLabPIV(t, true, w.piv)
	o.b.RequireHardwareKeyTouch = true
	sf := realFlags(t, o.url, o.dir, w)
	conf := w.config(true)
	ts, err := newTouchSigner(sf, w.session, conf, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer ts.close()
	caPEM, err := os.ReadFile(sf.brokerCA)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	start := time.Now()
	_, err = requestCertificateTouched(context.Background(), o.url, pool, "not-an-id-token", []byte("csr"), nil, ts)
	t.Logf("answer: %v", err)
	var down *brokerDownError
	if err == nil || issueFailureIsTouch(err) || errors.As(err, &down) {
		t.Fatalf("%T %v", err, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("the answer took %v: the login waited for a touch", time.Since(start))
	}
}

// blockingKey is a key whose Sign and Close both wait for release, as a token's do while the key waits for a
// touch (the module's lock is held for the whole touch).
type blockingKey struct {
	hwkey.Key
	release chan struct{}
	closed  chan struct{}
}

func (k *blockingKey) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	<-k.release
	return k.Key.Sign(r, d, o)
}

func (k *blockingKey) Close() error {
	<-k.release
	defer close(k.closed)
	return k.Key.Close()
}

// An early answer from the broker is shown at once: neither the request nor the close of the signer waits for
// the key's touch, and the key is closed when the touch ends.
func TestAnEarlyAnswerDoesNotWaitForTheKey(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	bk := &blockingKey{Key: w.touch, release: make(chan struct{}), closed: make(chan struct{})}
	o := newOIDCLabPIV(t, true, w.piv)
	o.b.RequireHardwareKeyTouch = true
	sf := realFlags(t, o.url, o.dir, w)
	ts, err := newTouchSigner(sf, w.session, w.config(true), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ts.key = bk
	caPEM, err := os.ReadFile(sf.brokerCA)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	start := time.Now()
	_, err = requestCertificateTouched(context.Background(), o.url, pool, "not-an-id-token", []byte("csr"), nil, ts)
	ts.close()
	if err == nil || issueFailureIsTouch(err) || time.Since(start) > 3*time.Second {
		t.Fatalf("after %v: %v", time.Since(start), err)
	}
	select {
	case <-bk.closed:
		t.Fatal("the key was closed under a touch in progress")
	default:
	}
	close(bk.release) // the touch ends
	select {
	case <-bk.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the key was never closed")
	}
}
