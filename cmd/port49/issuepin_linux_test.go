//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/blanketfish/port49/internal/hwkey"
	"github.com/blanketfish/port49/internal/hwkey/hwfake"
	"github.com/blanketfish/port49/internal/pivattest"
)

// The PIN of a security key is asked last: after the name, the password and the
// code (or the browser), right before the request opens, never while the broker
// waits. Everything that needs no PIN is checked before anything is asked.

// pinOrder wraps the prompts of the route the next login runs, so w's event log
// says what was asked and in what order. A PIN typed is "123456", never shown.
func pinOrder(t *testing.T, w *touchWorld) {
	t.Helper()
	savedPIN := readPIN
	readPIN = func(string) ([]byte, error) { w.note("pin"); return []byte("123456"), nil }
	t.Cleanup(func() { readPIN, issueHook = savedPIN, nil })
	issueHook = func() {
		line, secret, browser := readLine, readSecret, openBrowser
		t.Cleanup(func() { readLine, readSecret, openBrowser = line, secret, browser })
		readLine = func(p string, e io.Writer) (string, error) { w.note("name"); return line(p, e) }
		readSecret = func(p string, e io.Writer) (string, error) {
			switch {
			case p == passwordPrompt:
				w.note("password")
			case p == firstCodePrompt:
				w.note("first code")
			default:
				w.note("code")
			}
			return secret(p, e)
		}
		openBrowser = func(u string) error { w.note("browser"); return browser(u) }
	}
}

func indexOf(events []string, e string) int {
	for i, x := range events {
		if x == e {
			return i
		}
	}
	return -1
}

func count(events []string, e string) (n int) {
	for _, x := range events {
		if x == e {
			n++
		}
	}
	return n
}

// With the keys locked, each route asks its credentials first, then the PIN once,
// then the key is touched; the PIN went to both keys of the token.
func TestThePINIsAskedAfterEveryCredentialAndBeforeTheTouch(t *testing.T) {
	for name, login := range touchRoutes() {
		t.Run(name, func(t *testing.T) {
			w := newTouchWorld(t, pivattest.TouchAlways)
			w.session.SetState(hwkey.Locked)
			w.touch.SetState(hwkey.Locked)
			pinOrder(t, w)
			code, err, _, stderr := login(t, w)
			if err != nil || code != 0 {
				t.Fatalf("code %d: %v (stderr %q)", code, err, stderr)
			}
			ev := w.log()
			pin, touch := indexOf(ev, "pin"), indexOf(ev, "touch")
			if count(ev, "pin") != 1 || touch < 0 || pin > touch {
				t.Fatalf("the PIN was not asked once, before the touch: %v", ev)
			}
			for i, e := range ev[:pin] {
				if e == "touch" {
					t.Fatalf("a touch at %d before the PIN: %v", i, ev)
				}
			}
			for _, credential := range []string{"name", "password", "code", "browser"} {
				if i := indexOf(ev, credential); i > pin {
					t.Fatalf("%s was asked after the PIN: %v", credential, ev)
				}
			}
			if name != "oidc" && (indexOf(ev, "password") < 0 || indexOf(ev, "code") < 0) {
				t.Fatalf("the password and the code were not both asked: %v", ev)
			}
			if name == "oidc" && indexOf(ev, "browser") < 0 {
				t.Fatalf("no browser: %v", ev)
			}
			if w.session.Unlocks() != 1 || w.touch.Unlocks() != 1 {
				t.Fatalf("the keys were unlocked %d and %d times, want 1 and 1", w.session.Unlocks(), w.touch.Unlocks())
			}
			if strings.Contains(stderr, "123456") {
				t.Fatal("the PIN was printed")
			}
		})
	}
}

// blockedKey is a key whose token says its PIN is blocked.
type blockedKey struct{ *hwfake.Key }

func (blockedKey) PINBlocked() bool { return true }

// refusingKey is a key whose token refuses every PIN.
type refusingKey struct {
	*hwfake.Key
	tries int
}

func (k *refusingKey) Unlock(pin []byte) error {
	clear(pin)
	k.tries++
	return &hwkey.PINError{}
}

// What needs no PIN is checked before anything is asked: a key that is out, a PIN
// that is blocked, a touch key that does not open.
func TestAKeyThatCannotWorkStopsTheLoginBeforeAnythingIsAsked(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(w *touchWorld)
		want string
	}{
		"the key is out": {func(w *touchWorld) { w.session.SetState(hwkey.Absent) }, "not present"},
		"the PIN is blocked": {func(w *touchWorld) {
			w.session.SetState(hwkey.Locked)
			saved := openKeyRef
			openKeyRef = func(ref string, pin []byte) (hwkey.Key, error) {
				k, err := saved(ref, pin)
				if strings.Contains(ref, "id=%01") {
					return blockedKey{w.session}, err
				}
				return k, err
			}
			t.Cleanup(func() { openKeyRef = saved })
		}, "PIN is blocked"},
		"the touch key does not open": {func(w *touchWorld) {
			w.session.SetState(hwkey.Locked)
			saved := openKeyRef
			openKeyRef = func(ref string, pin []byte) (hwkey.Key, error) {
				if strings.Contains(ref, "id=%02") {
					return nil, errors.New("no such key")
				}
				return saved(ref, pin)
			}
			t.Cleanup(func() { openKeyRef = saved })
		}, "touch key did not open"},
	} {
		for route, login := range touchRoutes() {
			t.Run(name+"/"+route, func(t *testing.T) {
				w := newTouchWorld(t, pivattest.TouchAlways)
				c.set(w)
				pinOrder(t, w)
				code, err, _, stderr := login(t, w)
				if code == 0 || (err == nil && stderr == "") {
					t.Fatalf("no refusal: %d %v %q", code, err, stderr)
				}
				said := stderr
				if err != nil {
					said += err.Error()
				}
				if !strings.Contains(said, c.want) {
					t.Fatalf("%q lacks %q", said, c.want)
				}
				if ev := w.log(); len(ev) != 0 {
					t.Fatalf("something was asked or done first: %v", ev)
				}
			})
		}
	}
}

// A wrong PIN after the credentials sends nothing, so no attempt or code is spent,
// and is not asked again: one try a run protects the key from lockout.
func TestAWrongPINAfterTheCredentialsSendsNothing(t *testing.T) {
	for route, login := range touchRoutes() {
		t.Run(route, func(t *testing.T) {
			w := newTouchWorld(t, pivattest.TouchAlways)
			w.session.SetState(hwkey.Locked)
			rk := &refusingKey{Key: w.session}
			saved := openKeyRef
			openKeyRef = func(ref string, pin []byte) (hwkey.Key, error) {
				k, err := saved(ref, pin)
				if strings.Contains(ref, "id=%01") {
					return rk, err
				}
				return k, err
			}
			t.Cleanup(func() { openKeyRef = saved })
			pinOrder(t, w)
			code, _, stdout, stderr := login(t, w)
			ev := w.log()
			if code == 0 || rk.tries != 1 || count(ev, "pin") != 1 || count(ev, "touch") != 0 {
				t.Fatalf("code %d, %d tries, events %v", code, rk.tries, ev)
			}
			if !strings.Contains(stderr, "refused the PIN") || strings.TrimSpace(stdout) != "" {
				t.Fatalf("stderr %q stdout %q", stderr, stdout)
			}
		})
	}
}

// A key that is not plugged in is one plain line, with no address and no word about the key
// "the sign_in_key names" (it was not found), however the login was typed.
func TestAnUnpluggedKeyIsOnePlainLine(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	tb := newTouchBroker(t, w, false)
	saved := openKeyRef
	openKeyRef = func(string, []byte) (hwkey.Key, error) {
		return nil, fmt.Errorf("pkcs11: no token matching pkcs11:token=YubiKey;id=%%01 is present: %w", &hwkey.NoMatchError{})
	}
	t.Cleanup(func() { openKeyRef = saved })
	var out, errb bytes.Buffer
	_, code, err := issueCertificate(context.Background(), touchFlags(tb.signInBroker), tb.pool, &out, &errb)
	said := errb.String() + fmt.Sprint(err)
	want := "your security key isn't plugged in: plug it in and run `port49 login` again"
	if code == 0 || err == nil || err.Error() != want || errb.Len() != 0 || strings.Contains(said, "pkcs11:") {
		t.Fatalf("code %d, err %v, stderr %q", code, err, errb.String())
	}
}

// "The key is the one sign_in_key names" is said once the key was found, and then once.
func TestTheKeyIsNamedOnceItWasFound(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	tb := newTouchBroker(t, w, false)
	typingInto(t, w, "", fakePassword, fakeCode)
	var out, errb bytes.Buffer
	_, _, _ = issueCertificate(context.Background(), touchFlags(tb.signInBroker), tb.pool, &out, &errb)
	if n := strings.Count(errb.String(), "the key is the one sign_in_key names"); n != 1 {
		t.Fatalf("said %d times: %q", n, errb.String())
	}
}

// A held key that is out stops the login with one line for a security key, even under --sign-in
// (port49 never makes a key on a token, so a new sign-in would need the same key), and for any
// other store keeps the hint only when --sign-in was not typed.
func TestHeldKeyOutLine(t *testing.T) {
	token := &heldKeyError{ref: "pkcs11:token=YubiKey;id=%01", err: hwkey.ErrKeyAbsent}
	for _, signIn := range []bool{false, true} {
		line, stop := heldKeyOut(token, signIn)
		if !stop || line != "port49 login: your security key isn't plugged in: plug it in and run `port49 login` again" {
			t.Errorf("signIn %v: %q stop %v", signIn, line, stop)
		}
	}
	tpm := &heldKeyError{ref: "tpm:file=/x", err: hwkey.ErrKeyAbsent}
	if line, stop := heldKeyOut(tpm, false); !stop || !strings.Contains(line, "or `port49 login --sign-in`") {
		t.Errorf("%q %v", line, stop)
	}
	if line, stop := heldKeyOut(tpm, true); stop || strings.Contains(line, "--sign-in") {
		t.Errorf("%q %v", line, stop)
	}
}

// proxyTo is a TCP listener on 127.0.0.1 that forwards each connection to target and calls onConn for
// each one. The lab broker's certificate is for 127.0.0.1, so a login through it verifies as before.
func proxyTo(t *testing.T, target string, onConn func()) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			onConn()
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return "https://" + ln.Addr().String()
}

// With an OIDC sign-in, no request to the broker is opened until the person is back at the terminal
// and has typed the PIN: the touch window (15 s) must start when they can act on it.
func TestNoRequestOpensBeforeThePINAtAnOIDCLogin(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	w.session.SetState(hwkey.Locked)
	o := newOIDCLabPIV(t, true, w.piv)
	o.b.RequireHardwareKeyTouch = true
	driveBrowser(t, o.iss)
	var mu sync.Mutex
	conns := 0
	proxied := proxyTo(t, strings.TrimPrefix(o.url, "https://"), func() { mu.Lock(); conns++; mu.Unlock() })
	count := func() int { mu.Lock(); defer mu.Unlock(); return conns }
	var atBrowser, atPIN int
	saved, savedPIN := openBrowser, readPIN
	t.Cleanup(func() { openBrowser, readPIN = saved, savedPIN })
	openBrowser = func(u string) error { atBrowser = count(); return saved(u) }
	readPIN = func(string) ([]byte, error) { atPIN = count(); w.note("pin"); return []byte("123456"), nil }
	sf := realFlags(t, proxied, o.dir, w)
	sf.oidc, sf.oidcCAPEM = true, o.iss.CertPEM()
	code, err, _, stderr := issueAt(t, sf, &lockedBuffer{})
	if err != nil || code != 0 {
		t.Fatalf("code %d: %v (%q)", code, err, stderr)
	}
	if atBrowser == 0 || atPIN != atBrowser {
		t.Fatalf("%d connections when the browser opened, %d when the PIN was asked: a request opened in between", atBrowser, atPIN)
	}
	if count() != atPIN+1 {
		t.Fatalf("%d connections in all, want the config's and the certificate request's", count())
	}
}

// When no PIN is asked (the key is already unlocked), nothing would hold the person at the terminal
// after the browser, so at a terminal they are asked to press Enter when ready to touch. Not at a
// terminal, and not when the PIN prompt holds them, nothing is asked.
func TestPressEnterWhenNothingHoldsThePersonAtTheTerminal(t *testing.T) {
	for name, c := range map[string]struct {
		terminal, locked, wantEnter bool
	}{
		"unlocked, at a terminal": {true, false, true},
		"unlocked, no terminal":   {false, false, false},
		"locked, at a terminal":   {true, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newTouchWorld(t, pivattest.TouchAlways)
			if c.locked {
				w.session.SetState(hwkey.Locked)
			}
			o := newOIDCLabPIV(t, true, w.piv)
			o.b.RequireHardwareKeyTouch = true
			driveBrowser(t, o.iss)
			savedLine, savedIn, savedPIN, savedHook := readLine, loginStdinIsTerminal, readPIN, issueHook
			t.Cleanup(func() { readLine, loginStdinIsTerminal, readPIN, issueHook = savedLine, savedIn, savedPIN, savedHook })
			loginStdinIsTerminal = func() bool { return c.terminal }
			readLine = func(p string, _ io.Writer) (string, error) {
				if strings.Contains(p, "Enter") {
					w.note("enter")
				}
				return "", nil
			}
			readPIN = func(string) ([]byte, error) { w.note("pin"); return []byte("123456"), nil }
			sf := realFlags(t, o.url, o.dir, w)
			sf.oidc, sf.oidcCAPEM = true, o.iss.CertPEM()
			code, err, _, stderr := issueAt(t, sf, &lockedBuffer{})
			if err != nil || code != 0 {
				t.Fatalf("code %d: %v (%q)", code, err, stderr)
			}
			ev := w.log()
			if got := count(ev, "enter") == 1; got != c.wantEnter {
				t.Fatalf("enter asked: %v, want %v: %v", got, c.wantEnter, ev)
			}
			if c.wantEnter && indexOf(ev, "enter") > indexOf(ev, "touch") {
				t.Fatalf("the Enter came after the touch: %v", ev)
			}
		})
	}
}

// A locked key and no terminal to ask its PIN on is said before the browser opens, as it was before the PIN
// moved to the end (review finding 6): nothing is typed or signed in for nothing.
func TestNoTerminalForThePINIsSaidBeforeTheBrowser(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	w.session.SetState(hwkey.Locked)
	o := newOIDCLabPIV(t, true, w.piv)
	o.b.RequireHardwareKeyTouch = true
	driveBrowser(t, o.iss)
	savedTTY, savedIn, savedB, savedAvail := pinTerminal, loginStdinIsTerminal, openBrowser, pinAvailable
	t.Cleanup(func() {
		pinTerminal, loginStdinIsTerminal, openBrowser, pinAvailable = savedTTY, savedIn, savedB, savedAvail
	})
	pinAvailable = realPINAvailable
	pinTerminal = func() (*os.File, error) { return nil, errors.New("no tty") }
	loginStdinIsTerminal = func() bool { return false }
	opened := 0
	inner := openBrowser
	openBrowser = func(u string) error { opened++; return inner(u) }
	sf := realFlags(t, o.url, o.dir, w)
	sf.oidc, sf.oidcCAPEM = true, o.iss.CertPEM()
	code, _, _, stderr := issueAt(t, sf, &lockedBuffer{})
	if code == 0 || opened != 0 || !strings.Contains(stderr, "no terminal to ask it on") {
		t.Fatalf("code %d, browser opened %d time(s), stderr %q", code, opened, stderr)
	}
}
