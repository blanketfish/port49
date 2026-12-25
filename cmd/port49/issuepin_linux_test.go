//go:build linux

package main

import (
	"errors"
	"io"
	"strings"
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
