//go:build linux

package main

import (
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/hwkey"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/internal/totp"
)

// retryWorld records, in w's log, each "No touch in time" prompt as "retry", each other terminal
// prompt of port49's own as "enter", and each code asked as "code", for the route the next login runs.
// The fake clock is touchNow, moved by the tests.
func retryWorld(t *testing.T, w *touchWorld, terminal bool, clock *atomic.Int64) {
	t.Helper()
	savedNow, savedIn, savedWindow := touchNow, loginStdinIsTerminal, touchRetryWindow
	base := time.Now()
	touchNow = func() time.Time { return base.Add(time.Duration(clock.Load())) }
	t.Cleanup(func() {
		touchNow, loginStdinIsTerminal, touchRetryWindow, issueHook = savedNow, savedIn, savedWindow, nil
	})
	loginStdinIsTerminal = func() bool { return terminal }
	issueHook = func() {
		line, secret := readLine, readSecret
		t.Cleanup(func() { readLine, readSecret = line, secret })
		readLine = func(p string, e io.Writer) (string, error) {
			switch {
			case strings.Contains(p, "No touch in time"):
				w.note("retry")
				fmt.Fprint(e, p)
				return "", nil
			case strings.HasPrefix(p, "port49:"):
				w.note("enter")
				return "", nil
			}
			return line(p, e)
		}
		readSecret = func(p string, e io.Writer) (string, error) {
			if strings.HasPrefix(p, "code from your authenticator") {
				w.note("code")
				fmt.Fprintln(e, p)
			}
			return secret(p, e)
		}
	}
}

// missesThen makes the first n touches miss, then lets them through; each miss moves the clock by lapse.
func missesThen(w *touchWorld, n int32, clock *atomic.Int64, lapse time.Duration) {
	var calls atomic.Int32
	w.touch.OnSign(func() error {
		if calls.Add(1) <= n {
			clock.Add(int64(lapse))
			return hwkey.ErrTouchTimeout
		}
		w.note("touch")
		return nil
	})
}

func TestAMissedTouchIsTriedAgainOnEachRoute(t *testing.T) {
	for name, login := range touchRoutes() {
		t.Run(name, func(t *testing.T) {
			w := newTouchWorld(t, pivattest.TouchAlways)
			var clock atomic.Int64
			retryWorld(t, w, true, &clock)
			missesThen(w, 1, &clock, 15*time.Second)
			code, err, _, stderr := login(t, w)
			if err != nil || code != 0 {
				t.Fatalf("code %d: %v (%q)", code, err, stderr)
			}
			want := 2 // missed, then made
			if name == "enrollment" {
				want = 3 // and the confirm's own touch
			}
			if w.touch.Signs() != want || count(w.log(), "retry") != 1 {
				t.Fatalf("%d touches, events %v", w.touch.Signs(), w.log())
			}
			if !strings.Contains(stderr, "No touch in time. Press Enter to try again, or Ctrl-C to stop.") {
				t.Fatalf("the prompt: %q", stderr)
			}
		})
	}
}

func TestThreeMissedTouchesEndTheLoginAsToday(t *testing.T) {
	for name, login := range touchRoutes() {
		t.Run(name, func(t *testing.T) {
			w := newTouchWorld(t, pivattest.TouchAlways)
			var clock atomic.Int64
			retryWorld(t, w, true, &clock)
			missesThen(w, 99, &clock, 15*time.Second)
			code, err, stdout, _ := login(t, w)
			if err == nil || code == 0 || !strings.Contains(err.Error(), "touch was not made") ||
				strings.Contains(err.Error(), "unreachable") || strings.TrimSpace(stdout) != "" {
				t.Fatalf("code %d: %v, stdout %q", code, err, stdout)
			}
			if w.touch.Signs() != 3 || count(w.log(), "retry") != 2 {
				t.Fatalf("%d touches, events %v", w.touch.Signs(), w.log())
			}
		})
	}
}

// Without a terminal nothing is asked and a missed touch ends the login at once.
func TestNoRetryAtAnOIDCLoginWithoutATerminal(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	var clock atomic.Int64
	retryWorld(t, w, false, &clock)
	missesThen(w, 1, &clock, 15*time.Second)
	code, err, _, _ := touchRoutes()["oidc"](t, w)
	if err == nil || code == 0 || !strings.Contains(err.Error(), "touch was not made") || w.touch.Signs() != 1 ||
		count(w.log(), "retry") != 0 {
		t.Fatalf("code %d: %v, %d touches, events %v", code, err, w.touch.Signs(), w.log())
	}
}

// A code typed before a long wait may have expired: a retry asks a fresh one, and nothing else. A
// quick retry keeps the code that was typed.
func TestARetryAfterALongWaitAsksAFreshCodeAndNothingElse(t *testing.T) {
	for name, c := range map[string]struct {
		lapse time.Duration
		codes int
	}{"quick": {5 * time.Second, 1}, "long": {40 * time.Second, 2}} {
		t.Run(name, func(t *testing.T) {
			w := newTouchWorld(t, pivattest.TouchAlways)
			var clock atomic.Int64
			retryWorld(t, w, true, &clock)
			missesThen(w, 1, &clock, c.lapse)
			code, err, _, stderr := touchRoutes()["directory password"](t, w)
			if err != nil || code != 0 {
				t.Fatalf("code %d: %v (%q)", code, err, stderr)
			}
			ev := w.log()
			if count(ev, "code") != c.codes || count(ev, "retry") != 1 {
				t.Fatalf("events %v", ev)
			}
			for _, bad := range []string{"password"} {
				if count(ev, bad) > 1 {
					t.Fatalf("%s asked again: %v", bad, ev)
				}
			}
		})
	}
}

// An ID token the broker would no longer take ends the login with the words to start again, and
// opens no new request.
func TestAnOIDCRetryWithATooOldTokenSaysToLogInAgain(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	var clock atomic.Int64
	retryWorld(t, w, true, &clock)
	touchRetryWindow = time.Hour
	missesThen(w, 1, &clock, 5*time.Minute)
	code, err, _, _ := touchRoutes()["oidc"](t, w)
	if err == nil || code == 0 || !strings.Contains(err.Error(), "run `port49 login` again") || w.touch.Signs() != 1 {
		t.Fatalf("code %d: %v, %d touches", code, err, w.touch.Signs())
	}
}

// A code is sent only if the broker will still take it when the touch is done: the longest touch is counted,
// and a code that would be too old is replaced before the touch prompt (review finding 5).
func TestACodeIsOnlySentWhileTheBrokerStillTakesIt(t *testing.T) {
	secret := []byte("12345678901234567890")
	// The worst moment to type a code: the last second of its step.
	typed := time.Unix(1_700_000_010-1_700_000_010%30+29, 0)
	code, err := totp.Code(secret, typed)
	if err != nil {
		t.Fatal(err)
	}
	for age := time.Duration(0); age <= 45*time.Second; age += time.Second {
		if !codeStillTaken(typed, typed.Add(age)) {
			continue
		}
		// It is judged as the touch ends, up to touchLongest after the check.
		if _, err := totp.Check(secret, code, typed.Add(age+touchLongest), 0); err != nil {
			t.Fatalf("a code checked at %v and sent after a %v touch was refused: %v", age, touchLongest, err)
		}
	}
	if codeStillTaken(typed, typed.Add(30*time.Second)) || !codeStillTaken(typed, typed.Add(time.Second)) {
		t.Error("the limit is not between a second and half a minute")
	}
}

// The PIN now comes between the code and the request: a slow one makes a fresh code, asked before the touch.
func TestASlowPINAsksAFreshCodeBeforeTheTouch(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	w.session.SetState(hwkey.Locked)
	var clock atomic.Int64
	retryWorld(t, w, true, &clock)
	savedPIN := readPIN
	t.Cleanup(func() { readPIN = savedPIN })
	readPIN = func(string) ([]byte, error) {
		w.note("pin")
		clock.Add(int64(65 * time.Second))
		return []byte("123456"), nil
	}
	w.touch.OnSign(func() error { w.note("touch"); return nil })
	code, err, _, stderr := touchRoutes()["directory password"](t, w)
	ev := w.log()
	if err != nil || code != 0 || count(ev, "code") != 2 || indexOf(ev, "pin") > indexOf(ev, "touch") {
		t.Fatalf("code %d: %v (%q) events %v", code, err, stderr, ev)
	}
	// The second code is asked after the PIN and before the touch, and says why.
	if i := lastIndexOf(ev, "code"); i < indexOf(ev, "pin") || i > indexOf(ev, "touch") {
		t.Fatalf("the fresh code was not asked between the PIN and the touch: %v", ev)
	}
	if !strings.Contains(stderr, "about 30 seconds") {
		t.Errorf("the prompt does not say how long the broker takes a code: %q", stderr)
	}
}

func lastIndexOf(events []string, e string) int {
	for i := len(events) - 1; i >= 0; i-- {
		if events[i] == e {
			return i
		}
	}
	return -1
}

// The fresh code is the one that is sent. The code typed first is wrong on purpose, and the first request that
// would carry it never goes out (its touch is missed): only a retry that sends the fresh one gets in (review
// finding 9, at the sign-in and at the enrollment's confirm).
func TestTheFreshCodeAskedForARetryIsTheOneSent(t *testing.T) {
	const stale = "000000"
	t.Run("sign-in", func(t *testing.T) {
		w := newTouchWorld(t, pivattest.TouchAlways)
		var clock atomic.Int64
		retryWorld(t, w, true, &clock)
		missesThen(w, 1, &clock, 40*time.Second)
		d := newDirectoryLabPIV(t, w.piv)
		d.enrolled(t)
		d.b.RequireHardwareKeyTouch = true
		var so lockedBuffer
		good := d.nextCode(t, labSecret)
		asked := driveLogin(t, labDirName, so.String, func(prompt, _ string) string {
			switch {
			case prompt == passwordPrompt:
				return labDirPassword
			case strings.Contains(prompt, "too old"):
				return good
			case strings.HasPrefix(prompt, codePrompt):
				return stale
			}
			t.Fatalf("a prompt nobody expected: %q", prompt)
			return ""
		})
		sf := realFlags(t, d.url, d.dir, w)
		sf.directory, sf.signInName = true, labDirName
		code, err, _, stderr := issueAt(t, sf, &so)
		if err != nil || code != 0 {
			t.Fatalf("code %d: %v (%q); asked %q", code, err, stderr, *asked)
		}
	})
	t.Run("enrollment", func(t *testing.T) {
		w := newTouchWorld(t, pivattest.TouchAlways)
		var clock atomic.Int64
		retryWorld(t, w, true, &clock)
		d := newDirectoryLabPIV(t, w.piv)
		d.initEnrollments(t)
		d.b.RequireHardwareKeyTouch = true
		var so lockedBuffer
		var typed int
		driveLogin(t, labDirName, so.String, func(prompt, screen string) string {
			switch {
			case prompt == passwordPrompt:
				return labDirPassword
			case strings.HasPrefix(prompt, codePrompt):
				return ""
			case strings.Contains(prompt, "too old"):
				return codeAt(t, screenSecret(t, screen), d.now())
			case prompt == firstCodePrompt:
				typed++
				if typed > 1 {
					t.Fatalf("the first code was asked a second time: the fresh one was not the one sent")
				}
				return stale
			}
			t.Fatalf("a prompt nobody expected: %q", prompt)
			return ""
		})
		// The missed touch is the confirm's first, after the sign-in's own touch.
		var calls atomic.Int32
		w.touch.OnSign(func() error {
			if calls.Add(1) == 2 {
				clock.Add(int64(40 * time.Second))
				return hwkey.ErrTouchTimeout
			}
			return nil
		})
		sf := realFlags(t, d.url, d.dir, w)
		sf.directory, sf.signInName = true, labDirName
		code, err, _, stderr := issueAt(t, sf, &so)
		if err != nil || code != 0 {
			t.Fatalf("code %d: %v (%q)", code, err, stderr)
		}
	})
}
