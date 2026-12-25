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
