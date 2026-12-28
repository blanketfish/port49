//go:build linux

package main

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/hwkey"
	"github.com/blanketfish/port49/internal/pivattest"
)

// The broker judges a code at the moment the request OPENS: newSignInAttempt reads its clock when the headers
// arrive, and the body, which carries the code, follows only after the touch (internal/broker/signin.go:
// signIn and signInConfirm). The client relies on this: it replaces a typed code only when it is older than
// codeTakenFor less a margin as the request opens, and never counts the touch. These tests run the real
// broker handler and move its clock between the headers and the body, so they fail if the broker ever reads
// its clock after the body.

// atTheLastSecondOfAStep moves the broker's clock to the last second of a 30 s step, the worst moment to
// type a code: it is then good for 30 s and no more. The clock stands still from here on, or a slow run would
// slip into the next step, where the same code is rightly good for longer.
func atTheLastSecondOfAStep(d *dirLab) {
	now := d.now()
	d.labBroker.mu.Lock()
	defer d.labBroker.mu.Unlock()
	d.held, d.skew = now.Truncate(time.Second).Add(time.Duration(29-now.Unix()%30)*time.Second), 0
}

// touchTakes12s is a touch that takes 12 s as the broker's clock sees it. The client's transport flushes the
// headers when the body has not started after 200 ms, so a touch that lasts longer shows the broker the headers
// first, as a real one does; the clock moves while the broker waits for the body.
func touchTakes12s(d *dirLab) {
	time.Sleep(500 * time.Millisecond)
	d.step(12 * time.Second)
}

func TestTheBrokerTakesACodeThatWas19SecondsOldWhenTheRequestOpenedAndTheTouchTook12(t *testing.T) {
	t.Run("sign-in", func(t *testing.T) {
		w := newTouchWorld(t, pivattest.TouchAlways)
		w.session.SetState(hwkey.Locked)
		var clock atomic.Int64
		retryWorld(t, w, true, &clock)
		d := newDirectoryLabPIV(t, w.piv)
		d.enrolled(t)
		d.b.RequireHardwareKeyTouch = true
		atTheLastSecondOfAStep(d)
		var so lockedBuffer
		// The code is typed now. The PIN then takes 19 s, so the request opens with a code 19 s old; the touch
		// takes 12 s more, so the body, and the code in it, arrives 31 s after it was typed.
		driveLogin(t, labDirName, so.String, signingIn(t, labDirPassword, d.nextCode(t, labSecret)))
		savedPIN := readPIN
		t.Cleanup(func() { readPIN = savedPIN })
		readPIN = func(string) ([]byte, error) {
			clock.Add(int64(19 * time.Second))
			d.step(19 * time.Second)
			return []byte("123456"), nil
		}
		w.touch.OnSign(func() error { touchTakes12s(d); w.note("touch"); return nil })
		sf := realFlags(t, d.url, d.dir, w)
		sf.directory, sf.signInName = true, labDirName
		code, err, _, stderr := issueAt(t, sf, &so)
		ev := w.log()
		if err != nil || code != 0 || count(ev, "code") != 1 || d.served("POST", "/v1/sign-in") != 1 {
			t.Fatalf("code %d: %v (%q) events %v", code, err, stderr, ev)
		}
	})
	t.Run("the enrollment's confirm", func(t *testing.T) {
		w := newTouchWorld(t, pivattest.TouchAlways)
		var clock atomic.Int64
		retryWorld(t, w, true, &clock)
		d := newDirectoryLabPIV(t, w.piv)
		d.initEnrollments(t)
		d.b.RequireHardwareKeyTouch = true
		atTheLastSecondOfAStep(d)
		var so lockedBuffer
		driveLogin(t, labDirName, so.String, enrollingBy(t, labDirPassword, func(secret []byte, try int) string {
			if try > 1 {
				t.Errorf("the first code was refused and asked again: the broker did not take a code 19 s old at the request's opening")
			}
			code := codeAt(t, secret, d.now())
			// The person types it slowly: 19 s pass before the request opens (the client's own clock moves too).
			clock.Add(int64(19 * time.Second))
			d.step(19 * time.Second)
			return code
		}))
		var touches atomic.Int32
		w.touch.OnSign(func() error {
			if touches.Add(1) == 2 { // the confirm's touch; the first was the sign-in's
				touchTakes12s(d)
			}
			return nil
		})
		sf := realFlags(t, d.url, d.dir, w)
		sf.directory, sf.signInName = true, labDirName
		code, err, _, stderr := issueAt(t, sf, &so)
		ev := w.log()
		if err != nil || code != 0 || count(ev, "code") != 1 {
			t.Fatalf("code %d: %v (%q) events %v", code, err, stderr, ev)
		}
	})
}

// The same code, 31 s old as the request opens, is refused: the first test is not passing for another reason.
func TestTheBrokerRefusesACodeThatWas31SecondsOldWhenTheRequestOpened(t *testing.T) {
	w := newTouchWorld(t, pivattest.TouchAlways)
	w.session.SetState(hwkey.Locked)
	retryWorld(t, w, true, new(atomic.Int64)) // the client's clock stays still: it does not know
	d := newDirectoryLabPIV(t, w.piv)
	d.enrolled(t)
	d.b.RequireHardwareKeyTouch = true
	atTheLastSecondOfAStep(d)
	var so lockedBuffer
	driveLogin(t, labDirName, so.String, signingIn(t, labDirPassword, d.nextCode(t, labSecret)))
	savedPIN := readPIN
	t.Cleanup(func() { readPIN = savedPIN })
	readPIN = func(string) ([]byte, error) { d.step(31 * time.Second); return []byte("123456"), nil }
	sf := realFlags(t, d.url, d.dir, w)
	sf.directory, sf.signInName = true, labDirName
	if code, err, _, _ := issueAt(t, sf, &so); err == nil && code == 0 {
		t.Fatal("a code 31 s old was taken")
	}
}

// A code read in the last second of its step, Enter pressed a few seconds later, and a slow PIN: the broker counts
// the 30 s from when the code was read, so the client's 20 s from Enter is the rule that never sends a code the
// broker refuses (review finding 19). Up to 20 s from Enter the code is sent; past it, a fresh one is asked first.
func TestACodeReadBeforeItRolledIsNeverSentToBeRefused(t *testing.T) {
	for _, c := range []struct{ typing, pin, codes int }{{4, 20, 1}, {8, 20, 1}, {4, 27, 2}, {8, 23, 2}} {
		t.Run(fmt.Sprintf("entered %d s after it was read, PIN %d s", c.typing, c.pin), func(t *testing.T) {
			w := newTouchWorld(t, pivattest.TouchAlways)
			w.session.SetState(hwkey.Locked)
			var clock atomic.Int64
			retryWorld(t, w, true, &clock)
			d := newDirectoryLabPIV(t, w.piv)
			d.enrolled(t)
			d.b.RequireHardwareKeyTouch = true
			atTheLastSecondOfAStep(d)
			move := func(s int) { clock.Add(int64(s) * int64(time.Second)); d.step(time.Duration(s) * time.Second) }
			var so lockedBuffer
			asked := 0
			driveLogin(t, labDirName, so.String, func(p, _ string) string {
				if p == passwordPrompt {
					return labDirPassword
				}
				asked++
				code := codeAt(t, labSecret, d.now()) // read from the screen now
				if asked == 1 {
					move(c.typing) // and entered a few seconds later
				}
				return code
			})
			savedPIN := readPIN
			t.Cleanup(func() { readPIN = savedPIN })
			readPIN = func(string) ([]byte, error) { move(c.pin); return []byte("123456"), nil }
			sf := realFlags(t, d.url, d.dir, w)
			sf.directory, sf.signInName = true, labDirName
			code, err, _, stderr := issueAt(t, sf, &so)
			if err != nil || code != 0 || asked != c.codes {
				t.Fatalf("code %d: %v (%q); codes asked %d, want %d", code, err, stderr, asked, c.codes)
			}
		})
	}
}
