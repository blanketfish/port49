//go:build linux

package main

import (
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
// type a code: it is then good for 30 s and no more.
func atTheLastSecondOfAStep(d *dirLab) {
	d.step(time.Duration(29-d.now().Unix()%30) * time.Second)
}

// touchTakes12s is a touch that takes 12 s as the broker's clock sees it. The client's transport flushes the
// headers when the body has not started after 200 ms, so a touch that lasts longer shows the broker the headers
// first, as a real one does; the clock moves while the broker waits for the body.
func touchTakes12s(d *dirLab) {
	time.Sleep(500 * time.Millisecond)
	d.step(12 * time.Second)
}

func TestTheBrokerTakesACodeThatWas25SecondsOldWhenTheRequestOpenedAndTheTouchTook12(t *testing.T) {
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
		// The code is typed now. The PIN then takes 25 s, so the request opens with a code 25 s old; the touch
		// takes 12 s more, so the body, and the code in it, arrives 37 s after it was typed.
		driveLogin(t, labDirName, so.String, signingIn(t, labDirPassword, d.nextCode(t, labSecret)))
		savedPIN := readPIN
		t.Cleanup(func() { readPIN = savedPIN })
		readPIN = func(string) ([]byte, error) {
			clock.Add(int64(25 * time.Second))
			d.step(25 * time.Second)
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
				t.Errorf("the first code was refused and asked again: the broker did not take a code 25 s old at the request's opening")
			}
			code := codeAt(t, secret, d.now())
			// The person types it slowly: 25 s pass before the request opens (the client's own clock moves too).
			clock.Add(int64(25 * time.Second))
			d.step(25 * time.Second)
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
