package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/hwkey"
)

// A touch that was not made in time may be tried again, at a terminal, with the same sign-in: a new
// request, which the broker has not spent anything on. Nothing else is retried.

func missed() error {
	return &touchFailed{fmt.Errorf("the touch was not made: %w", hwkey.ErrTouchTimeout)}
}

// retryRig makes the person's Enter a counted line.
func retryRig(t *testing.T, terminal bool) *int {
	t.Helper()
	savedLine, savedIn := readLine, loginStdinIsTerminal
	t.Cleanup(func() { readLine, loginStdinIsTerminal = savedLine, savedIn })
	loginStdinIsTerminal = func() bool { return terminal }
	enters := 0
	readLine = func(prompt string, w io.Writer) (string, error) {
		fmt.Fprint(w, prompt)
		enters++
		return "", nil
	}
	return &enters
}

func TestOnlyAMissedTouchIsTriedAgain(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		retry  bool
		prompt bool
	}{
		"a missed touch":       {missed(), true, true},
		"a pulled key":         {&touchFailed{fmt.Errorf("the touch was not made: %w", hwkey.ErrKeyAbsent)}, false, true},
		"a wrong PIN":          {&touchFailed{fmt.Errorf("the touch was not made: %w", &hwkey.PINError{})}, false, true},
		"Ctrl-C":               {&touchFailed{fmt.Errorf("the touch was not made: %w", context.Canceled)}, false, true},
		"the broker's answer":  {errors.New("the broker did not issue your certificate: no (issue_touch_refused)"), false, true},
		"a changed connection": {errors.New("the connection changed"), false, true},
	} {
		t.Run(name, func(t *testing.T) {
			enters := retryRig(t, true)
			calls := 0
			var stderr bytes.Buffer
			_, err := withTouchRetries(&stderr, func() error { return nil }, func() (int, error) {
				calls++
				if calls > 1 {
					return 0, errors.New("the second try ended")
				}
				return 0, c.err
			})
			if got := calls == 2; got != c.retry || err == nil || (c.retry && *enters != 1) || (!c.retry && *enters != 0) {
				t.Fatalf("%d calls, %d Enters, err %v", calls, *enters, err)
			}
		})
	}
}

func TestAtMostThreeTouchesAreTried(t *testing.T) {
	enters := retryRig(t, true)
	calls := 0
	var stderr bytes.Buffer
	_, err := withTouchRetries(&stderr, func() error { return nil }, func() (int, error) { calls++; return 0, missed() })
	if calls != 3 || *enters != 2 || !issueFailureIsTouch(err) || !strings.Contains(err.Error(), "touch was not made") {
		t.Fatalf("%d calls, %d Enters, err %v", calls, *enters, err)
	}
	if !strings.Contains(stderr.String(), "No touch in time. Press Enter to try again, or Ctrl-C to stop.") {
		t.Fatalf("the prompt: %q", stderr.String())
	}
}

func TestNoRetryWithoutATerminal(t *testing.T) {
	enters := retryRig(t, false)
	calls := 0
	_, err := withTouchRetries(io.Discard, func() error { return nil }, func() (int, error) { calls++; return 0, missed() })
	if calls != 1 || *enters != 0 || !issueFailureIsTouch(err) {
		t.Fatalf("%d calls, %d Enters, err %v", calls, *enters, err)
	}
}

// A success after a miss is the success.
func TestAMissThenATouchIsASuccess(t *testing.T) {
	retryRig(t, true)
	calls := 0
	v, err := withTouchRetries(io.Discard, func() error { return nil }, func() (string, error) {
		calls++
		if calls == 1 {
			return "", missed()
		}
		return "certificate", nil
	})
	if err != nil || v != "certificate" || calls != 2 {
		t.Fatalf("%q %v %d", v, err, calls)
	}
}

// ready says the sign-in cannot be used again, and that ends the login with its words and no new request.
func TestARetryThatIsNotReadyEndsWithItsWords(t *testing.T) {
	retryRig(t, true)
	calls := 0
	_, err := withTouchRetries(io.Discard, func() error { return errors.New("run `port49 login` again") },
		func() (int, error) { calls++; return 0, missed() })
	if calls != 1 || err == nil || !strings.Contains(err.Error(), "run `port49 login` again") {
		t.Fatalf("%d calls, err %v", calls, err)
	}
}

// Too long since the first touch: the retry is not offered (the password and code live only so long in memory).
func TestARetryIsNotOfferedAfterTooLong(t *testing.T) {
	enters := retryRig(t, true)
	saved := touchNow
	t.Cleanup(func() { touchNow = saved })
	now := time.Now()
	touchNow = func() time.Time { return now }
	calls := 0
	_, err := withTouchRetries(io.Discard, func() error { return nil }, func() (int, error) {
		calls++
		now = now.Add(touchRetryWindow + time.Second)
		return 0, missed()
	})
	if calls != 1 || *enters != 0 || !issueFailureIsTouch(err) {
		t.Fatalf("%d calls, %d Enters, err %v", calls, *enters, err)
	}
}

// The ID token is taken by the broker for api.IssueTokenFresh after it was issued; a retry is offered only
// while it is surely good, and otherwise the person is told to log in again.
func TestAnIDTokenIsFreshEnoughForARetry(t *testing.T) {
	now := time.Now()
	if err := tokenFreshForRetry(now.Add(-time.Minute), now); err != nil {
		t.Fatalf("a minute old: %v", err)
	}
	err := tokenFreshForRetry(now.Add(-(api.IssueTokenFresh - 10*time.Second)), now)
	if err == nil || !strings.Contains(err.Error(), "run `port49 login` again") {
		t.Fatalf("nearly too old: %v", err)
	}
}

// The window is checked after Enter too: a person who answers an hour later starts nothing (review finding 4).
func TestTheRetryWindowIsCheckedAfterEnter(t *testing.T) {
	retryRig(t, true)
	saved := touchNow
	t.Cleanup(func() { touchNow = saved })
	start := time.Now()
	var hours atomic.Int64
	touchNow = func() time.Time { return start.Add(time.Duration(hours.Load()) * time.Hour) }
	readLine = func(string, io.Writer) (string, error) { hours.Add(1); return "", nil }
	calls := 0
	var stderr bytes.Buffer
	readied := false
	_, err := withTouchRetries(&stderr, func() error { readied = true; return nil }, func() (int, error) { calls++; return 0, missed() })
	if calls != 1 || readied || err == nil || !strings.Contains(stderr.String(), "run `port49 login` again") {
		t.Fatalf("%d touches, a fresh code asked: %v, err %v, said %q; the second came an hour after the first", calls, readied, err, stderr.String())
	}
}

// The prompt itself ends when the window closes, so the password does not wait in memory for a person who left.
func TestThePromptEndsWhenTheWindowCloses(t *testing.T) {
	retryRig(t, true)
	savedWindow := touchRetryWindow
	touchRetryWindow = 150 * time.Millisecond
	t.Cleanup(func() { touchRetryWindow = savedWindow })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	readLine = func(string, io.Writer) (string, error) { <-release; return "", nil }
	done := make(chan error, 1)
	go func() {
		var stderr bytes.Buffer
		_, err := withTouchRetries(&stderr, func() error { return nil }, func() (int, error) { return 0, missed() })
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the prompt is still open long after the window closed")
	}
}

// The window covers the fresh-code prompt too, and is checked again after it (re-review finding 4).
func TestTheWindowIsCheckedAfterTheFreshCode(t *testing.T) {
	retryRig(t, true)
	saved := touchNow
	t.Cleanup(func() { touchNow = saved })
	start := time.Now()
	var hours atomic.Int64
	touchNow = func() time.Time { return start.Add(time.Duration(hours.Load()) * time.Hour) }
	calls := 0
	var stderr bytes.Buffer
	_, err := withTouchRetries(&stderr, func() error { hours.Add(1); return nil },
		func() (int, error) { calls++; return 0, missed() })
	if calls != 1 || err == nil || !strings.Contains(stderr.String(), "run `port49 login` again") {
		t.Fatalf("%d touches, err %v, said %q; the second came an hour after the first", calls, err, stderr.String())
	}
}

// A fresh-code prompt left open ends itself when the window closes.
func TestTheFreshCodePromptEndsWhenTheWindowCloses(t *testing.T) {
	retryRig(t, true)
	savedWindow := touchRetryWindow
	touchRetryWindow = 300 * time.Millisecond
	t.Cleanup(func() { touchRetryWindow = savedWindow })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	done := make(chan error, 1)
	go func() {
		var stderr bytes.Buffer
		_, err := withTouchRetries(&stderr, func() error { <-release; return nil }, func() (int, error) { return 0, missed() })
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the fresh-code prompt is still open long after the window closed")
	}
}
