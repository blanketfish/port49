package agent

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/hwkey"
)

const daveBody = `{"principal":"user:dave@example.com"}`

// lastTouchRequest is whom the last touch_request line of the log names.
func lastTouchRequest(log string) string {
	last := "no touch_request line"
	for _, l := range strings.Split(log, "\n") {
		if !strings.Contains(l, "touch_request") {
			continue
		}
		last = "another request"
		for _, who := range []string{"bob", "carol", "dave"} {
			if strings.Contains(l, "user:"+who+"@") {
				last = who
			}
		}
	}
	return last
}

func within(t *testing.T, what string, d time.Duration, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("%s: no answer within %v", what, d)
		return nil
	}
}

// The key's code holds one lock while it waits for a touch (hwfake's Sign does
// too): a second request is answered without asking the key, at once.
func TestASecondRequestIsAnsweredAtOnceWhileTheKeyWaits(t *testing.T) {
	r := newRealRigWith(t, realOpts{mfa: true, admin: true})
	c := socketFor(t, r.a)
	inSign, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r.touch.OnSign(func() error {
		once.Do(func() { close(inSign) })
		<-release
		return nil
	})
	first := make(chan error, 1)
	go func() {
		_, err := c.Admin(context.Background(), revokeCall(bobBody), nil)
		first <- err
	}()
	<-inSign
	err := within(t, "the second call", 2*time.Second, func() error {
		_, err := c.Admin(context.Background(), revokeCall(carolBody), nil)
		return err
	})
	if !errors.Is(err, ErrTouchWaiting) {
		t.Fatalf("the second call is told: %v", err)
	}
	// The agent's status does not wait for the key either.
	if err := within(t, "status", 2*time.Second, func() error { _, err := c.Status(context.Background()); return err }); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("the first call: %v", err)
	}
	if _, err := c.Admin(context.Background(), revokeCall(carolBody), nil); err != nil {
		t.Fatalf("after: %v", err)
	}
}

// The line the busy message points at is the request under way: written when
// the request takes the key, so not an earlier one's.
func TestTheBusyMessagePointsAtALineOfTheRequestUnderWay(t *testing.T) {
	for _, earlier := range []bool{false, true} {
		hold, reached := make(chan struct{}), make(chan struct{})
		var n atomic.Int32
		var armed atomic.Bool
		r := newRealRigWith(t, realOpts{mfa: true, admin: true, front: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if armed.Load() && req.URL.Path == "/v1/tokens/revoke" && n.Add(1) == 1 {
					close(reached)
					<-hold
				}
				next.ServeHTTP(w, req)
			})
		}})
		log := &logBuffer{}
		r.a.log = log
		c := socketFor(t, r.a)
		if earlier {
			if _, err := c.Admin(context.Background(), revokeCall(daveBody), nil); err != nil {
				t.Fatal(err)
			}
		}
		armed.Store(true)
		first := make(chan error, 1)
		go func() {
			_, err := c.Admin(context.Background(), revokeCall(bobBody), nil)
			first <- err
		}()
		<-reached
		_, second := c.Admin(context.Background(), revokeCall(carolBody), nil)
		names := lastTouchRequest(log.String())
		close(hold)
		if err := <-first; err != nil {
			t.Fatal(err)
		}
		if !errors.Is(second, ErrTouchBusy) || names != "bob" {
			t.Errorf("earlier request %v: told %v, the last touch_request line names %s", earlier, second, names)
		}
	}
}

// A login's touch is part of one at a time: the same two answers, in both orders.
func TestALoginsTouchAndAnAdminCallTakeTurns(t *testing.T) {
	for _, loginFirst := range []bool{true, false} {
		r := newRealRigWith(t, realOpts{mfa: true, admin: true})
		c := socketFor(t, r.a)
		ch, _ := mfaChallenge(t, r)
		var waiting atomic.Int32
		release := make(chan struct{})
		r.touch.OnSign(func() error {
			waiting.Add(1)
			<-release
			return nil
		})
		login := func() error { return c.ProveTouch(context.Background(), ch) }
		admin := func() error { _, err := c.Admin(context.Background(), revokeCall(bobBody), nil); return err }
		first, second := admin, login
		if loginFirst {
			first, second = login, admin
		}
		firstDone := make(chan error, 1)
		go func() { firstDone <- first() }()
		for i := 0; waiting.Load() < 1 && i < 500; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		err := within(t, "the second request", 2*time.Second, second)
		if !errors.Is(err, ErrTouchWaiting) || waiting.Load() != 1 {
			t.Errorf("login first %v: the second request is told %v; %d waiting on the key", loginFirst, err, waiting.Load())
		}
		close(release)
		<-firstDone
	}
}

// Logins that each need a touch wait for one another and all succeed, one
// touch at a time, as they do one after another from the command line.
func TestSixLoginsAtOnceGetSixTouches(t *testing.T) {
	r := newRealRigWith(t, realOpts{mfa: true, admin: true})
	c := socketFor(t, r.a)
	var challenges []string
	for i := 0; i < 6; i++ {
		ch, _ := mfaChallenge(t, r)
		challenges = append(challenges, ch)
	}
	var inKey, most atomic.Int32
	r.touch.OnSign(func() error {
		n := inKey.Add(1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		inKey.Add(-1)
		return nil
	})
	before := r.touch.Signs()
	var wg sync.WaitGroup
	errs := make([]error, 6)
	for i, ch := range challenges {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = c.ProveTouch(context.Background(), ch)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("login %d: %v", i, err)
		}
	}
	if got := r.touch.Signs() - before; got != 6 || most.Load() != 1 {
		t.Errorf("%d touches, at most %d at a time", got, most.Load())
	}
}

// An admin command is refused while a login's touch holds the key and a login is
// refused while an admin command holds it; a login that waits behind another
// login that is stopped leaves the queue free, and a touch that times out does
// not block the next.
func TestTheLoginQueueIsFreedByAStopAndByATimeout(t *testing.T) {
	r := newRealRigWith(t, realOpts{mfa: true, admin: true})
	c := socketFor(t, r.a)
	ch1, _ := mfaChallenge(t, r)
	ch2, _ := mfaChallenge(t, r)
	ch3, _ := mfaChallenge(t, r)
	inSign, release := make(chan struct{}), make(chan struct{})
	var n atomic.Int32
	r.touch.OnSign(func() error {
		if n.Add(1) == 1 {
			close(inSign)
			<-release
			return hwkey.ErrTouchTimeout // the first touch is not made
		}
		return nil
	})
	first := make(chan error, 1)
	go func() { first <- c.ProveTouch(context.Background(), ch1) }()
	<-inSign
	// An admin command is refused while a login holds the key.
	if _, err := c.Admin(context.Background(), revokeCall(bobBody), nil); !errors.Is(err, ErrTouchWaiting) {
		t.Fatalf("admin while a login waits on the key: %v", err)
	}
	// A second login waits, and is stopped.
	ctx, stop := context.WithCancel(context.Background())
	second := make(chan error, 1)
	go func() { second <- c.ProveTouch(ctx, ch2) }()
	time.Sleep(200 * time.Millisecond)
	stop()
	if err := <-second; err == nil {
		t.Fatal("a stopped login went through")
	}
	// A third waits; the first's touch times out, and the third still gets its turn.
	third := make(chan error, 1)
	go func() { third <- c.ProveTouch(context.Background(), ch3) }()
	time.Sleep(200 * time.Millisecond)
	close(release)
	if err := <-first; err == nil {
		t.Fatal("the first touch should have timed out")
	}
	if err := <-third; err != nil {
		t.Fatalf("the third login: %v", err)
	}
	if n.Load() != 2 {
		t.Errorf("the key was asked %d times, want 2 (the stopped login never asked)", n.Load())
	}
	// And the key is free for an admin command.
	if _, err := c.Admin(context.Background(), revokeCall(bobBody), nil); err != nil {
		t.Fatalf("admin after: %v", err)
	}
}
