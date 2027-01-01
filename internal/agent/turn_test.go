package agent

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A login that waits and is stopped at the moment the login before it is done
// leaves the turn free: an admin command is not refused afterwards.
func TestAStopAtTheMomentTheTurnComesLeavesTheTurnFree(t *testing.T) {
	r := newRealRigWith(t, realOpts{mfa: true, admin: true})
	r.a.log = &logBuffer{}
	for i := 0; i < 300; i++ {
		first, err := r.a.takeTouch(context.Background(), holdLogin, "mfa_touch", "")
		if err != nil {
			t.Fatalf("round %d, the first login: %v", i, err)
		}
		ctx, stop := context.WithCancel(context.Background())
		second := make(chan struct{})
		go func() {
			defer close(second)
			if release, err := r.a.takeTouch(ctx, holdLogin, "mfa_touch", ""); err == nil {
				release()
			}
		}()
		for {
			r.a.turn.mu.Lock()
			w := r.a.turn.waiting
			r.a.turn.mu.Unlock()
			if w == 1 {
				break
			}
			time.Sleep(10 * time.Microsecond)
		}
		stop()
		first()
		<-second
		if r.a.touchHeld() {
			t.Fatalf("round %d: the turn is held with no login at or waiting for the key", i)
		}
	}
}

// Logins that come faster than they are touched wait one behind the other, and
// an admin command does not get the key between two of them: the touch made for
// a login would approve it.
func TestAnAdminCommandGetsNoTurnBetweenTwoWaitingLogins(t *testing.T) {
	r := newRealRigWith(t, realOpts{mfa: true, admin: true})
	c := socketFor(t, r.a)
	const logins = 25
	var chs []string
	for i := 0; i < logins; i++ {
		ch, _ := mfaChallenge(t, r)
		chs = append(chs, ch)
	}
	r.touch.OnSign(func() error { time.Sleep(60 * time.Millisecond); return nil })
	began := time.Now()
	var wg sync.WaitGroup
	var ok, refused atomic.Int32
	var lastEnd atomic.Int64
	spawned := make(chan struct{})
	go func() {
		defer close(spawned)
		for _, ch := range chs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := c.ProveTouch(context.Background(), ch); err == nil {
					ok.Add(1)
				} else {
					refused.Add(1)
				}
				lastEnd.Store(time.Since(began).Milliseconds())
			}()
			time.Sleep(40 * time.Millisecond)
		}
	}()
	time.Sleep(50 * time.Millisecond)
	var through time.Duration
	for time.Since(began) < 20*time.Second {
		_, err := c.Admin(context.Background(), revokeCall(bobBody), nil)
		if err == nil {
			through = time.Since(began)
			break
		}
		if !errors.Is(err, ErrTouchWaiting) && !errors.Is(err, ErrTouchBusy) {
			t.Fatalf("the admin command: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	<-spawned
	wg.Wait()
	if through == 0 || through.Milliseconds() < lastEnd.Load()-100 || refused.Load() != 0 || ok.Load() != logins {
		t.Errorf("the admin command went through at %v, the last login ended at %d ms; %d logins went through, %d were refused",
			through, lastEnd.Load(), ok.Load(), refused.Load())
	}
}

// A login that waits for its turn until the call to the agent gives up is told
// that the agent is busy, not that there is no agent.
func TestALoginThatWaitsTooLongIsToldTheAgentIsBusy(t *testing.T) {
	r := newRealRigWith(t, realOpts{mfa: true, admin: true})
	c := socketFor(t, r.a)
	ch1, _ := mfaChallenge(t, r)
	ch2, _ := mfaChallenge(t, r)
	inSign, release := make(chan struct{}), make(chan struct{})
	var n atomic.Int32
	r.touch.OnSign(func() error {
		if n.Add(1) == 1 {
			close(inSign)
			<-release
		}
		return nil
	})
	first := make(chan error, 1)
	go func() { first <- c.ProveTouch(context.Background(), ch1) }()
	<-inSign
	c.http.Timeout = 300 * time.Millisecond
	err := c.ProveTouch(context.Background(), ch2)
	close(release)
	<-first
	if !errors.Is(err, ErrTouchBusy) || errors.Is(err, ErrNoAgent) {
		t.Fatalf("the waiting login: %v", err)
	}
}
