package broker

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/store/guard"
)

func (f *fixture) enrollTry(t *testing.T, pw string) int {
	t.Helper()
	return f.signIn(t, api.SignInRequest{Name: "alice", Password: pw, CSR: csrOf(t, newECKey(t))}).Code
}

// Four wrong passwords, then the right one: the enrollment must be confirmable.
func TestEnrollingAfterFourWrongTriesWorks(t *testing.T) {
	f, _ := newSignInFixture(t)
	f.b.PasswordSignIn.OpenUntil = f.now.Add(48 * time.Hour)
	for range 4 {
		f.enrollTry(t, "bad")
	}
	for round, wait := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, time.Hour} {
		e, secret := enrollAlice(t, f)
		w := f.confirm(t, api.ConfirmRequest{Handle: e.Handle, Code: codeAt(t, secret, f.now), CSR: csrOf(t, newECKey(t))})
		if w.Code == 200 {
			return
		}
		t.Errorf("round %d: right password 202, right first code %d Retry-After %s", round+1, w.Code, w.Header().Get("Retry-After"))
		f.advance(wait)
	}
}

func TestEnrollingAtLimitOneWorks(t *testing.T) {
	f, _ := newSignInFixture(t)
	f.b.PasswordSignIn.OpenUntil = f.now.Add(48 * time.Hour)
	f.b.PasswordSignIn.FailuresPerPrincipal = 1
	e, secret := enrollAlice(t, f)
	if w := f.confirm(t, api.ConfirmRequest{Handle: e.Handle, Code: codeAt(t, secret, f.now), CSR: csrOf(t, newECKey(t))}); w.Code != 200 {
		t.Errorf("first ever enrollment: %d", w.Code)
	}
}

// Told "enrollment is closed" five times, then an operator resets them.
func TestAResetLetsAWaitingPersonIn(t *testing.T) {
	f, _ := newSignInFixture(t)
	for range 5 {
		f.enrollTry(t, "right")
	}
	if _, err := f.b.ResetSecondFactor(context.Background(), alicePrincipal, false, "op"); err != nil {
		t.Fatal(err)
	}
	if c := f.enrollTry(t, "right"); c != 202 {
		t.Errorf("after the operator's reset: %d", c)
	}
}

type hangDir struct {
	*fakeDir
	hang bool
}

func (h *hangDir) CheckPassword(ctx context.Context, s directory.Server, dn, pw string) error {
	if h.hang {
		<-ctx.Done()
		return fmt.Errorf("%w: %v", directory.ErrUnavailable, ctx.Err())
	}
	return h.fakeDir.CheckPassword(ctx, s, dn, pw)
}

// A directory that hangs (a blackholed DC), store behind the guard as in production.
func TestAHangingDirectoryGivesTheTryBack(t *testing.T) {
	defer func(d time.Duration) { holdTimeout = d }(holdTimeout)
	f, dir := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	f.b.Store = guard.Wrap(f.b.Store, guard.Config{Proc: "p", Component: "broker", CallTimeout: time.Second, BulkTimeout: time.Second,
		MaxInFlight: map[guard.Pool]int{guard.Token: 8, guard.Context: 8, guard.Bulk: 8}, Failures: 50, OpenFor: time.Second, Now: time.Now})
	h := &hangDir{dir, true}
	f.b.SignInDirectory = h
	holdTimeout = 150 * time.Millisecond
	for i := range 5 {
		c, _, _ := f.try(t, secret, "right")
		if c != 503 {
			t.Errorf("outage try %d: %d", i+1, c)
		}
		f.advance(31 * time.Second)
	}
	h.hang = false
	holdTimeout = 10 * time.Second
	if c, r, _ := f.try(t, secret, "right"); c != 200 {
		t.Errorf("after the outage: %d, Retry-After %s", c, r)
	}
	if strings.Contains(f.logs(), "could not be taken back") {
		t.Log("the broker logged that a try could not be taken back")
	}
}

// A request that arrived a moment before the 8th try was counted.
func TestWaitWordsNeverRoundAnHourUp(t *testing.T) {
	if got := WaitWords(time.Hour + 10*time.Millisecond); got != "1 hour" {
		t.Errorf("an hour and 10 ms: %q", got)
	}
}

// reset-second-factor --all leaves wrong-try counts alone: only a person's own reset, like an unlock, clears one.
func TestResetAllLeavesTheWaitsAlone(t *testing.T) {
	f, _ := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for range 5 {
		f.try(t, secret, "wrong")
	}
	if _, err := f.b.ResetSecondFactor(context.Background(), "", true, "op"); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := f.try(t, secret, "wrong"); code != 429 {
		t.Fatalf("a wait ended by reset --all: %d", code)
	}
}

// A person who lost their phone, and tried wrong codes until port49 made them wait: the operator's reset
// ends the wait, and their next sign-in enrolls.
func TestAResetEndsTheWaitOfAPersonWhoLostTheirPhone(t *testing.T) {
	f, _ := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for range 5 {
		f.try(t, secret, "wrong")
	}
	if code, _, _ := f.try(t, secret, "wrong"); code != 429 {
		t.Fatalf("not waiting: %d", code)
	}
	if _, err := f.b.ResetSecondFactor(context.Background(), alicePrincipal, false, "op"); err != nil {
		t.Fatal(err)
	}
	if c := f.enrollTry(t, "right"); c != 202 {
		t.Fatalf("after the operator's reset: %d", c)
	}
}

// Only clearing this region's old count failed after the reset moved the key: the count is restarted, and the
// operator is not told to run an unlock.
func TestAResetWhoseClearFailedDoesNotSendTheOperatorToUnlock(t *testing.T) {
	f, _ := newSignInFixture(t)
	f.b.Store = failingClears{f.b.Store}
	text, err := f.b.ResetSecondFactor(context.Background(), alicePrincipal, false, "op")
	if err != nil || strings.Contains(text, "unlock") || !strings.Contains(text, "starts again") {
		t.Fatalf("%q %v", text, err)
	}
}
