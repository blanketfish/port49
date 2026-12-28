package directory

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/daemon/metrics"
)

func testMetrics() *metrics.Metrics { return metrics.New(prometheus.NewRegistry()) }

// A server that accepts the connection and says nothing, whose dial ignores its context: Offer still returns at the health
// check's timeout, with no verdict, and what the dial returns later is closed.
func TestASilentServerHoldsAnOfferNoLongerThanTheHealthTimeout(t *testing.T) {
	r, _, _ := newOfferRig(t)
	r.p.cfg.HealthTimeout = 200 * time.Millisecond
	release := make(chan struct{})
	var late atomic.Pointer[fakeConn]
	dial := func(_ context.Context, _ Server) (Client, error) {
		<-release // the library's handshake: no context reaches it
		c := &fakeConn{d: r.a.dir, closed: make(chan struct{})}
		late.Store(c)
		return c, nil
	}
	start := time.Now()
	err := r.p.Offer(context.Background(), dial)
	if err == nil || errors.Is(err, ErrLoginRefused) || time.Since(start) > 2*time.Second {
		t.Fatalf("after %v: %v", time.Since(start), err)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c := late.Load(); c != nil && c.isClosed() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the connection that came back late was left open")
}

// An accepted offer closes the connection it made.
func TestAnAcceptedOfferLeavesNoConnectionOpen(t *testing.T) {
	r, pw, _ := newOfferRig(t)
	next := pw()
	r.a.set(next)
	if err := r.p.Offer(context.Background(), r.a.dialer("new", next)); err != nil {
		t.Fatal(err)
	}
	r.a.mu.Lock()
	defer r.a.mu.Unlock()
	if len(r.a.conns) != 1 || !r.a.conns[0].isClosed() {
		t.Fatalf("%d connections, the offer's not closed", len(r.a.conns))
	}
}

// A bind with the old password that is under way when the new one is accepted ends after it: no hold-off, no failed sign-in.
func TestAnOldBindUnderWayWhenTheNewOneIsAcceptedStartsNoHoldoff(t *testing.T) {
	r, pw, old := newOfferRig(t)
	started, release := make(chan struct{}), make(chan struct{})
	slow := r.a.dialer("old", old)
	r.p.dial = func(ctx context.Context, s Server) (Client, error) { close(started); <-release; return slow(ctx, s) }
	next := pw()
	r.a.set(next)
	done := make(chan error)
	go func() { done <- r.query() }()
	<-started
	if err := r.p.Offer(context.Background(), r.a.dialer("new", next)); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	if r.p.holding() || r.up() != 1 {
		t.Fatalf("the late refusal of the old password counted: holding %v, server_up %v", r.p.holding(), r.up())
	}
	if err := r.reconnect(); err != nil {
		t.Fatalf("a sign-in fails after the new password was accepted: %v", err)
	}
}

// An offer that is accepted late does not replace a newer login.
func TestALateOlderOfferChangesNoLogin(t *testing.T) {
	r, pw, _ := newOfferRig(t)
	older, newer := pw(), pw()
	r.a.set(older)
	slow := make(chan struct{})
	olderDial := r.a.dialer("older", older)
	gated := func(ctx context.Context, s Server) (Client, error) {
		<-slow
		return olderDial(ctx, s)
	}
	errc := make(chan error, 1)
	go func() { errc <- r.p.Offer(context.Background(), gated) }()
	time.Sleep(50 * time.Millisecond)
	r.a.set(newer) // the directory moved on, and the file with it
	if err := r.p.Offer(context.Background(), r.a.dialer("newer", newer)); err != nil {
		t.Fatal(err)
	}
	close(slow)
	if err := <-errc; !errors.Is(err, ErrOfferSuperseded) {
		t.Fatalf("the older offer took over: %v", err)
	}
	if err := r.reconnect(); err != nil {
		t.Fatalf("the login in use is not the newer one: %v", err)
	}
}

func TestWithdrawForgetsARefusedOfferBothCases(t *testing.T) {
	// 1. The withdrawn password is not tried in the old one's place.
	r, pw, _ := newOfferRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	wrong := pw()
	if err := r.p.Offer(context.Background(), r.a.dialer("withdrawn", wrong)); !errors.Is(err, ErrLoginRefused) {
		t.Fatal(err)
	}
	r.p.Withdraw()
	if r.p.Offered() {
		t.Fatal("still offered after Withdraw")
	}
	r.a.set(pw()) // the directory refuses the old one
	_ = r.reconnect()
	for range 6 {
		r.clk.Add(16 * time.Minute)
		_ = r.reconnect()
	}
	if got := r.a.by("withdrawn"); got != 1 {
		t.Fatalf("the withdrawn password was sent %d times, want only the one that found it refused", got)
	}
	// 2. The directory accepting it later does not make it the login.
	r2, pw2, _ := newOfferRig(t)
	if err := r2.query(); err != nil {
		t.Fatal(err)
	}
	w2 := pw2()
	if err := r2.p.Offer(context.Background(), r2.a.dialer("withdrawn", w2)); !errors.Is(err, ErrLoginRefused) {
		t.Fatal(err)
	}
	r2.p.Withdraw()
	r2.a.set(w2)
	_ = r2.reconnect()
	r2.clk.Add(2 * time.Minute)
	_ = r2.reconnect()
	if r2.a.by("withdrawn") != 1 {
		t.Fatalf("the withdrawn password was used: %d binds", r2.a.by("withdrawn"))
	}
}

// Every result code the server sent is a verdict, except busy and unavailable; a network error is no answer. Each verdict is counted.
func TestEveryAnswerOfTheServerIsAVerdictButBusyAndUnavailable(t *testing.T) {
	verdict := []uint16{ldap.LDAPResultInvalidCredentials, ldap.LDAPResultConstraintViolation, ldap.LDAPResultUnwillingToPerform,
		ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultNoSuchObject, ldap.LDAPResultInappropriateAuthentication}
	for _, code := range verdict {
		r, _, _ := newOfferRig(t)
		err := r.p.Offer(context.Background(), func(context.Context, Server) (Client, error) {
			return nil, ldap.NewError(code, errors.New("refused"))
		})
		if !errors.Is(err, ErrLoginRefused) {
			t.Errorf("result %d: %v", code, err)
		}
		if got := testutil.ToFloat64(r.m.DirectoryQueries.WithLabelValues(r.srv.Label(), "refused")); got != 1 {
			t.Errorf("result %d: %v refused offers counted", code, got)
		}
	}
	for _, code := range []uint16{ldap.LDAPResultBusy, ldap.LDAPResultUnavailable, ldap.ErrorNetwork} {
		r, _, _ := newOfferRig(t)
		err := r.p.Offer(context.Background(), func(context.Context, Server) (Client, error) {
			return nil, ldap.NewError(code, errors.New("no"))
		})
		if err == nil || errors.Is(err, ErrLoginRefused) || r.p.Offered() {
			t.Errorf("result %d is a verdict: %v", code, err)
		}
	}
}

// The connection bound with the old login is closed once its queries are done, and not before.
func TestTheConnectionOfTheOldLoginIsClosedWhenItsQueriesAreDone(t *testing.T) {
	r, pw, _ := newOfferRig(t)
	holding, release := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = r.p.Do(context.Background(), func(Searcher) error { close(holding); <-release; return nil })
	}()
	<-holding
	next := pw()
	r.a.set(next)
	if err := r.p.Offer(context.Background(), r.a.dialer("new", next)); err != nil {
		t.Fatal(err)
	}
	if err := r.query(); err != nil { // another query: the old connection is still held
		t.Fatal(err)
	}
	r.a.mu.Lock()
	first := r.a.conns[0]
	r.a.mu.Unlock()
	if first.isClosed() {
		t.Fatal("the connection was closed under a query")
	}
	close(release)
	<-done
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	if !first.isClosed() {
		t.Fatal("the connection bound with the old login is still used")
	}
	if r.a.by("new") < 2 {
		t.Fatalf("no bind with the new login: %d", r.a.by("new"))
	}
}

// What the old login holds is freed once its last bind has ended; what a withdrawn offer holds is freed at the withdrawal.
func TestWhatALoginHoldsIsFreedWhenNothingBindsWithIt(t *testing.T) {
	r, pw, old := newOfferRig(t)
	var freedOld, freedNew, freedOffered atomic.Int32
	r.p.retire = func() { freedOld.Add(1) }
	started, release := make(chan struct{}), make(chan struct{})
	slow := r.a.dialer("old", old)
	r.p.dial = func(ctx context.Context, s Server) (Client, error) { close(started); <-release; return slow(ctx, s) }
	next := pw()
	r.a.set(next)
	done := make(chan struct{})
	go func() { defer close(done); _ = r.query() }()
	<-started
	if err := r.p.OfferWith(context.Background(), r.a.dialer("new", next), func() { freedNew.Add(1) }); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if freedOld.Load() != 0 {
		t.Fatal("the old login was freed under a bind that uses it")
	}
	close(release)
	<-done
	waitFor(t, func() bool { return freedOld.Load() == 1 }, "the old login freed")
	if freedNew.Load() != 0 {
		t.Fatal("the login in use was freed")
	}
	// A refused offer, then withdrawn.
	if err := r.p.OfferWith(context.Background(), r.a.dialer("off", pw()), func() { freedOffered.Add(1) }); !errors.Is(err, ErrLoginRefused) {
		t.Fatal(err)
	}
	if freedOffered.Load() != 0 {
		t.Fatal("a kept offer was freed")
	}
	r.p.Withdraw()
	waitFor(t, func() bool { return freedOffered.Load() == 1 }, "the withdrawn offer freed")
	_ = runtime.NumGoroutine
}

func waitFor(t *testing.T, ok func() bool, what string) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("%s: not within 2s", what)
}

// Under external one refusing server holds off only itself, and a refused changed login is tried in the old one's place on that
// server at the end of its own backoff, though no pool-wide hold-off runs.
func TestARefusedLoginIsTriedInPlaceOnAServerThatAloneRefuses(t *testing.T) {
	a, pw := newAccount(t)
	first := a.right
	next := pw()
	var mu sync.Mutex
	right1 := first // west1's account; west2 accepts anything
	binds := map[string]int{}
	dialer := func(name, pass string) Dialer {
		return func(_ context.Context, s Server) (Client, error) {
			mu.Lock()
			defer mu.Unlock()
			if s.URI == west1.URI {
				binds[name]++
				if pass != right1 {
					return nil, ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
				}
			}
			c := &fakeConn{d: a.dir, closed: make(chan struct{})}
			a.mu.Lock()
			a.conns = append(a.conns, c)
			a.mu.Unlock()
			return c, nil
		}
	}
	cfg := poolCfg("us-west", west1, west2)
	cfg.Bind.Mechanism = "external"
	clk := newClock()
	p := NewPool(cfg, dialer("old", first), noCheck, clk.Now, testMetrics(), (&lines{}).say)
	query := func() error { _, err := p.Do(context.Background(), searchFor("(objectClass=*)")); return err }
	if err := query(); err != nil {
		t.Fatal(err)
	}
	if err := p.Offer(context.Background(), dialer("new", next)); !errors.Is(err, ErrLoginRefused) { // west1 still has the old password
		t.Fatalf("%v", err)
	}
	mu.Lock()
	right1 = next
	mu.Unlock()
	a.dropConns()
	_ = query()
	_ = query()
	clk.Add(2 * time.Minute)
	for range 4 {
		p.Check(context.Background()) // the health check binds the refuser again, at the end of its own backoff
		clk.Add(2 * time.Minute)
	}
	mu.Lock()
	defer mu.Unlock()
	if p.Offered() || binds["new"] < 2 {
		t.Fatalf("the new login was never tried in place on the refusing server: offered %v, binds with it %d", p.Offered(), binds["new"])
	}
}
