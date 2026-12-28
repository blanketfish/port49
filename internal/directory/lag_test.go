package directory

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// lagRig is servers of one site whose directory takes a new password at some of them and not yet at the others. The pool is the
// broker's, with the old password; the new one is offered.
type lagRig struct {
	t      *testing.T
	p      *Pool
	clk    *fakeClock
	srv    []Server
	a      *account
	old    string
	next   string
	mu     sync.Mutex
	takes  []map[string]bool // per server: which passwords it takes
	down   []bool
	refuse []int // refused binds per server
	conns  [][]*fakeConn
	dial   func(pass string) Dialer
}

func newLagRig(t *testing.T, mech BindMechanism, n int) *lagRig {
	t.Helper()
	a, pw := newAccount(t)
	r := &lagRig{t: t, a: a, old: a.right, next: pw(), clk: newClock(), takes: make([]map[string]bool, n), down: make([]bool, n),
		refuse: make([]int, n), conns: make([][]*fakeConn, n)}
	for i := range n {
		r.srv = append(r.srv, Server{URI: fmt.Sprintf("ldaps://dc-%02d", i+1), Priority: 100 - i, Site: "us-west"})
		r.takes[i] = map[string]bool{r.old: true}
	}
	r.dial = func(pass string) Dialer {
		return func(_ context.Context, s Server) (Client, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			i := -1
			for j := range r.srv {
				if r.srv[j].URI == s.URI {
					i = j
				}
			}
			if r.down[i] {
				return nil, ldap.NewError(ldap.ErrorNetwork, errors.New("down"))
			}
			if !r.takes[i][pass] {
				r.refuse[i]++
				return nil, ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
			}
			c := &fakeConn{d: a.dir, closed: make(chan struct{})}
			r.conns[i] = append(r.conns[i], c)
			return c, nil
		}
	}
	cfg := poolCfg("us-west", r.srv...)
	cfg.Bind.Mechanism = mech
	r.p = NewPool(cfg, r.dial(r.old), noCheck, r.clk.Now, testMetrics(), (&lines{}).say)
	return r
}

func (r *lagRig) query() error {
	_, err := r.p.Do(context.Background(), searchFor("(objectClass=*)"))
	return err
}

func (r *lagRig) take(i int, pass string) { r.mu.Lock(); r.takes[i][pass] = true; r.mu.Unlock() }
func (r *lagRig) refused() (n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.refuse {
		n += c
	}
	return n
}

// breakConns closes every connection to server i, as a restart of it does.
func (r *lagRig) breakConns(i int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns[i] {
		_ = c.Close()
	}
}

// The password is changed on the first server, which accepts the offer; the second has not got it, and its old connection serves
// the queries. None fails, and the old connection is not closed for a bind that is refused.
func TestALaggingReplicaKeepsServingOnItsOldConnection(t *testing.T) {
	for _, mech := range []BindMechanism{"simple", "external"} {
		r := newLagRig(t, mech, 2)
		r.mu.Lock()
		r.down[0] = true
		r.mu.Unlock()
		if err := r.query(); err != nil { // dc-01 is down, dc-02 is bound and selected
			t.Fatal(err)
		}
		r.mu.Lock()
		r.down[0] = false
		r.mu.Unlock()
		r.take(0, r.next)
		r.p.srv[0].faults = 0
		if err := r.p.Offer(context.Background(), r.dial(r.next)); err != nil {
			t.Fatal(mech, err)
		}
		failed := 0
		for range 90 {
			if r.query() != nil {
				failed++
			}
			r.clk.Add(time.Second)
		}
		if failed != 0 {
			t.Errorf("%s: %d of 90 queries failed though the second server's connection worked", mech, failed)
		}
	}
}

// The lagging server gets the new password late: its old connection is swapped once a bind with the new login has worked on it.
func TestAReplicaThatGetsThePasswordLateIsSwappedWhenABindWorks(t *testing.T) {
	r := newLagRig(t, "simple", 2)
	r.mu.Lock()
	r.down[0] = true
	r.mu.Unlock()
	_ = r.query()
	r.mu.Lock()
	r.down[0] = false
	r.mu.Unlock()
	r.take(0, r.next)
	r.p.srv[0].faults = 0
	if err := r.p.Offer(context.Background(), r.dial(r.next)); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		r.clk.Add(time.Minute)
		r.p.Check(context.Background()) // refused on dc-02: its old connection stays
		if err := r.query(); err != nil {
			t.Fatal(err)
		}
	}
	r.mu.Lock()
	old := r.conns[1][0]
	r.mu.Unlock()
	if old.isClosed() {
		t.Fatal("the old connection was closed before dc-02 took the new password")
	}
	r.take(1, r.next)
	for range 20 {
		r.clk.Add(time.Minute)
		r.p.Check(context.Background())
		if err := r.query(); err != nil {
			t.Fatal(err)
		}
	}
	if !old.isClosed() {
		t.Fatal("the old connection was never swapped once dc-02 took the new password")
	}
}

// Case 1: the lagging replica never gets the password, and its old connection breaks. Queries move to the server that takes the new
// login at once, with no hold-off that the lagging server caused.
func TestAQueryMovesToTheServerThatTakesTheLoginWhenTheOldConnectionBreaks(t *testing.T) {
	for _, mech := range []BindMechanism{"simple", "external"} {
		r := newLagRig(t, mech, 2)
		r.mu.Lock()
		r.down[0] = true
		r.mu.Unlock()
		_ = r.query()
		r.mu.Lock()
		r.down[0] = false
		r.mu.Unlock()
		r.take(0, r.next)
		r.p.srv[0].faults = 0
		if err := r.p.Offer(context.Background(), r.dial(r.next)); err != nil {
			t.Fatal(err)
		}
		r.breakConns(1)
		failed := 0
		for range 30 {
			if r.query() != nil {
				failed++
			}
			r.clk.Add(time.Second)
		}
		if failed > 1 || r.p.holding() {
			t.Errorf("%s: %d of 30 queries failed, hold-off running: %v", mech, failed, r.p.holding())
		}
	}
}

// Case 2: the health check binds on the lagging server before any query does. Its refusal holds off that server only.
func TestTheHealthCheckOnALaggingServerStartsNoHoldoffForTheOthers(t *testing.T) {
	r := newLagRig(t, "simple", 2)
	r.mu.Lock()
	r.down[0] = true
	r.mu.Unlock()
	_ = r.query()
	r.mu.Lock()
	r.down[0] = false
	r.mu.Unlock()
	r.take(0, r.next)
	r.p.srv[0].faults = 0
	if err := r.p.Offer(context.Background(), r.dial(r.next)); err != nil {
		t.Fatal(err)
	}
	r.p.Check(context.Background())
	if r.p.holding() {
		t.Fatal("a refusal on a lagging server holds off every server")
	}
	r.breakConns(1)
	for range 5 {
		if err := r.query(); err != nil {
			t.Fatal(err)
		}
	}
}

// With no server having accepted the login, today's hold-off for all stays: a wrong password locks no account.
func TestALoginThatNoServerAcceptedHoldsOffEveryServer(t *testing.T) {
	r := newLagRig(t, "simple", 3)
	r.p.dial = r.dial("wrong")
	_ = r.query()
	if !r.p.holding() {
		t.Fatal("no hold-off for a login that no server accepts")
	}
}

// The way back: the accepting servers later refuse the login too (the password changed again). The login counts as accepted by none,
// and the hold-off for all returns.
func TestAServerThatStopsAcceptingTheLoginBringsBackTheHoldoff(t *testing.T) {
	r := newLagRig(t, "simple", 2)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	if !r.p.accepted[r.p.srv[0]] && !r.p.accepted[r.p.srv[1]] {
		t.Fatal("no server is marked as having accepted the login")
	}
	r.mu.Lock()
	r.takes[0], r.takes[1] = map[string]bool{"another": true}, map[string]bool{"another": true}
	r.mu.Unlock()
	r.breakConns(0)
	r.breakConns(1)
	for range 4 {
		_ = r.query()
	}
	if !r.p.holding() {
		t.Fatal("every server refuses the login, and no hold-off runs")
	}
}

// Refused binds in an hour with one and with three lagging servers, queries every 10 seconds and the health check every 30. The
// number is the limit for one account, whatever the number of lagging servers.
func TestTheBindsALaggingServerRefusesInAnHourStayWithinOneBackoff(t *testing.T) {
	for _, lagging := range []int{1, 3} {
		r := newLagRig(t, "simple", 1+lagging)
		r.mu.Lock()
		r.down[0] = true
		r.mu.Unlock()
		_ = r.query()
		r.mu.Lock()
		r.down[0] = false
		r.mu.Unlock()
		r.take(0, r.next)
		r.p.srv[0].faults = 0
		if err := r.p.Offer(context.Background(), r.dial(r.next)); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= lagging; i++ {
			r.breakConns(i) // the old connections of the lagging servers are gone: every bind there is with the new login
		}
		start := r.refused()
		for s := 0; s < 3600; s += 10 {
			r.clk.Add(10 * time.Second)
			_ = r.query()
			if s%30 == 0 {
				r.p.Check(context.Background())
			}
		}
		got := r.refused() - start
		t.Logf("%d lagging server(s): %d refused binds in an hour", lagging, got)
		if got > maxLagRefusals {
			t.Errorf("%d lagging servers: %d refused binds in an hour, the limit is %d", lagging, got, maxLagRefusals)
		}
	}
}

// maxLagRefusals is what the code before this change made for one lagging server in an hour (7: at 0, 1, 3, 7, 15, 30 and 45 minutes),
// measured with this test. The same code made 21 for three lagging servers.
const maxLagRefusals = 7

// The directory's password changes on every server while the file still has the old one: every server had accepted the login, and
// all refuse it now. The refused binds of the account are as many as before this change: 1 in the first 30 seconds, and the same
// in 30 minutes and in an hour as the code before the change made (measured with this test on it).
func TestEveryServerThatStopsAcceptingCostsTheAccountWhatItDidBefore(t *testing.T) {
	type limit struct{ first, hour int }
	want := map[int]limit{1: {1, 7}, 2: {1, 8}, 3: {1, 9}, 5: {1, 11}}
	for _, n := range []int{1, 2, 3, 5} {
		var srv []Server
		for i := range n {
			srv = append(srv, Server{URI: fmt.Sprintf("ldaps://dc-%02d", i+1), Priority: 100 - i, Site: "us-west"})
		}
		good, clk := true, newClock()
		var at []time.Time
		var mu sync.Mutex
		dial := func(_ context.Context, s Server) (Client, error) {
			mu.Lock()
			defer mu.Unlock()
			if !good {
				at = append(at, clk.Now())
				return nil, ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
			}
			return &fakeConn{d: newFakeDir(), closed: make(chan struct{})}, nil
		}
		p := NewPool(poolCfg("us-west", srv...), dial, noCheck, clk.Now, testMetrics(), (&lines{}).say)
		round := func(sec int) {
			for s := 0; s < sec; s += 10 {
				clk.Add(10 * time.Second)
				_, _ = p.Do(context.Background(), searchFor("(objectClass=*)"))
				if s%30 == 0 {
					p.Check(context.Background())
				}
			}
		}
		round(300)
		mu.Lock()
		good = false
		start := clk.Now()
		mu.Unlock()
		// The bound connections go with the change: the next queries bind again.
		for _, c := range p.srv {
			if c.conn != nil {
				_ = c.conn.Close()
			}
		}
		round(3600)
		first, hour := 0, len(at)
		for _, x := range at {
			if x.Sub(start) <= 30*time.Second {
				first++
			}
		}
		t.Logf("%d servers: %d refused binds in the first 30 s, %d in an hour", n, first, hour)
		if first > want[n].first || hour > want[n].hour {
			t.Errorf("%d servers: %d refused binds in the first 30 s (limit %d), %d in an hour (limit %d)", n, first, want[n].first, hour,
				want[n].hour)
		}
	}
}
