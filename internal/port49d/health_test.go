package port49d

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/store"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
	"github.com/blanketfish/port49/internal/store/guard"
	"github.com/blanketfish/port49/internal/store/memory"
)

// scripted is a check that answers from a script, one entry per call,
// the last entry repeated.
type scripted struct {
	mu    sync.Mutex
	steps []error
	calls int
}

func (s *scripted) check(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := min(s.calls, len(s.steps)-1)
	s.calls++
	return s.steps[i]
}

func testHealth(check func(context.Context) error) *health {
	h := &health{every: 5 * time.Millisecond, timeout: 50 * time.Millisecond, closeAfter: 3, openAfter: 2,
		check: check, m: metrics.New(prometheus.NewRegistry()), state: &healthState{}, out: io.Discard}
	h.state.bind(h.m)
	return h
}

var errCheck = errors.New("no answer")

// close_after failures in a row are a store gone, told once; a pass
// between them starts the count again (Ruling 1; Review Focus 2).
func TestWatchNeedsTheFailuresInARow(t *testing.T) {
	s := &scripted{steps: []error{errCheck, errCheck, nil, errCheck, errCheck, errCheck, nil}}
	h := testHealth(s.check)
	var told atomic.Int32
	var why error
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h.watch(ctx, func(e error) { told.Add(1); why = e })
	if told.Load() != 1 {
		t.Fatalf("told %d times", told.Load())
	}
	var g *storeGone
	if !errors.As(why, &g) || s.calls != 6 {
		t.Fatalf("gone %v after %d checks, want a storeGone after the sixth", why, s.calls)
	}
	if got := testutil.ToFloat64(h.m.StoreHealthChecks.WithLabelValues("fail")); got != 5 {
		t.Fatalf("failed checks counted %v, want 5", got)
	}
	// The close leaves the gauge at close_after, not 0: the process keeps it.
	if got := testutil.ToFloat64(h.m.StoreHealthFailures); got != 3 {
		t.Fatalf("port49_store_health_failures after the close = %v, want 3", got)
	}
}

// The failure count is the process's, not the run's: a run after a store gone
// builds a new registry, whose gauge reads what the last run left, and the
// passes hold it at close_after until the listeners open (plan 7f, I-1; the
// shape of TestARaisedAlarmIsGaugedWhileTheStoreIsAway). Without this the
// "above 0 for three intervals" alert resolves at the close, with the store
// still down.
func TestTheFailureCountSurvivesTheRunsRegistry(t *testing.T) {
	st := &healthState{}
	first := metrics.New(prometheus.NewRegistry())
	st.bind(first)
	st.set(3) // the watch's close_after-th failure
	next := metrics.New(prometheus.NewRegistry())
	st.bind(next)
	if got := testutil.ToFloat64(next.StoreHealthFailures); got != 3 {
		t.Fatalf("the next run's gauge reads %v, want 3 (the count the last run left)", got)
	}
	st.atLeast(2) // never lowers
	if st.count() != 3 {
		t.Fatalf("atLeast lowered the count to %d", st.count())
	}
	// passes: the gauge reads at least close_after through failures and a pass
	// between them, and 0 only once the listeners may open.
	s := &scripted{steps: []error{errCheck, nil, errCheck, nil, nil}}
	h := &health{every: 5 * time.Millisecond, timeout: 50 * time.Millisecond, closeAfter: 3, openAfter: 2,
		check: s.check, m: next, state: st, out: io.Discard}
	// Sampled inside the check: the only points where the gauge is defined
	// while the listeners are closed. A free-running poll can read the 0
	// that passes sets on its way out, before it returns.
	lowest := 1 << 30
	h.check = func(ctx context.Context) error {
		lowest = min(lowest, int(testutil.ToFloat64(next.StoreHealthFailures)))
		return s.check(ctx)
	}
	if err := h.passes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if lowest < 3 {
		t.Fatalf("the gauge read %d while the listeners were still closed, under close_after 3", lowest)
	}
	if got := testutil.ToFloat64(next.StoreHealthFailures); got != 0 {
		t.Fatalf("after open_after passes the gauge reads %v, want 0", got)
	}
}

// passes returns once open_after checks pass in a row; a failure starts
// the count again (Review Focus 2).
func TestPassesNeedsThePassesInARow(t *testing.T) {
	s := &scripted{steps: []error{nil, errCheck, nil, errCheck, nil, nil}}
	h := testHealth(s.check)
	if err := h.passes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.calls != 6 {
		t.Fatalf("passes returned after %d checks, want 6", s.calls)
	}
}

// A check that the run's end cut short is not a failed check: the metric
// counts the store's answers, not a shutdown.
func TestACheckCutShortByTheRunEndingIsNotCounted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h := testHealth(func(c context.Context) error { cancel(); <-c.Done(); return c.Err() })
	if err := h.once(ctx); err == nil {
		t.Fatal("a cut-short check passed")
	}
	if got := testutil.ToFloat64(h.m.StoreHealthChecks.WithLabelValues("fail")); got != 0 {
		t.Fatalf("a check cut short by the run ending counted as failed: %v", got)
	}
}

// A check that never returns is a failure at the timeout, not a hang
// of the watch.
func TestAHungCheckFailsAtItsTimeout(t *testing.T) {
	h := testHealth(func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	start := time.Now()
	gone := make(chan struct{})
	go h.watch(context.Background(), func(error) { close(gone) })
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Fatal("a hung check never went dark")
	}
	if d := time.Since(start); d < 3*h.timeout {
		t.Fatalf("dark after %v, under three timeouts", d)
	}
}

// passes ends with ctx (Review Focus 5's unit).
func TestPassesEndsWithItsContext(t *testing.T) {
	h := testHealth(func(context.Context) error { return errCheck })
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	if err := h.passes(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

// Either connection failing fails the check (Review Focus 1).
func TestACheckFailsWhenEitherPoolFails(t *testing.T) {
	for _, c := range []struct {
		name     string
		ctx, tok error
	}{{"the context pool", errCheck, nil}, {"the token pool", nil, errCheck}} {
		check := storeCheck(pinger{c.ctx}, tokPinger{c.tok})
		if err := check(context.Background()); err == nil {
			t.Errorf("%s failing passed the check", c.name)
		}
	}
	if err := storeCheck(pinger{}, tokPinger{})(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// pinger and tokPinger are structs: Go allows no methods on a named
// interface type such as `type pinger error`.
type pinger struct{ err error }

func (p pinger) Ping(context.Context) error { return p.err }

type tokPinger struct{ err error }

func (p tokPinger) PingToken(context.Context) error { return p.err }

// A killed etcd leader does not fail close_after checks in a row at the
// default interval (Ruling 3, the default's tested reason): an election
// must not close the listeners. If this fails, the run it found goes to
// the owner with OR-1; the default is not raised quietly.
func TestAKilledLeaderDoesNotFailFiveChecksInARow(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the default interval for 15s")
	}
	c := etcdtest.StartCluster(t)
	d, err := etcdstore.Open(etcdstore.Config{Endpoints: c.Endpoints})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	check := storeCheck(d, d)
	for i := 0; i < 3; i++ { // both connections up before the kill
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := check(ctx); err != nil {
			t.Fatalf("before the kill: %v", err)
		}
		cancel()
	}
	c.Kill(c.Leader(t))
	run, worst, failed, total := 0, 0, 0, 0
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(time.Second) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		err := check(ctx)
		cancel()
		total++
		if err != nil {
			run++
			failed++
		} else {
			run = 0
		}
		worst = max(worst, run)
	}
	t.Logf("after the leader was killed: %d of %d checks failed, the longest run %d", failed, total, worst)
	if worst >= 5 {
		t.Fatalf("%d failed checks in a row after a leader was killed: the default close_after (5) would close the "+
			"listeners on an election; report to the owner (OR-1), do not raise the default", worst)
	}
}

// A hung minority member, with quorum healthy, does not fail close_after
// checks in a row either (Ruling 3, the default's second tested reason; the
// commoner bad day than a crashed leader): one member wedged, defragmenting
// or partitioned with its TCP connection alive. clientv3 balances reads
// round-robin and each check reads on two clients, so many checks land a read
// on that member; every replica sees the same member, so a long run would take
// the whole fleet dark while etcd has quorum. A proxy in front of one
// member's client endpoint holds its bytes. The test measures: a run of 5 or
// more is the finding (report it to the owner with OR-1, do not raise the default
// and do not rerun it into passing).
func TestAHungMinorityMemberDoesNotFailFiveChecksInARow(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the default interval for 20s")
	}
	c := etcdtest.StartCluster(t)
	p := etcdtest.NewProxy(t, strings.TrimPrefix(c.Endpoints[0], "http://"))
	d, err := etcdstore.Open(etcdstore.Config{Endpoints: []string{"http://" + p.Addr(), c.Endpoints[1], c.Endpoints[2]}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	check := storeCheck(d, d)
	for i := 0; i < 3; i++ { // both connections up before the hang
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := check(ctx); err != nil {
			t.Fatalf("before the hang: %v", err)
		}
		cancel()
	}
	p.Hang(true)
	run, worst, failed, total := 0, 0, 0, 0
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(time.Second) { // the default interval, and call_timeout
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		err := check(ctx)
		cancel()
		total++
		if err != nil {
			run++
			failed++
		} else {
			run = 0
		}
		worst = max(worst, run)
	}
	t.Logf("with one member hung: %d of %d checks failed, the longest run %d", failed, total, worst)
	if worst >= 5 {
		t.Fatalf("%d failed checks in a row with one member hung and quorum healthy: the default close_after (5) "+
			"would take every replica dark with etcd up; report to the owner (OR-1), do not raise the default", worst)
	}
}

// watch calls passed after each passing check and not after a failing one
// (stores I2).
func TestWatchCallsPassedAfterEachPassingCheckOnly(t *testing.T) {
	s := &scripted{steps: []error{nil, errCheck, nil, errCheck, errCheck, errCheck}}
	h := testHealth(s.check)
	var passed atomic.Int32
	h.passed = func() { passed.Add(1) }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h.watch(ctx, func(error) {})
	if passed.Load() != 2 {
		t.Fatalf("passed called %d times for 2 passing checks", passed.Load())
	}
}

// With the real guard: an open token pool, then one passing check, then a
// Candidates call is not refused circuit_open.
func TestAPassingHealthCheckClosesTheGuardsOpenTokenPool(t *testing.T) {
	inner := memory.New(time.Now)
	var gd store.Store = guard.Wrap(&failingTokens{Store: inner}, guard.Config{Proc: "port49d", Component: "daemon",
		CallTimeout: time.Second, BulkTimeout: time.Second, Failures: 2, OpenFor: time.Hour, Now: time.Now})
	for i := 0; i < 2; i++ {
		gd.Candidates(context.Background(), store.TokenKey{})
	}
	if _, err := gd.Candidates(context.Background(), store.TokenKey{}); !strings.Contains(fmt.Sprint(err), "circuit is open") {
		t.Fatalf("the pool did not open: %v", err)
	}
	h := testHealth(func(context.Context) error { return nil })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	h.passed = func() { gd.(guard.Closer).CloseCircuits("a store health check passed"); cancel() }
	h.watch(ctx, func(error) {})
	if _, err := gd.Candidates(context.Background(), store.TokenKey{}); err != nil && strings.Contains(err.Error(), "circuit is open") {
		t.Fatalf("still refused after a passing check: %v", err)
	}
}

type failingTokens struct{ store.Store }

func (failingTokens) Candidates(context.Context, store.TokenKey) ([]store.Token, error) {
	return nil, store.ErrUnavailable
}
