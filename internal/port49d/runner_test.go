package port49d

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/session"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/memory"
)

// hangingContexts holds the first context read until released, and lands
// a context write only while its ctx lives, as etcd sends nothing on a
// cancelled call; landed counts the writes that landed.
type hangingContexts struct {
	store.Store
	once             sync.Once
	entered, release chan struct{}
	landed           atomic.Int32
	// first is the ctx the held read received: the pass's own.
	first context.Context
}

func (h *hangingContexts) GetContext(ctx context.Context, k store.ContextKey) (store.Context, error) {
	h.once.Do(func() { h.first = ctx; close(h.entered); <-h.release })
	return h.Store.GetContext(ctx, k)
}

func (h *hangingContexts) land(ctx context.Context, write func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := write()
	if err == nil {
		h.landed.Add(1)
	}
	return err
}

func (h *hangingContexts) SetContextPolicy(ctx context.Context, k store.ContextKey, rev uint64, p store.ContextPolicy) error {
	return h.land(ctx, func() error { return h.Store.SetContextPolicy(ctx, k, rev, p) })
}

func (h *hangingContexts) SetRevokedAt(ctx context.Context, k store.ContextKey, at time.Time) error {
	return h.land(ctx, func() error { return h.Store.SetRevokedAt(ctx, k, at) })
}

func (h *hangingContexts) DeleteContextIf(ctx context.Context, k store.ContextKey, rev uint64) error {
	return h.land(ctx, func() error { return h.Store.DeleteContextIf(ctx, k, rev) })
}

// A pass in flight when the hold is lost writes no context after it: its
// context half runs under the duties' context too, so the lost hold ends
// it before the write, and the replica's next pass is the token half
// (Ruling 6; Task 15 review I-1).
func TestALostHoldEndsTheRunnersPassBeforeItWrites(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	k := rig.aliceLoggedIn(t)
	rig.write(t, showOnly)
	hung := &hangingContexts{Store: rig.st, entered: make(chan struct{}), release: make(chan struct{})}
	rig.b.Store = hung
	r := &runner{brk: rig.b}
	rig.r.pass = r.pass
	dctx, lose := context.WithCancel(context.Background())
	r.duty.Store(&dctx)
	done := make(chan struct{})
	go func() { defer close(done); rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") }) }()
	select {
	case <-hung.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the runner's pass never read a context")
	}
	lose() // as run does on a lost hold: the duties stop, then duty is cleared
	r.duty.Store(nil)
	// The pass is tied to the duties by context.AfterFunc, which cancels in
	// a new goroutine: wait for it, as a write on a loaded machine would
	// otherwise reach land before the cancel does.
	select {
	case <-hung.first.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the pass's context was not cancelled by the lost hold")
	}
	close(hung.release)
	<-done
	if n := hung.landed.Load(); n != 0 {
		t.Fatalf("%d context write(s) landed after the hold was lost", n)
	}
	rig.now = rig.r.settle
	rig.with(func() { rig.r.refresh(context.Background()) })
	if c, err := rig.st.GetContext(context.Background(), k); err != nil || c.BlobHash != "sha256:before" {
		t.Fatalf("a replica whose hold was lost judged a context: %+v %v", c, err)
	}
}

// metaOf is a runner's meta/judged for these tests: Judged answers
// unavailable the first fail times; PutJudged records each bundle, and
// waits for hold while it is open.
type metaOf struct {
	inner  judgedStore
	fail   int
	reads  atomic.Int32
	hold   chan struct{}
	mu     sync.Mutex
	judged []string
}

func (m *metaOf) Judged(ctx context.Context) (etcdstore.JudgedRecord, bool, error) {
	if int(m.reads.Add(1)) <= m.fail {
		return etcdstore.JudgedRecord{}, false, store.ErrUnavailable
	}
	if m.inner == nil {
		return etcdstore.JudgedRecord{}, false, nil
	}
	return m.inner.Judged(ctx)
}

func (m *metaOf) PutJudgedSince(ctx context.Context, bundle string, raw []byte, rev uint64) (bool, error) {
	if m.hold != nil {
		select {
		case <-m.hold:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	m.mu.Lock()
	m.judged = append(m.judged, bundle)
	m.mu.Unlock()
	if m.inner == nil {
		return true, nil
	}
	return m.inner.PutJudgedSince(ctx, bundle, raw, rev)
}

func (m *metaOf) BundlesAt(ctx context.Context) ([]etcdstore.BundleRecord, uint64, error) {
	if m.inner == nil {
		return nil, 0, nil
	}
	return m.inner.BundlesAt(ctx)
}

func (m *metaOf) JudgeInDoubt(ctx context.Context, unless string) (string, bool, error) {
	if m.inner == nil {
		return "", false, nil
	}
	return m.inner.JudgeInDoubt(ctx, unless)
}

func (m *metaOf) RefreshOwed(ctx context.Context) (uint64, etcdstore.BundleRecord, bool, error) {
	if m.inner == nil {
		return 0, etcdstore.BundleRecord{}, false, nil
	}
	return m.inner.RefreshOwed(ctx)
}

func (m *metaOf) ClearRefreshOwed(ctx context.Context, rev uint64) error {
	if m.inner == nil {
		return nil
	}
	return m.inner.ClearRefreshOwed(ctx, rev)
}

func (m *metaOf) recorded() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.judged...)
}

// A settled pass never waits on the store: it hands the policy it settled
// on to the duties, which record it, so SIGHUP, the policy watch and the
// scheduled passes go on while meta/judged cannot be written; a later
// pass's policy replaces one not yet written, and the one written is the
// pass's, not whatever is in force when the write lands (Task 15 review
// M-5, M-6).
func TestASettledPassNeverWaitsOnTheStore(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	first := rig.b.Policy.Load()
	swapTo(t, rig, showOnly)
	second := rig.b.Policy.Load()
	meta := &metaOf{hold: make(chan struct{})}
	r := &runner{brk: rig.b, meta: meta, judge: make(chan *policy.Policy, 1)}
	r.settled(first) // not running: nothing to record
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.duty.Store(&ctx)
	settled := make(chan struct{})
	go func() { defer close(settled); r.settled(first); r.settled(second) }()
	select {
	case <-settled:
	case <-time.After(5 * time.Second):
		t.Fatal("a settled pass waited on the store")
	}
	rig.write(t, minimalPolicy)
	rig.pollTwice() // in force now: neither settled pass's
	done := make(chan struct{})
	go func() { defer close(done); rig.with(func() { r.judging(ctx) }) }()
	close(meta.hold)
	deadline := time.Now().Add(10 * time.Second)
	for len(meta.recorded()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if got := meta.recorded(); len(got) != 1 || got[0] != second.Bundle {
		t.Fatalf("recorded %q, want only the later settled pass's %q", got, second.Bundle)
	}
}

// A policy swapped in between the takeover's carry and the duties ran its
// first pass as the token half, so the duties owe a whole pass at once;
// none when the policy in force is the one carried (Task 15 review M-6).
func TestASwapDuringTheTakeoverIsOwedAPass(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	carried := rig.b.Policy.Load()
	r := &runner{brk: rig.b, rel: rig.r, judge: make(chan *policy.Policy, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if !r.begin(ctx, carried) {
		t.Fatal("begin stopped with ctx live")
	}
	select {
	case now := <-rig.r.owed:
		t.Fatalf("a pass owed (now %v) with the carried policy in force", now)
	default:
	}
	if !r.running() {
		t.Fatal("not running once begun")
	}
	// A pass settled while this replica did not run, or in an earlier run,
	// is not this run's to record.
	r.duty.Store(nil)
	r.settled(carried)
	r.judge <- carried // an earlier run's, left unwritten
	if !r.begin(ctx, carried) {
		t.Fatal("begin stopped with ctx live")
	}
	if len(r.judge) != 0 {
		t.Fatal("a settled pass from before this run is left for it to record")
	}
	swapTo(t, rig, showOnly)
	if !r.begin(ctx, carried) {
		t.Fatal("begin stopped with ctx live")
	}
	select {
	case now := <-rig.r.owed:
		if !now {
			t.Fatal("the pass owed for a swap during the takeover is not owed at once")
		}
	default:
		t.Fatal("a swap during the takeover owed no pass")
	}
}

// refusingRevocations is a sealed store whose revocation list is refused
// with an error waiting does not mend.
type refusingRevocations struct{ store.Store }

func (refusingRevocations) ListRevocations(context.Context) ([]store.Revocation, error) {
	return nil, errors.New("the revocation list is refused")
}

// A takeover that stops on an error waiting does not mend lets the hold
// go, so another replica takes it within the runner's 5s wait; this
// replica's next try then names the holder, which is under this
// replica's name, as its own last run, never as one that runs the
// keyspace (Task 15 deviation 1; Task 15 review M-3b, M-3d).
func TestAFailedTakeoverLetsTheHoldGo(t *testing.T) {
	f := splitFleet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bs, keys := openBrokerFor(t, ctx, f.broker, metrics.New(prometheus.NewRegistry()), io.Discard)
	other, _ := openBrokerFor(t, ctx, f.copyBroker(t), metrics.New(prometheus.NewRegistry()), io.Discard)
	cfg, _ := loadBroker(t, f.broker)
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	r := &runner{cfg: cfg, raw: bs.raw, st: refusingRevocations{bs.st}, meta: bs.raw, keys: keys,
		m: metrics.New(prometheus.NewRegistry()), alarm: newKeyAlarm(),
		who: "port49-broker on replica-a (pid 4242, since 2026-10-04T00:00:00Z)"}
	rctx, rcancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); r.run(rctx) }()
	defer func() { rcancel(); <-done }()
	waitWithin(t, &out, "port49-broker: runner: the takeover stopped: ", 20*time.Second)
	// With hold_ttl 10s, a hold that was let go is taken in up to 4.3s (a look each second, then a wait of a third of hold_ttl). One that
	// wasn't takes 10s or more: its lease has at least two thirds left, and then the same wait.
	hctx, hcancel := context.WithTimeout(ctx, 9*time.Second)
	defer hcancel()
	_, release, err := other.raw.Hold(hctx, cfg.Stores.Session.Etcd.HoldTTL, r.who, func(string) {})
	if err != nil {
		t.Fatalf("another replica could not take the hold after a failed takeover: %v", err)
	}
	defer release()
	waitWithin(t, &out, "is still held by this replica's last run", 15*time.Second)
	if strings.Contains(out.String(), "is run by") {
		t.Fatalf("this replica's own last run was said as another's:\n%s", out.String())
	}
}

// A followed logout whose reach fails on a store error is reached again
// while the duties run, and the failure's line says how to end the sessions
// by hand meanwhile: a logout is enforced on mints and refreshes only, so a
// reach that is never retried leaves the person's live contexts up (final
// review, I1). One the broker can never reach is not tried again.
func TestAFailedLogoutReachIsTriedAgain(t *testing.T) {
	was := logoutRetryFirst
	logoutRetryFirst = 10 * time.Millisecond
	t.Cleanup(func() { logoutRetryFirst = was })
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	var mu sync.Mutex
	tries := map[string]int{}
	r := &runner{brk: &broker.Broker{}, followed: make(chan store.Revocation, 1),
		followedLogouts: make(chan store.LogoutEntry, 8)}
	r.reach = func(_ context.Context, l store.Logout) (broker.RevokeReport, error) {
		mu.Lock()
		defer mu.Unlock()
		tries[l.Key]++
		switch {
		case l.Key == "never":
			return broker.RevokeReport{}, fmt.Errorf("%w: no verifier", broker.ErrLogoutUnreachable)
		case tries[l.Key] <= 3: // alice's reach fails three times in a row
			return broker.RevokeReport{Principals: []string{"user:alice@example.com"}},
				fmt.Errorf("%w: no quorum", store.ErrUnavailable)
		}
		return broker.RevokeReport{TokenKeys: 1}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.reachFollowed(ctx) }()
	defer func() { cancel(); <-done }()
	until := time.Now().Add(time.Hour)
	r.followedLogouts <- store.LogoutEntry{Logout: store.Logout{Key: "never", Origin: "origin-never"}, Until: until}
	r.followedLogouts <- store.LogoutEntry{Logout: store.Logout{Key: store.OIDCKey(store.OIDCSub, "https://idp.example",
		"sub-alice"), Origin: "origin-alice"}, Until: until}
	waitWithin(t, &out, "a logout made elsewhere (origin-alice) reached 1 token key(s)", 5*time.Second)
	// The remedy is said once, with the first failure; the next two say they
	// are still not reached, without repeating it.
	// The remedy's line itself names the command twice (end, then lift), so
	// it is lines that are counted: one carries it.
	said := 0
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, "port49 revoke --principal user:alice@example.com") {
			said++
		}
	}
	if said != 1 {
		t.Fatalf("the remedy was said on %d lines:\n%s", said, out.String())
	}
	if got := strings.Count(out.String(), "still not reached after"); got != 2 {
		t.Fatalf("%d still-not-reached lines, want 2:\n%s", got, out.String())
	}
	time.Sleep(100 * time.Millisecond) // ten retry periods
	mu.Lock()
	defer mu.Unlock()
	if tries["never"] != 1 {
		t.Fatalf("a logout that can never be reached was tried %d times", tries["never"])
	}
}

// A logout whose reach failed and then succeeded starts afresh: a later
// logout for the same key that fails says its remedy again, since the first
// line is long gone (Task 13 review m2), and the later lines point back at it
// (m4).
func TestARecoveredLogoutSaysItsRemedyAgainWhenItFailsAgain(t *testing.T) {
	was := logoutRetryFirst
	logoutRetryFirst = time.Hour // the test sends each try itself
	t.Cleanup(func() { logoutRetryFirst = was })
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	var mu sync.Mutex
	results := []error{fmt.Errorf("%w: no quorum", store.ErrUnavailable), nil, fmt.Errorf("%w: no quorum", store.ErrUnavailable),
		fmt.Errorf("%w: no quorum", store.ErrUnavailable)}
	r := &runner{brk: &broker.Broker{}, followed: make(chan store.Revocation, 1),
		followedLogouts: make(chan store.LogoutEntry, 8)}
	r.reach = func(context.Context, store.Logout) (broker.RevokeReport, error) {
		mu.Lock()
		defer mu.Unlock()
		err := results[0]
		results = results[1:]
		return broker.RevokeReport{Principals: []string{"user:alice@example.com"}}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.reachFollowed(ctx) }()
	defer func() { cancel(); <-done }()
	key := store.OIDCKey(store.OIDCSub, "https://idp.example", "sub-alice")
	for _, origin := range []string{"origin-1", "origin-2", "origin-3", "origin-4"} {
		r.followedLogouts <- store.LogoutEntry{Logout: store.Logout{Key: key, Origin: origin}, Until: time.Now().Add(time.Hour)}
		waitWithin(t, &out, "a logout made elsewhere ("+origin+")", 5*time.Second)
	}
	said := 0
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, "port49 revoke --principal user:alice@example.com") {
			said++
		}
	}
	if said != 2 {
		t.Fatalf("the remedy was said on %d lines, want 2 (the first failure, and the first after the success):\n%s",
			said, out.String())
	}
	if got := strings.Count(out.String(), "still not reached after 2 tries (store: unavailable: no quorum); tried again in "+
		"2h0m0s (the remedy was said with the first failure)"); got != 1 {
		t.Fatalf("%d pointer lines, want 1:\n%s", got, out.String())
	}
}

// A logout that lapses while its reach keeps failing leaves no entry behind
// in the failure count.
func TestALapsedLogoutLeavesNoFailureCount(t *testing.T) {
	was := logoutRetryFirst
	logoutRetryFirst = 5 * time.Millisecond
	t.Cleanup(func() { logoutRetryFirst = was })
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	sizes := make(chan int, 256)
	wasSeen := reachFailuresSeen
	reachFailuresSeen = func(n int) {
		select {
		case sizes <- n:
		default:
		}
	}
	t.Cleanup(func() { reachFailuresSeen = wasSeen })
	r := &runner{brk: &broker.Broker{}, followed: make(chan store.Revocation, 1),
		followedLogouts: make(chan store.LogoutEntry, 8)}
	r.reach = func(_ context.Context, l store.Logout) (broker.RevokeReport, error) {
		if l.Key == "other" {
			return broker.RevokeReport{TokenKeys: 1}, nil
		}
		return broker.RevokeReport{}, fmt.Errorf("%w: no quorum", store.ErrUnavailable)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.reachFollowed(ctx) }()
	defer func() { cancel(); <-done }()
	r.followedLogouts <- store.LogoutEntry{Logout: store.Logout{Key: "lapses", Origin: "origin-lapses"},
		Until: time.Now().Add(30 * time.Millisecond)}
	waitWithin(t, &out, "a logout made elsewhere (origin-lapses)", 5*time.Second)
	time.Sleep(60 * time.Millisecond) // past Until: its retry is dropped
	for len(sizes) > 0 {
		<-sizes
	}
	r.followedLogouts <- store.LogoutEntry{Logout: store.Logout{Key: "other", Origin: "origin-other"},
		Until: time.Now().Add(time.Hour)}
	waitWithin(t, &out, "a logout made elsewhere (origin-other) reached 1 token key(s)", 5*time.Second)
	select {
	case n := <-sizes:
		if n != 0 {
			t.Fatalf("the failure count holds %d entries after the logout lapsed, want 0", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reachFollowed reported no failure count")
	}
}

// judgedThen is meta/ whose first Judged read runs then first: the
// takeover reads meta/judged after its snapshots of the marks and the logout
// set, so then lands inside the takeover, past them.
type judgedThen struct {
	judgedStore
	once sync.Once
	then func()
}

func (j *judgedThen) Judged(ctx context.Context) (etcdstore.JudgedRecord, bool, error) {
	j.once.Do(j.then)
	return j.judgedStore.Judged(ctx)
}

// A logout and a mark the feeds bring while the takeover runs, after its
// snapshots of the logout set and the marks, are still reached in this
// region: they are queued from the start of the takeover, not from begin
// (run 8 diagnosis, item 4; R26, R20). They are delivered at the takeover's
// meta/judged read, inside the takeover (review of the run-8 fixes, M1).
func TestALogoutAndAMarkFollowedDuringATakeoverAreReached(t *testing.T) {
	f := splitFleet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := metrics.New(prometheus.NewRegistry())
	bs, keys := openBrokerFor(t, ctx, f.broker, m, io.Discard)
	cfg, _ := loadBroker(t, f.broker)
	bcfg := brokerConfig(t, minimalPolicy)
	_, b, err := buildBroker(bcfg, "inventory_file "+bcfg.InventoryFile, bs.st, seedMinter(),
		decision.NewJSONLines(io.Discard), m)
	if err != nil {
		t.Fatal(err)
	}
	b.Sessions = session.New(bs.st, time.Now, cfg.ContextIdleTTL)
	b.Marks = store.NewMarks()
	pol := b.Policy.Load()
	if err := bs.raw.PutJudged(ctx, pol.Bundle, pol.Raw()); err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	logout := store.LogoutEntry{Logout: store.Logout{Key: "oidc-sid|https://idp.example|s-late", At: time.Now(),
		Origin: "late-logout-origin"}, Until: time.Now().Add(time.Hour)}
	mark := store.Revocation{Kind: store.RevocationPrincipal, Key: "user:late@example.com", At: time.Now()}
	meta := &judgedThen{judgedStore: bs.raw}
	r := &runner{cfg: cfg, brk: b, raw: bs.raw, st: bs.st, meta: meta, keys: keys, m: m, alarm: newKeyAlarm(),
		who: "runner-a", ledger: crypt.NewLedger(), judge: make(chan *policy.Policy, 1),
		marksReloaded: make(chan struct{}, 1), marks: store.NewMarks(),
		witness:  openWitness(filepath.Join(safeDir(t), stateWitnessFile), "/port49/", io.Discard),
		logouts:  store.NewLogoutSet(time.Now),
		followed: make(chan store.Revocation, 1024), followedLogouts: make(chan store.LogoutEntry, 1024)}
	meta.then = func() {
		r.logouts.Put(logout)
		r.followLogout(logout)
		r.follow(store.MarkChange{Revocation: mark, Standing: true})
	}
	dctx, dcancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); r.duties(dctx) }()
	defer func() { dcancel(); <-done }()
	waitWithin(t, &out, "a logout made elsewhere (late-logout-origin) reached", 20*time.Second)
	waitWithin(t, &out, "a revocation of user:late@example.com made elsewhere reached", 5*time.Second)
}

// The takeover's meta/judged read is tried again while the store is
// unavailable, not taken as no record, which would purge every unspent
// token when the store's state did not call for it (Task 15 review M-3c).
func TestAnUnavailableJudgedReadIsTriedAgain(t *testing.T) {
	f := splitFleet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := metrics.New(prometheus.NewRegistry())
	bs, keys := openBrokerFor(t, ctx, f.broker, m, io.Discard)
	cfg, _ := loadBroker(t, f.broker)
	bcfg := brokerConfig(t, minimalPolicy)
	_, b, err := buildBroker(bcfg, "inventory_file "+bcfg.InventoryFile, bs.st, seedMinter(),
		decision.NewJSONLines(io.Discard), m)
	if err != nil {
		t.Fatal(err)
	}
	b.Sessions = session.New(bs.st, time.Now, cfg.ContextIdleTTL)
	b.Marks = store.NewMarks()
	pol := b.Policy.Load()
	if err := bs.raw.PutJudged(ctx, pol.Bundle, pol.Raw()); err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	meta := &metaOf{inner: bs.raw, fail: 1}
	r := &runner{cfg: cfg, brk: b, raw: bs.raw, st: bs.st, meta: meta, keys: keys, m: m, alarm: newKeyAlarm()}
	if _, err := r.takeover(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "is the one the last runner judged; no unspent token purged") ||
		meta.reads.Load() < 2 {
		t.Fatalf("an unavailable meta/judged read (%d read(s)):\n%s", meta.reads.Load(), out.String())
	}
}

// skewMeta is meta/ for owed: the replicas' records and the ask, which
// the test sets, and the revisions cleared.
type skewMeta struct {
	metaOf
	mu      sync.Mutex
	recs    []etcdstore.BundleRecord
	reads   int
	askRev  uint64
	ask     etcdstore.BundleRecord
	cleared []uint64
	// kept is a clear that does not land: the ask stays.
	kept bool
	// readErr fails the replicas' records' read; moved is how many
	// records as judged find a replica's record written since.
	readErr error
	moved   int
	doubted int
}

func (s *skewMeta) BundlesAt(context.Context) ([]etcdstore.BundleRecord, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.readErr != nil {
		return nil, 0, s.readErr
	}
	return append([]etcdstore.BundleRecord(nil), s.recs...), uint64(s.reads), nil
}

func (s *skewMeta) PutJudgedSince(ctx context.Context, bundle string, raw []byte, rev uint64) (bool, error) {
	s.mu.Lock()
	moved := s.moved > 0
	if moved {
		s.moved--
	}
	s.mu.Unlock()
	if moved {
		return false, nil
	}
	return s.metaOf.PutJudgedSince(ctx, bundle, raw, rev)
}

func (s *skewMeta) JudgeInDoubt(context.Context, string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.doubted++
	return "b-judged", s.doubted == 1, nil
}

func (s *skewMeta) RefreshOwed(context.Context) (uint64, etcdstore.BundleRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.askRev, s.ask, s.askRev != 0, nil
}

func (s *skewMeta) ClearRefreshOwed(_ context.Context, rev uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleared = append(s.cleared, rev)
	if rev == s.askRev && !s.kept {
		s.askRev = 0
	}
	return nil
}

func (s *skewMeta) set(f func(s *skewMeta)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *skewMeta) bundleReads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

// The runner's watch over the other replicas (pre-flight I3): a replica
// seen serving another bundle owes a full context pass once every token it
// could have minted has expired, though it never asks, as one that dies
// unreloaded never does; once, not at every look. A replica's ask newer
// than the one the takeover covered is a full pass, asked again while it
// fails, and cleared at its revision once it completes; the runner's own
// record never owes one.
func TestTheRunnerOwesAFullPassForAReplicaThatNeverAsks(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	var clock atomic.Int64
	start := time.Unix(1_000_000, 0)
	clock.Store(start.UnixNano())
	rig.b.Now = func() time.Time { return time.Unix(0, clock.Load()) }
	cfg := rig.cfg
	cfg.Policy = &config.PolicyConfig{File: rig.cfg.Policy.File, WatchInterval: 50 * time.Millisecond}
	meta := &skewMeta{askRev: 3, ask: etcdstore.BundleRecord{Who: "covered"}}
	rel := &reloader{fullPass: make(chan fullPassOwed)}
	r := &runner{cfg: cfg, brk: rig.b, meta: meta, rel: rel, who: "runner-a", covered: 3}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); r.owed(ctx) }()
	defer func() { cancel(); <-done }()
	none := func(what string) {
		t.Helper()
		select {
		case o := <-rel.fullPass:
			t.Fatalf("%s: a full pass owed by %s", what, o.who)
		case <-time.After(300 * time.Millisecond):
		}
	}
	next := func(what string) fullPassOwed {
		t.Helper()
		select {
		case o := <-rel.fullPass:
			return o
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no full pass owed", what)
		}
		return fullPassOwed{}
	}
	none("the ask the takeover covered")
	mine := rig.b.Policy.Load().Bundle
	meta.set(func(s *skewMeta) {
		s.recs = []etcdstore.BundleRecord{{Who: "runner-a", Bundle: "b-runner-lags"}, {Who: "replica-b", Bundle: "b-old"}}
	})
	reads := meta.bundleReads()
	waitUntil(t, "the watch to see the replica", func() bool { return meta.bundleReads() > reads+1 })
	meta.set(func(s *skewMeta) { s.recs = []etcdstore.BundleRecord{{Who: "runner-a", Bundle: "b-runner-lags"}} })
	reads = meta.bundleReads()
	waitUntil(t, "the watch to see it gone", func() bool { return meta.bundleReads() > reads+1 })
	clock.Store(start.Add(policy.MaxTokenTTL - time.Second).UnixNano())
	none("a token life not yet past")
	clock.Store(start.Add(policy.MaxTokenTTL).UnixNano())
	o := next("a token life after the replica was last seen")
	if o.who != "a replica that served another bundle" || o.bundle != "b-old" {
		t.Fatalf("owed by %q (bundle %q)", o.who, o.bundle)
	}
	o.done <- nil
	clock.Store(start.Add(3 * policy.MaxTokenTTL).UnixNano())
	none("the pass is owed once")
	clock.Store(start.Add(5 * policy.MaxTokenTTL).UnixNano())
	none("the runner's own lagging record owes none")
	meta.set(func(s *skewMeta) {
		s.recs = []etcdstore.BundleRecord{{Who: "runner-a", Bundle: mine}}
		s.askRev, s.kept = 7, true // a clear that does not land: handled all the same
		s.ask = etcdstore.BundleRecord{Who: "port49-broker on b (pid 1, since 2026-10-04T00:00:00Z)", Bundle: "b-new"}
	})
	o = next("a replica's ask")
	if o.who != `"port49-broker on b (pid 1, since 2026-10-04T00:00:00Z)"` || o.bundle != "b-new" {
		t.Fatalf("owed by %q (bundle %q)", o.who, o.bundle)
	}
	o.done <- errors.New("the pass stopped")
	o = next("an ask whose pass failed")
	o.done <- nil
	waitUntil(t, "the ask cleared at its revision", func() bool {
		meta.mu.Lock()
		defer meta.mu.Unlock()
		return len(meta.cleared) == 2 && meta.cleared[0] == 3 && meta.cleared[1] == 7
	})
	none("an ask handled")
}

// No bundle is recorded as judged while any replica's record names
// another: its tokens, and the contexts they make, carry a policy no pass
// judged, so the record in place is marked in doubt and the next takeover
// must purge (Ruling 8 corrected; pre-flight I3; Task 15a review I-1).
// Nor while the replicas' records cannot be read (review M-2), nor over a
// replica's record written after they were read: they are read again, a
// few times (review I-1).
func TestNoBundleIsJudgedWhileAReplicaServesAnother(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	pol := rig.b.Policy.Load()
	meta := &skewMeta{recs: []etcdstore.BundleRecord{{Who: "runner-a", Bundle: pol.Bundle}, {Who: "replica-b", Bundle: "b-old"}}}
	r := &runner{brk: rig.b, meta: meta}
	rig.with(func() { r.recordJudged(context.Background(), pol, "a test") })
	if got := meta.recorded(); len(got) != 0 {
		t.Fatalf("recorded %q while a replica serves another bundle", got)
	}
	if !strings.Contains(rig.out.String(), "port49-broker: runner: not recording bundle "+pol.Bundle+
		" as judged: ? serves bundle b-old") ||
		!strings.Contains(rig.out.String(), "port49-broker: runner: the bundle last judged (b-judged) is in doubt: ? "+
			"serves bundle b-old; the next takeover purges the unspent tokens") || meta.doubted != 1 {
		t.Fatalf("said (%d mark(s)): %q", meta.doubted, rig.out.String())
	}
	meta.set(func(s *skewMeta) { s.recs, s.readErr = s.recs[:1], errors.New("the read is refused") })
	rig.with(func() { r.recordJudged(context.Background(), pol, "a test") })
	if got := meta.recorded(); len(got) != 0 {
		t.Fatalf("recorded %q with the replicas' records unread", got)
	}
	if !strings.Contains(rig.out.String(), "port49-broker: runner: not recording bundle "+pol.Bundle+" as judged: "+
		"reading the bundles the replicas serve: the read is refused; the next takeover purges the unspent tokens") {
		t.Fatalf("said: %q", rig.out.String())
	}
	meta.set(func(s *skewMeta) { s.readErr, s.moved = nil, judgeTries })
	reads := meta.bundleReads()
	rig.with(func() { r.recordJudged(context.Background(), pol, "a test") })
	if got := meta.recorded(); len(got) != 0 || meta.bundleReads() != reads+judgeTries {
		t.Fatalf("recorded %q over records that kept moving (%d read(s))", got, meta.bundleReads()-reads)
	}
	if !strings.Contains(rig.out.String(), "port49-broker: runner: not recording bundle "+pol.Bundle+" as judged: "+
		"the replicas' records changed at each of 3 reads; the next takeover purges the unspent tokens") {
		t.Fatalf("said: %q", rig.out.String())
	}
	meta.set(func(s *skewMeta) { s.moved = 1 })
	reads = meta.bundleReads()
	rig.with(func() { r.recordJudged(context.Background(), pol, "a test") })
	if got := meta.recorded(); len(got) != 1 || got[0] != pol.Bundle || meta.bundleReads() != reads+2 {
		t.Fatalf("recorded %q once every replica serves %s (%d read(s))", got, pol.Bundle, meta.bundleReads()-reads)
	}
}

// A takeover purges when the bundle last judged went in doubt, though the
// bundle in force is the one it names: a replica that served another
// bundle, seen by the runner's watch (owed), may have left unspent tokens
// no pass judged, though it has since stopped and its record is gone
// (Task 15a review I-1). The carry then records the bundle afresh.
func TestATakeoverPurgesOnceTheBundleJudgedIsInDoubt(t *testing.T) {
	f := splitFleet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := metrics.New(prometheus.NewRegistry())
	bs, keys := openBrokerFor(t, ctx, f.broker, m, io.Discard)
	cfg, _ := loadBroker(t, f.broker)
	bcfg := brokerConfig(t, minimalPolicy)
	_, b, err := buildBroker(bcfg, "inventory_file "+bcfg.InventoryFile, bs.st, seedMinter(),
		decision.NewJSONLines(io.Discard), m)
	if err != nil {
		t.Fatal(err)
	}
	b.Sessions = session.New(bs.st, time.Now, cfg.ContextIdleTTL)
	b.Marks = store.NewMarks()
	pol := b.Policy.Load()
	if err := bs.raw.PutJudged(ctx, pol.Bundle, pol.Raw()); err != nil {
		t.Fatal(err)
	}
	c := "port49-broker on c (pid 3, since 2026-10-04T00:00:00Z)"
	if err := bs.raw.PutBundle(ctx, c, "b-stale", time.Minute); err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	wcfg := cfg
	wcfg.Policy = &config.PolicyConfig{File: bcfg.Policy.File, WatchInterval: 50 * time.Millisecond}
	w := &runner{cfg: wcfg, brk: b, meta: bs.raw, who: "runner-a"}
	wctx, wcancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); w.owed(wctx) }()
	waitWithin(t, &out, "port49-broker: runner: the bundle last judged ("+pol.Bundle+") is in doubt: "+
		lineHolder(c)+" serves bundle b-stale", 10*time.Second)
	wcancel()
	<-done
	if got, ok, err := bs.raw.Judged(ctx); !ok || err != nil || !got.InDoubt || got.Bundle != pol.Bundle {
		t.Fatalf("meta/judged after the watch saw the replica: %+v %v %v", got, ok, err)
	}
	if err := bs.raw.DeleteBundle(ctx, c); err != nil { // its graceful stop
		t.Fatal(err)
	}
	r := &runner{cfg: cfg, brk: b, raw: bs.raw, st: bs.st, meta: bs.raw, keys: keys, m: m, alarm: newKeyAlarm()}
	if _, err := r.takeover(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "port49-broker: runner: the bundle the last runner judged ("+pol.Bundle+
		") is in doubt, a replica having served another since; 0 unspent token(s) purged") {
		t.Fatalf("a takeover on a bundle in doubt:\n%s", out.String())
	}
	if got, ok, err := bs.raw.Judged(ctx); !ok || err != nil || got.InDoubt || got.Bundle != pol.Bundle {
		t.Fatalf("meta/judged after the carry: %+v %v %v", got, ok, err)
	}
}

// A replica that starts on a bundle other than the one last judged marks
// meta/judged in doubt itself, before anything that mints is served: one
// that stops before the runner's watch (owed) ever looks leaves no record
// to see, yet its unspent tokens carry a policy no pass judged, so a
// takeover on the judged bundle must purge (Task 15a re-review 1, I-2).
func TestAReplicaThatStartsOnAnotherBundleMarksTheJudgedInDoubt(t *testing.T) {
	f := splitFleet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := metrics.New(prometheus.NewRegistry())
	bs, keys := openBrokerFor(t, ctx, f.broker, m, io.Discard)
	cfg, _ := loadBroker(t, f.broker)
	bcfg := brokerConfig(t, minimalPolicy)
	_, b, err := buildBroker(bcfg, "inventory_file "+bcfg.InventoryFile, bs.st, seedMinter(),
		decision.NewJSONLines(io.Discard), m)
	if err != nil {
		t.Fatal(err)
	}
	b.Sessions = session.New(bs.st, time.Now, cfg.ContextIdleTTL)
	b.Marks = store.NewMarks()
	pol := b.Policy.Load()
	if err := bs.raw.PutJudged(ctx, pol.Bundle, pol.Raw()); err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	c := "port49-broker on c (pid 3, since 2026-10-04T00:00:00Z)"
	if err := recordAtStart(ctx, bs.raw, c, "b-stale", time.Minute, time.Second, 10*time.Millisecond,
		&out); err != nil {
		t.Fatal(err)
	}
	if err := bs.raw.DeleteBundle(ctx, c); err != nil { // its graceful stop, before any look
		t.Fatal(err)
	}
	if got, ok, err := bs.raw.Judged(ctx); !ok || err != nil || !got.InDoubt || got.Bundle != pol.Bundle {
		t.Fatalf("meta/judged after a replica started on another bundle: %s in doubt %v, %v %v\n%s", got.Bundle,
			got.InDoubt, ok, err, out.String())
	}
	r := &runner{cfg: cfg, brk: b, raw: bs.raw, st: bs.st, meta: bs.raw, keys: keys, m: m, alarm: newKeyAlarm()}
	if _, err := r.takeover(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "port49-broker: runner: the bundle the last runner judged ("+pol.Bundle+
		") is in doubt, a replica having served another since; ") {
		t.Fatalf("a takeover after a replica served another bundle unseen:\n%s", out.String())
	}
}

// The runner's hook before a marks reload puts back what its copy holds
// and the store lost; a put-back that fails returns an error, so
// FollowMarks reloads nothing and the lost mark is never lifted, and the
// next compacted round puts it back, then reloads (re-review 1 C-2). A
// replica that does not run puts nothing back and keeps alice, whom its
// copy holds; its reload lifts bob, whom its copy lacks (pre-flight 7e-2
// P-3). Each call counts a rescan.
func TestTheRunnersReloadHookRefusesTheReloadOnAFailedPutBack(t *testing.T) {
	alice := store.Revocation{Kind: store.RevocationPrincipal, Key: "user:alice@example.com", At: time.Unix(10, 0).UTC()}
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	rescans := prometheus.NewCounter(prometheus.CounterOpts{Name: "rescans"})
	bob := store.Revocation{Kind: store.RevocationPrincipal, Key: "user:bob@example.com", At: time.Unix(11, 0).UTC()}
	// newRunner's copy holds alice; its marks hold alice and bob, whom the
	// copy lacks.
	newRunner := func(st store.Store, running bool) *runner {
		c := openMarksCopy(filepath.Join(safeStateDir(t), "marks.json"), &out)
		c.Apply(store.MarkChange{Revocation: alice, Standing: true})
		marks := store.NewMarks()
		marks.Set(alice, true)
		marks.Set(bob, true)
		r := &runner{cfg: config.Config{Stores: config.StoresConfig{Session: config.StoreConfig{Etcd: &config.EtcdConfig{BulkTimeout: time.Second}}}},
			st: st, copy: c, marks: marks, marksReloaded: make(chan struct{}, 1)}
		if running {
			ctx := context.Background()
			r.duty.Store(&ctx)
		}
		return r
	}
	// follow runs FollowMarks over st's marks into r.marks, compacted
	// rounds times, and records each key a reload lifted.
	follow := func(r *runner, st store.Store, rounds int32) *sync.Map {
		var lifted sync.Map
		feed := &storeFeed{st: st}
		feed.compacted.Store(rounds)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			store.FollowMarks(ctx, feed, r.marks, 1, func(c store.MarkChange) {
				if !c.Standing {
					lifted.Store(c.Key, true)
				}
			}, func(bool) {}, r.reloadHook(ctx, rescans), func(string, ...any) {})
		}()
		t.Cleanup(func() { cancel(); <-done })
		return &lifted
	}

	idle := memory.New(time.Now)
	rIdle := newRunner(idle, false)
	liftedIdle := follow(rIdle, idle, 1)
	waitUntil(t, "the idle replica's reload undoes bob", func() bool { _, ok := liftedIdle.Load(bob.Key); return ok })
	if _, ok := liftedIdle.Load(alice.Key); ok || !rIdle.marks.Holds(alice.Kind, alice.Key) {
		t.Fatal("an idle replica's reload undone a mark its copy holds and the store lost")
	}
	if _, err := idle.GetRevocation(context.Background(), alice.Kind, alice.Key); err == nil {
		t.Fatal("a replica that does not run put a mark back")
	}

	st := &putsFailOnce{Store: memory.New(time.Now)}
	r := newRunner(st, true)
	lifted := follow(r, st, 2)
	waitUntil(t, "the runner puts alice back", func() bool {
		_, err := st.GetRevocation(context.Background(), alice.Kind, alice.Key)
		return err == nil
	})
	waitFor(t, &out, "port49-broker: runner: 1 revocation(s) in broker.state_dir/marks.json were missing from the "+
		"store")
	if _, ok := lifted.Load(alice.Key); ok || !r.marks.Holds(alice.Kind, alice.Key) {
		t.Fatal("a reload after a failed put-back undone the mark the store lost")
	}
	waitUntil(t, "three rescans", func() bool { return testutil.ToFloat64(rescans) == 3 })
	select {
	case <-r.marksReloaded:
	default:
		t.Fatal("the put-back did not ask the duties to apply what it put back")
	}
}

// A replica that does not run, at its hook, refuses the reload when the
// marks cannot be read, and names the marks it keeps as this replica's,
// with a release that works (final review 7e-1 C-1; Task 14 review I-2;
// the intent of Task 15's interim hook's test, which this hook replaced).
func TestAnIdleReplicasReloadHookRefusesAFailedReadAndNamesWhatItKeeps(t *testing.T) {
	alice := store.Revocation{Kind: store.RevocationPrincipal, Key: "user:alice@example.com", At: time.Unix(10, 0).UTC()}
	carol := store.Revocation{Kind: store.RevocationPrincipal, Key: "user:carol@example.com", At: time.Unix(11, 0).UTC()}
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	ctx := context.Background()
	c := openMarksCopy(filepath.Join(safeStateDir(t), "marks.json"), &out)
	c.Apply(store.MarkChange{Revocation: alice, Standing: true})
	c.Apply(store.MarkChange{Revocation: carol, Standing: true})
	marks := store.NewMarks()
	marks.Set(alice, true)
	marks.Set(carol, true)
	mem := memory.New(time.Now)
	if err := mem.PutRevocation(ctx, carol); err != nil { // the restore lost alice's
		t.Fatal(err)
	}
	rescans := prometheus.NewCounter(prometheus.CounterOpts{Name: "rescans"})
	r := &runner{cfg: config.Config{Stores: config.StoresConfig{Session: config.StoreConfig{Etcd: &config.EtcdConfig{BulkTimeout: time.Second}}}},
		st: refusingRevocations{mem}, copy: c, marks: marks, marksReloaded: make(chan struct{}, 1)}
	if err := r.reloadHook(ctx, rescans)(); err == nil {
		t.Fatal("a read that failed did not refuse the reload")
	}
	r.st = mem
	hook := r.reloadHook(ctx, rescans)
	if err := hook(); err != nil {
		t.Fatal(err)
	}
	if err := hook(); err != nil { // the same set again: said once
		t.Fatal(err)
	}
	const line = "port49-broker: store: 1 revocation(s) this replica enforces are missing from the store as its " +
		"marks feed reloads"
	if s := out.String(); strings.Count(s, line) != 1 || !strings.HasSuffix(s, "revoke it again on "+
		"port49-broker, then undo it with port49 revoke --undo): principal user:alice@example.com\n") ||
		strings.Contains(s, "or restart this replica") {
		t.Fatalf("said %q", s)
	}
	if _, err := store.LoadMarks(ctx, &storeFeed{st: mem}, marks, nil); err != nil {
		t.Fatal(err)
	}
	if !marks.Holds(alice.Kind, alice.Key) || !marks.Holds(carol.Kind, carol.Key) {
		t.Fatalf("the reload undone a kept mark: %+v", marks.All())
	}
	if n := testutil.ToFloat64(rescans); n != 3 {
		t.Fatalf("counted %v rescans, want 3", n)
	}
}

// putsFailOnce is a store whose first PutRevocation fails unavailable, as
// the broker's guarded store does with its Token circuit open through a
// restore (re-review 1 C-2).
type putsFailOnce struct {
	store.Store
	failed atomic.Bool
}

func (p *putsFailOnce) PutRevocation(ctx context.Context, r store.Revocation) error {
	if p.failed.CompareAndSwap(false, true) {
		return store.ErrUnavailable
	}
	return p.Store.PutRevocation(ctx, r)
}

// storeFeed is a store.MarkFeed over st's marks, at revision 1, whose
// first compacted watches return store.ErrCompacted; later ones wait for
// ctx.
type storeFeed struct {
	st        store.Store
	compacted atomic.Int32
}

func (f *storeFeed) Revocations(ctx context.Context) (uint64, []store.Revocation, error) {
	rs, err := f.st.ListRevocations(ctx)
	return 1, rs, err
}

func (f *storeFeed) WatchRevocations(ctx context.Context, _ uint64, _ func(store.Revocation, bool, uint64),
	_ func(uint64)) error {
	if f.compacted.Add(-1) >= 0 {
		return store.ErrCompacted
	}
	<-ctx.Done()
	return ctx.Err()
}

// The purge takes the store's witness as the replica's record only if
// meta/witness is still the one the purge started from, so a purge that
// finished on the store before a restore cannot stand for the store after it:
// a moved witness says so and leaves the record (decision 56 ruling 2).
func TestAPurgeUnderAMovedWitnessKeepsTheRecord(t *testing.T) {
	f := splitFleet(t)
	ctx := context.Background()
	bs, _ := openBrokerFor(t, ctx, f.broker, metrics.New(prometheus.NewRegistry()), io.Discard)
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	w, err := bs.raw.PutWitness(ctx, "runner-a", 0)
	if err != nil || w == 0 {
		t.Fatalf("%d %v", w, err)
	}
	wit := recordedWitness(t, w+1000)
	r := &runner{raw: bs.raw, who: "runner-a", witness: wit}
	if ok, err := r.confirmPurged(ctx, w+1); err != nil || ok { // the witness the purge read, not the store's
		t.Fatalf("a purge read at another witness took the record: %v %v", ok, err)
	}
	if rec, _ := wit.Recorded(); rec != w+1000 {
		t.Fatalf("the record moved to %d", rec)
	}
	if !strings.Contains(out.String(), "meta/witness changed during the purge") {
		t.Fatalf("a moved witness was not said: %q", out.String())
	}
	if ok, err := r.confirmPurged(ctx, w); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if rec, _ := wit.Recorded(); rec != w {
		t.Fatalf("a purge read at the store's witness left the record at %d, want %d", rec, w)
	}
}

// A logout the runner's queue had no room for owes a pass over the whole
// logout set, so no logout's reach is dropped (Task 9, identity I3): five
// followed into a queue of two while the duties are blocked are all reached
// once they run, the counter says three were turned away, and one line says
// so.
func TestAFullLogoutQueueOwesARescanThatReachesEverySession(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	m := metrics.New(prometheus.NewRegistry())
	var mu sync.Mutex
	reached := map[string]bool{}
	r := &runner{brk: &broker.Broker{}, m: m, followed: make(chan store.Revocation, 1),
		logouts: store.NewLogoutSet(time.Now)}
	was := logoutQueueSize
	logoutQueueSize = 2
	t.Cleanup(func() { logoutQueueSize = was })
	r.openLogoutQueue()
	r.taking.Store(true)
	r.reach = func(_ context.Context, l store.Logout) (broker.RevokeReport, error) {
		mu.Lock()
		defer mu.Unlock()
		reached[l.Key] = true
		return broker.RevokeReport{TokenKeys: 1}, nil
	}
	keys := []string{"k1", "k2", "k3", "k4", "k5"}
	for _, k := range keys {
		e := store.LogoutEntry{Logout: store.Logout{Key: k, At: time.Now(), Origin: "origin-" + k},
			Until: time.Now().Add(time.Hour)}
		r.logouts.Put(e)
		r.followLogout(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.reachFollowed(ctx) }()
	defer func() { cancel(); <-done }()
	waitUntil(t, "every logout reached", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(reached) == len(keys)
	})
	if got := testutil.ToFloat64(m.BrokerLogoutsQueueFull); got != 3 {
		t.Fatalf("port49_broker_logouts_queue_full_total is %v, want 3", got)
	}
	if got := strings.Count(out.String(), "the logout queue is full"); got != 1 {
		t.Fatalf("the full queue was said on %d lines, want 1:\n%s", got, out.String())
	}
	// The pass is one line, not one per entry (Task 9 review m1).
	waitWithin(t, &out, "the pass over the whole logout set reached 5 logout(s) here", 5*time.Second)
	if got := strings.Count(out.String(), "the pass over the whole logout set"); got != 1 {
		t.Fatalf("the rescan was said on %d lines, want 1:\n%s", got, out.String())
	}
}

// A rescan leaves alone a logout whose failed reach already waits on a retry
// timer, so its backoff and its count are not run twice (Task 9 review m2).
func TestARescanSkipsALogoutAlreadyWaitingToBeTriedAgain(t *testing.T) {
	was, wasWait := logoutQueueSize, logoutRetryFirst
	logoutQueueSize, logoutRetryFirst = 1, time.Hour
	t.Cleanup(func() { logoutQueueSize, logoutRetryFirst = was, wasWait })
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	var mu sync.Mutex
	tries := map[string]int{}
	hold, held := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r := &runner{brk: &broker.Broker{}, m: metrics.New(prometheus.NewRegistry()), followed: make(chan store.Revocation, 1),
		logouts: store.NewLogoutSet(time.Now)}
	r.openLogoutQueue()
	r.taking.Store(true)
	r.reach = func(_ context.Context, l store.Logout) (broker.RevokeReport, error) {
		if l.Key == "a" { // the first reach blocks the consumer, so the queue fills and overflows
			once.Do(func() { close(held); <-hold })
		}
		mu.Lock()
		defer mu.Unlock()
		tries[l.Key]++
		if l.Key == "slow" {
			return broker.RevokeReport{}, fmt.Errorf("%w: no quorum", store.ErrUnavailable)
		}
		return broker.RevokeReport{TokenKeys: 1}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.reachFollowed(ctx) }()
	defer func() { cancel(); <-done }()
	entry := func(k string) store.LogoutEntry {
		return store.LogoutEntry{Logout: store.Logout{Key: k, At: time.Now(), Origin: "origin-" + k},
			Until: time.Now().Add(time.Hour)}
	}
	slow := entry("slow")
	r.logouts.Put(slow)
	r.followLogout(slow)
	waitWithin(t, &out, "a logout made elsewhere (origin-slow) reached", 5*time.Second)
	// The consumer blocks on "a"; "b" fills the queue and "c" overflows it: a
	// rescan follows once it is released.
	r.logouts.Put(entry("a"))
	r.followLogout(entry("a"))
	<-held
	for _, k := range []string{"b", "c"} {
		r.logouts.Put(entry(k))
		r.followLogout(entry(k))
	}
	close(hold)
	waitWithin(t, &out, "1 already wait to be tried again", 5*time.Second)
	mu.Lock()
	defer mu.Unlock()
	if tries["slow"] != 1 {
		t.Fatalf("the waiting logout was reached %d times, want 1", tries["slow"])
	}
}

// A key whose retry ended ErrLogoutUnreachable holds no timer, so a later
// logout of it that overflows the queue is reached by the rescan, not skipped
// as one already waiting (Task 9 review I1r1).
func TestARescanReachesALaterLogoutOfAKeyWhoseRetryEndedUnreachable(t *testing.T) {
	was, wasWait := logoutQueueSize, logoutRetryFirst
	logoutQueueSize, logoutRetryFirst = 1, 20*time.Millisecond
	t.Cleanup(func() { logoutQueueSize, logoutRetryFirst = was, wasWait })
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	var mu sync.Mutex
	tries := map[string]int{}
	hold, held := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r := &runner{brk: &broker.Broker{}, m: metrics.New(prometheus.NewRegistry()), followed: make(chan store.Revocation, 1),
		logouts: store.NewLogoutSet(time.Now)}
	r.openLogoutQueue()
	r.taking.Store(true)
	r.reach = func(_ context.Context, l store.Logout) (broker.RevokeReport, error) {
		if l.Key == "a" {
			once.Do(func() { close(held); <-hold })
		}
		mu.Lock()
		defer mu.Unlock()
		tries[l.Key]++
		if l.Key == "x" {
			switch tries["x"] {
			case 1:
				return broker.RevokeReport{}, fmt.Errorf("%w: no quorum", store.ErrUnavailable)
			case 2:
				return broker.RevokeReport{}, broker.ErrLogoutUnreachable
			case 3: // the rescan's reach fails again: a fresh first failure
				return broker.RevokeReport{}, fmt.Errorf("%w: no quorum", store.ErrUnavailable)
			}
		}
		return broker.RevokeReport{}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.reachFollowed(ctx) }()
	defer func() { cancel(); <-done }()
	entry := func(k string) store.LogoutEntry {
		return store.LogoutEntry{Logout: store.Logout{Key: k, At: time.Now(), Origin: "origin-" + k},
			Until: time.Now().Add(time.Hour)}
	}
	x := entry("x")
	r.logouts.Put(x)
	r.followLogout(x)
	waitUntil(t, "x tried twice (fail, then unreachable)", func() bool { mu.Lock(); defer mu.Unlock(); return tries["x"] == 2 })
	time.Sleep(100 * time.Millisecond)
	// A new logout of x, arriving while the consumer is blocked and the queue overflows.
	r.logouts.Put(entry("a"))
	r.followLogout(entry("a"))
	<-held
	r.logouts.Put(entry("b"))
	r.followLogout(entry("b")) // fills the queue of 1
	x2 := entry("x")
	r.logouts.Put(x2)
	r.followLogout(x2) // overflows: only the rescan can reach it
	close(hold)
	waitWithin(t, &out, "the pass over the whole logout set", 5*time.Second)
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if tries["x"] < 3 {
		t.Fatalf("the later logout of x was never reached (tries %d); the rescan skipped it:\n%s", tries["x"], out.String())
	}
	// The unreachable end reset x's backoff and its first-failure guidance, so the next failure says the
	// remedy again and does not count on from the first.
	if n := strings.Count(out.String(), "to end its live sessions here at once"); n != 2 {
		t.Fatalf("the by-hand guidance was said %d times, want 2 (before and after the unreachable end):\n%s", n, out.String())
	}
}

// A logout extended while its retry waits is retried to its new Until, not
// dropped at the old one (Task 9 review I1r1, narrower form).
func TestAFailedLogoutExtendedWhileItWaitsIsStillRetried(t *testing.T) {
	was := logoutRetryFirst
	logoutRetryFirst = 300 * time.Millisecond
	t.Cleanup(func() { logoutRetryFirst = was })
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	var mu sync.Mutex
	tries := 0
	r := &runner{brk: &broker.Broker{}, m: metrics.New(prometheus.NewRegistry()), followed: make(chan store.Revocation, 1),
		logouts: store.NewLogoutSet(time.Now)}
	r.openLogoutQueue()
	r.taking.Store(true)
	r.reach = func(_ context.Context, l store.Logout) (broker.RevokeReport, error) {
		mu.Lock()
		defer mu.Unlock()
		if tries++; tries == 1 {
			return broker.RevokeReport{}, fmt.Errorf("%w: no quorum", store.ErrUnavailable)
		}
		return broker.RevokeReport{TokenKeys: 1}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.reachFollowed(ctx) }()
	defer func() { cancel(); <-done }()
	short := store.LogoutEntry{Logout: store.Logout{Key: "e", At: time.Now(), Origin: "origin-e"},
		Until: time.Now().Add(150 * time.Millisecond)}
	r.logouts.Put(short)
	r.followLogout(short)
	waitUntil(t, "the first reach", func() bool { mu.Lock(); defer mu.Unlock(); return tries == 1 })
	long := short
	long.Until = time.Now().Add(time.Hour)
	r.logouts.Put(long) // a later logout of the same session: the set keeps the later Until
	waitUntil(t, "the retry, past the first Until", func() bool { mu.Lock(); defer mu.Unlock(); return tries == 2 })
}
