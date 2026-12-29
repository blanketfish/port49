package port49d

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/secretref"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/token"
)

// reloadRig is a broker built from its files as port49d builds it, with a
// reloader over it on a clock the test moves, and stderr captured.
type reloadRig struct {
	cfg config.Config
	b   *broker.Broker
	m   *metrics.Metrics
	st  *memory.Store
	r   *reloader
	out *syncBuffer
	now time.Time
}

func newReloadRig(t *testing.T, policyBody string) *reloadRig {
	t.Helper()
	rig := &reloadRig{out: &syncBuffer{}, now: time.Now().Truncate(time.Second)}
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = io.Discard
	rig.cfg = brokerConfig(t, policyBody)
	rig.cfg.Broker.PolicyWatchInterval = time.Second
	rig.cfg.Policy.WatchInterval = time.Second
	rig.cfg.MaxRemovedPercent, rig.cfg.MaxConnectionChanges = 10, 3 // config.Load's defaults
	// safeDir: the inventory is read behind the policy file's fence.
	rig.cfg.InventoryFile = filepath.Join(safeDir(t), "inventory.yaml")
	if err := os.WriteFile(rig.cfg.InventoryFile, []byte("devices: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rig.st = memory.New(rig.clock)
	rig.m = metrics.New(prometheus.NewRegistry())
	_, b, err := buildBroker(rig.cfg, "inventory_file "+rig.cfg.InventoryFile, rig.st, seedMinter(), decision.NewJSONLines(io.Discard), rig.m)
	if err != nil {
		t.Fatal(err)
	}
	rig.b = b
	b.Now = rig.clock
	rig.r = newReloader(rig.cfg, b.Policy, b.Log, b.Refresh, rig.m, rig.clock)
	return rig
}

func (rig *reloadRig) clock() time.Time { return rig.now }

// write replaces the policy file's content.
func (rig *reloadRig) write(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(rig.cfg.Broker.PolicyFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// with runs fn with port49d's stderr captured in rig.out.
func (rig *reloadRig) with(fn func()) {
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = rig.out
	fn()
	// The fail-closed report a swap or expiry pass asked for is said off
	// this goroutine; what the test reads next includes it.
	rig.r.failClosed.wait()
}

// swapTo puts body in force as the watch does: written, then two polls
// that agree, whose reload runs the first refresh pass.
func swapTo(t *testing.T, rig *reloadRig, body string) {
	t.Helper()
	rig.write(t, body)
	rig.pollTwice()
}

// mintUnder mints alice a token for leaf1 through a second broker on
// rig.st holding body: another replica, still on a policy this one
// replaced (plan 7e, Ruling 8). It returns the login token.
func mintUnder(t *testing.T, rig *reloadRig, body string) string {
	t.Helper()
	cfg := rig.cfg
	b := *cfg.Broker
	b.PolicyFile = filepath.Join(safeDir(t), "policy.yaml")
	if err := os.WriteFile(b.PolicyFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Broker = &b
	cfg.Policy = &config.PolicyConfig{File: b.PolicyFile, WatchInterval: cfg.Policy.WatchInterval}
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = io.Discard
	minter := token.NewMinter(rig.st, decision.NewJSONLines(io.Discard), rand.Reader,
		token.TagKey([]byte("late-replica-key")), rig.clock, 8)
	srv, other, err := buildBroker(cfg, "inventory_file "+cfg.InventoryFile, rig.st, minter,
		decision.NewJSONLines(io.Discard), metrics.New(prometheus.NewRegistry()))
	if err != nil {
		t.Fatal(err)
	}
	other.Now = rig.clock
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()
	return mint(t, ln.Addr().String(), filepath.Dir(cfg.Broker.ClientCAFile), "leaf1")
}

// runFirstPass runs the reloader's refresh at the instant of the swap, and
// runSettlePass at the settle pass's due time.
func runFirstPass(t *testing.T, rig *reloadRig) {
	t.Helper()
	rig.with(func() { rig.r.refresh(context.Background()) })
}

func runSettlePass(t *testing.T, rig *reloadRig) {
	t.Helper()
	if rig.r.settle.IsZero() {
		t.Fatal("no settle pass is owed")
	}
	rig.now = rig.r.settle
	rig.with(func() { rig.r.refresh(context.Background()) })
}

// tokenStillRedeemable reports whether rig.st still holds tok for alice on
// leaf1, unexpired.
func tokenStillRedeemable(t *testing.T, rig *reloadRig, tok string) bool {
	t.Helper()
	toks, err := rig.st.Candidates(context.Background(), store.TokenKey{NAS: "leaf1", Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range toks {
		if string(c.Secret) == tok {
			return true
		}
	}
	return false
}

// A context alice holds on leaf1, as a redemption writes it, naming a blob the
// policy in force would not compile.
func (rig *reloadRig) aliceLoggedIn(t *testing.T) store.ContextKey {
	t.Helper()
	ctx := context.Background()
	k := store.ContextKey{NAS: "leaf1", Username: "alice"}
	if err := rig.st.PutContext(ctx, k, store.Context{CtxID: "c1", Principal: "user:alice@example.com",
		Username: "alice", PrivLvl: 15, BlobHash: "sha256:before"}, 12*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := rig.st.IndexContext(ctx, "user:alice@example.com", "", "", store.ContextRef{NAS: "leaf1", Username: "alice"},
		12*time.Hour); err != nil {
		t.Fatal(err)
	}
	return k
}

// A reloader with no broker in the process keeps one prior, the policy in
// force: no refresh pass reads them, and every policy it ever loaded would
// otherwise stay in memory for the process's life (task 14 review I-1).
func TestAReloaderWithNoBrokerKeepsOnePrior(t *testing.T) {
	rig := newReloadRig(t, showOnly)
	rig.r.pass = nil
	for range 50 {
		rig.now = rig.now.Add(time.Second)
		rig.r.swap(rig.b.Policy.Load(), keyBuild{})
		rig.r.refresh(context.Background())
	}
	if len(rig.r.priors) != 1 || rig.r.priors[0].Policy != rig.b.Policy.Load() || !rig.r.priors[0].At.Equal(rig.now) {
		t.Fatalf("%d priors after 50 swaps with no broker, want the one in force", len(rig.r.priors))
	}
}

const showOnly = `
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: readonly, permit: [show **]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
` + runKeys

// An edit is loaded once two reads in a row agree on it, so a file an editor
// is still writing is never loaded half-way; then it is in force, said, and
// counted.
func TestAPolicyEditIsLoadedOnceTwoReadsAgree(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	before := rig.b.Policy.Load().Source
	rig.write(t, showOnly)
	rig.with(func() { rig.r.poll(context.Background()) })
	if rig.b.Policy.Load().Source != before {
		t.Fatal("one read of a new file must not load it")
	}
	rig.with(func() { rig.r.poll(context.Background()) })
	if got := rig.b.Policy.Load().Source; got != engine.HashOf([]byte(showOnly)) {
		t.Fatalf("the second agreeing read loads it: bundle %s", got)
	}
	if n := testutil.ToFloat64(rig.m.PolicyReloads.WithLabelValues("applied")); n != 1 {
		t.Fatalf("port49_policy_reloads_total{outcome=applied} = %v", n)
	}
	if want := "port49d: policy reloaded (file changed): " + engine.HashOf([]byte(showOnly)) + " replaces " + before +
		" (bundle " + rig.b.Policy.Load().Bundle + ")"; !strings.Contains(rig.out.String(), want) {
		t.Fatalf("stderr %q, want %q", rig.out.String(), want)
	}
}

// A typo never takes the fleet down: a file that does not load is refused, the
// policy in force keeps serving, the refusal is said once with the reason and
// the bundle still serving, and port49_policy_file_refused holds at 1 until
// the file is put back.
func TestAPolicyThatDoesNotLoadIsRefusedAndTheOldOneServes(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	before := rig.b.Policy.Load().Source
	rig.write(t, strings.Replace(minimalPolicy, "privilege: admin", "privilege: root", 1))
	for i := 0; i < 5; i++ {
		rig.with(func() { rig.r.poll(context.Background()) })
	}
	if rig.b.Policy.Load().Source != before {
		t.Fatal("a refused file must leave the policy in force")
	}
	if n := testutil.ToFloat64(rig.m.PolicyReloads.WithLabelValues("refused")); n != 1 {
		t.Fatalf("a refusal is counted once per content, got %v", n)
	}
	if testutil.ToFloat64(rig.m.PolicyFileRefused) != 1 {
		t.Fatal("port49_policy_file_refused must be 1 while the file on disk is refused")
	}
	out := rig.out.String()
	if strings.Count(out, "refused") != 1 || !strings.Contains(out, "still serving "+before) ||
		!strings.Contains(out, `"root" is not a privilege level`) || !strings.Contains(out, rig.cfg.Broker.PolicyFile) {
		t.Fatalf("stderr: %q", out)
	}
	rig.write(t, minimalPolicy)
	rig.with(func() { rig.r.poll(context.Background()) })
	if testutil.ToFloat64(rig.m.PolicyFileRefused) != 0 || !strings.Contains(rig.out.String(), "is the policy in force again") {
		t.Fatalf("a file put back clears the alarm: %q", rig.out.String())
	}
}

// A policy file whose platform_set line is gone is refused like any other bad edit: the policy in force keeps
// serving, and the one line says what is missing and what to write. A start on the same bytes is refused with the same
// words, so a port49d restarted onto a file with no line does not start and says why (the new binary's first start
// after an upgrade, for a policy written before the line was required).
func TestAPolicyWithNoPlatformSetIsRefusedAtAReloadAndAtAStart(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	before := rig.b.Policy.Load().Source
	noPin := strings.Replace(minimalPolicy, "platform_set: 1.4.0\n", "", 1)
	if noPin == minimalPolicy {
		t.Fatal("the test policy names no platform_set to remove")
	}
	rig.write(t, noPin)
	for i := 0; i < 3; i++ {
		rig.with(func() { rig.r.poll(context.Background()) })
	}
	if rig.b.Policy.Load().Source != before {
		t.Fatal("a refused file must leave the policy in force")
	}
	out := rig.out.String()
	if strings.Count(out, "refused") != 1 || !strings.Contains(out, "still serving "+before) ||
		!strings.Contains(out, "platform_set is missing") || !strings.Contains(out, "platform_set: "+platform.DefaultSet) {
		t.Fatalf("stderr: %q", out)
	}
	// A set port49 does not have is refused the same way, and the policy in force stays.
	rig.write(t, strings.Replace(minimalPolicy, "platform_set: 1.4.0\n", "platform_set: 9.0.0\n", 1))
	for i := 0; i < 3; i++ {
		rig.with(func() { rig.r.poll(context.Background()) })
	}
	if rig.b.Policy.Load().Source != before ||
		!strings.Contains(rig.out.String(), "Set 9.0.0 is from a newer port49, so upgrade this program first") {
		t.Fatalf("a set port49 does not have: stderr: %q", rig.out.String())
	}
	_, err := startPolicy(rig.cfg, []byte(noPin), "inventory_file x")
	if err == nil || !strings.Contains(err.Error(), "platform_set is missing") ||
		!strings.Contains(err.Error(), "platform_set: "+platform.DefaultSet) || !strings.Contains(err.Error(), rig.cfg.Broker.PolicyFile) {
		t.Fatalf("a start on a file with no platform_set: %v", err)
	}
}

// SIGHUP loads at once, with no second read, and says when nothing changed.
func TestSIGHUPLoadsAtOnce(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	if n := testutil.ToFloat64(rig.m.PolicyReloads.WithLabelValues("unchanged")); n != 1 ||
		!strings.Contains(rig.out.String(), "port49d: policy reload (SIGHUP): broker.policy_file unchanged") {
		t.Fatalf("unchanged %v, stderr %q", n, rig.out.String())
	}
	rig.write(t, showOnly)
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	if rig.b.Policy.Load().Source != engine.HashOf([]byte(showOnly)) {
		t.Fatal("SIGHUP puts the file in force at once")
	}
}

// A reload is carried into every live context at once, and again
// the settle pass later for a login that was in flight across the swap
// (plan 4b). The line after it says what the refresh did.
func TestAReloadRefreshesLiveContextsAndSchedulesTheSettlePass(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	k := rig.aliceLoggedIn(t)
	rig.write(t, showOnly)
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	c, err := rig.st.GetContext(context.Background(), k)
	if err != nil || c.BlobHash == "sha256:before" || c.CtxID != "c1" || !c.RevokedAt.IsZero() || c.MaxPrivilege != 0 {
		t.Fatalf("alice's context takes the new policy in place: %+v %v", c, err)
	}
	if !rig.r.due.Equal(rig.now.Add(settleAfter(rig.r.interval))) {
		t.Fatalf("the settle pass is due at %v, got %v", rig.now.Add(settleAfter(rig.r.interval)), rig.r.due)
	}
	if !strings.Contains(rig.out.String(), "port49d: policy refresh: 1 live context(s) updated, 0 revoked") {
		t.Fatalf("stderr: %q", rig.out.String())
	}
	// A login in flight across the swap may still write the superseded
	// answer, so the reload is pending until the settle pass completes.
	if testutil.ToFloat64(rig.m.PolicyRefreshPending) != 1 {
		t.Fatal("port49_policy_refresh_pending must hold at 1 until the settle pass completes")
	}
	rig.now = rig.now.Add(settleAfter(rig.r.interval))
	rig.with(func() { rig.r.refresh(context.Background()) })
	if testutil.ToFloat64(rig.m.PolicyRefreshPending) != 0 || !rig.r.due.IsZero() {
		t.Fatalf("the settle pass clears the gauge, and nothing is due: due %v", rig.r.due)
	}
}

// A grant's expiry is settled as a reload is: a redemption in flight across
// the expiry pass may write the expired grant after the pass visited its
// context, so the pass runs again settleAfter later, and the expiry is
// pending until it completes.
func TestAnExpiryPassIsSettled(t *testing.T) {
	lapse := time.Now().Add(time.Hour).Truncate(time.Second)
	rig := newReloadRig(t, strings.Replace(minimalPolicy, "roles: [r]}", "roles: [r], expires: "+
		lapse.UTC().Format(time.RFC3339)+"}", 1))
	rig.now = lapse
	rig.with(func() { rig.r.refresh(context.Background()) })
	if !rig.r.due.Equal(lapse.Add(settleAfter(rig.r.interval))) || testutil.ToFloat64(rig.m.PolicyRefreshPending) != 1 {
		t.Fatalf("the expiry pass is settled 30s later and pending until then: due %v", rig.r.due)
	}
	rig.now = lapse.Add(settleAfter(rig.r.interval))
	rig.with(func() { rig.r.refresh(context.Background()) })
	if !rig.r.due.IsZero() || testutil.ToFloat64(rig.m.PolicyRefreshPending) != 0 {
		t.Fatalf("the settle pass clears it: due %v", rig.r.due)
	}
}

// gaugeStore reads port49_policy_refresh_pending as the pass reaches the
// contexts.
type gaugeStore struct {
	store.Store
	m    *metrics.Metrics
	seen *float64
}

func (g gaugeStore) ActivePrincipals(ctx context.Context) ([]string, error) {
	*g.seen = testutil.ToFloat64(g.m.PolicyRefreshPending)
	return g.Store.ActivePrincipals(ctx)
}

// From a grant's expiry a live context may still hold the expired grant, so
// port49_policy_refresh_pending is 1 from that instant, while the expiry pass
// runs, not only once it has finished (final review m4).
func TestAnExpiryIsPendingWhileItsPassRuns(t *testing.T) {
	lapse := time.Now().Add(time.Hour).Truncate(time.Second)
	rig := newReloadRig(t, strings.Replace(minimalPolicy, "roles: [r]}", "roles: [r], expires: "+
		lapse.UTC().Format(time.RFC3339)+"}", 1))
	seen := -1.0
	rig.b.Store = gaugeStore{Store: rig.st, m: rig.m, seen: &seen}
	rig.now = lapse
	rig.with(func() { rig.r.refresh(context.Background()) })
	if seen != 1 {
		t.Fatalf("port49_policy_refresh_pending during the expiry pass = %v", seen)
	}
}

// The next expiry is scheduled from the instant the pass judged at
// (RefreshReport.At), not from port49d's clock after it: an expiry between the
// two is one no context was judged after, so it is due at once.
func TestAnExpiryAfterThePassJudgedIsDueAtOnce(t *testing.T) {
	lapse := time.Now().Add(time.Hour).Truncate(time.Second)
	rig := newReloadRig(t, strings.Replace(minimalPolicy, "roles: [r]}", "roles: [r], expires: "+
		lapse.UTC().Format(time.RFC3339)+"}", 1))
	judged := lapse.Add(-time.Minute)
	rig.b.Now = func() time.Time { return judged }
	rig.now = lapse.Add(time.Minute)
	rig.with(func() { rig.r.refresh(context.Background()) })
	if !rig.r.due.Equal(lapse) {
		t.Fatalf("the expiry the pass judged before is due at once: due %v, want %v", rig.r.due, lapse)
	}
	if len(rig.r.priors) != 1 || !rig.r.priors[0].At.Equal(judged) {
		t.Fatalf("the next span starts where the pass judged: %+v", rig.r.priors)
	}
}

// failingStore stops a refresh at its first index read.
type failingStore struct{ store.Store }

func (failingStore) ActivePrincipals(context.Context) ([]string, error) {
	return nil, errors.New("store: connection refused")
}

// The store down during a reload: the new policy is in force for every mint
// at once, the refresh says how far it got and when it tries again, and the
// retry finishes the job once the store is back.
func TestARefreshTheStoreStopsIsRetried(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	k := rig.aliceLoggedIn(t)
	rig.b.Store = failingStore{rig.st}
	rig.write(t, showOnly)
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	if rig.b.Policy.Load().Source != engine.HashOf([]byte(showOnly)) {
		t.Fatal("the policy is in force whether or not the refresh finished")
	}
	if !strings.Contains(rig.out.String(), "port49d: policy refresh stopped") ||
		!strings.Contains(rig.out.String(), "trying again in 30s") || !rig.r.due.Equal(rig.now.Add(refreshRetry)) {
		t.Fatalf("due %v, stderr %q", rig.r.due, rig.out.String())
	}
	if testutil.ToFloat64(rig.m.PolicyRefreshPending) != 1 {
		t.Fatal("port49_policy_refresh_pending must be 1 while a context may hold the old policy")
	}
	// The policy it replaced was in force until the swap; the retry judges
	// its tokens over that span and no further (broker.Prior).
	if len(rig.r.priors) != 2 || !rig.r.priors[0].Until.Equal(rig.now) || !rig.r.priors[1].Until.IsZero() {
		t.Fatalf("priors: %+v", rig.r.priors)
	}
	rig.b.Store = rig.st
	rig.now = rig.now.Add(refreshRetry)
	rig.with(func() { rig.r.refresh(context.Background()) })
	if c, _ := rig.st.GetContext(context.Background(), k); c.BlobHash == "sha256:before" {
		t.Fatalf("the retry refreshes the context: %+v", c)
	}
	if testutil.ToFloat64(rig.m.PolicyRefreshPending) != 0 ||
		!strings.Contains(rig.out.String(), "port49d: policy refresh finished: 1 live context(s) updated") {
		t.Fatalf("the pass that completes after a stop says so and clears the gauge: %q", rig.out.String())
	}
}

// A scheduled pass the store stops, with no swap before it — a grant's expiry
// — raises port49_policy_refresh_pending too: a live context may still hold
// the expired grant.
func TestAScheduledRefreshTheStoreStopsIsPending(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	rig.aliceLoggedIn(t)
	rig.b.Store = failingStore{rig.st}
	rig.with(func() { rig.r.refresh(context.Background()) })
	if testutil.ToFloat64(rig.m.PolicyRefreshPending) != 1 || !rig.r.due.Equal(rig.now.Add(refreshRetry)) {
		t.Fatalf("due %v, stderr %q", rig.r.due, rig.out.String())
	}
}

// The watch loads the bytes its two reads agreed on, not a third read: an
// editor that begins writing again between them must not have its half-written
// file loaded (pre-flight S2). Here the file on disk is already torn by the
// time the agreed version is loaded.
func TestTheWatchLoadsTheBytesItsReadsAgreedOn(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	rig.write(t, showOnly[:len(showOnly)/2])
	rig.with(func() {
		rig.r.load(context.Background(), "file changed", []byte(showOnly), engine.HashOf([]byte(showOnly)), nil)
	})
	if got := rig.b.Policy.Load().Source; got != engine.HashOf([]byte(showOnly)) {
		t.Fatalf("bundle %s: the agreed bytes are what is loaded", got)
	}
}

// Whoever can write the policy decides every operator's access, so a file
// someone else could have written is refused at a reload as at start: the
// policy in force keeps serving, the refusal is said once and counted, and
// putting the mode right is a change the watch sees (spec §5.1.3).
func TestAPolicyFileOthersCouldWriteIsRefusedAtAReload(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	before := rig.b.Policy.Load().Source
	rig.write(t, showOnly)
	if err := os.Chmod(rig.cfg.Broker.PolicyFile, 0o622); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		rig.with(func() { rig.r.poll(context.Background()) })
	}
	if rig.b.Policy.Load().Source != before || testutil.ToFloat64(rig.m.PolicyFileRefused) != 1 ||
		testutil.ToFloat64(rig.m.PolicyReloads.WithLabelValues("refused")) != 1 {
		t.Fatalf("an unsafe file is refused once and the policy in force serves: %q", rig.out.String())
	}
	if strings.Count(rig.out.String(), "writable by others") != 1 {
		t.Fatalf("stderr: %q", rig.out.String())
	}
	if err := os.Chmod(rig.cfg.Broker.PolicyFile, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		rig.with(func() { rig.r.poll(context.Background()) })
	}
	if rig.b.Policy.Load().Source != engine.HashOf([]byte(showOnly)) || testutil.ToFloat64(rig.m.PolicyFileRefused) != 0 {
		t.Fatalf("the file with its mode put right loads: %q", rig.out.String())
	}
}

// A refusal is one line, as every port49d line is: a YAML error's own lines
// are joined into it.
func TestARefusalIsOneLine(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	rig.write(t, strings.Replace(minimalPolicy, "token_ttl: 60s", "token_ttl: nope", 1))
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	out := strings.TrimSuffix(rig.out.String(), "\n")
	if strings.Contains(out, "\n") || !strings.Contains(out, "refused;") ||
		!strings.Contains(out, "found text where a duration with its unit, such as 60s, belongs") {
		t.Fatalf("stderr: %q", rig.out.String())
	}
}

// A grant's expiry is a scheduled refresh (policy.NextChange).
func TestTheRefreshIsScheduledAtTheNextGrantExpiry(t *testing.T) {
	lapse := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	rig := newReloadRig(t, strings.Replace(minimalPolicy, "roles: [r]}", "roles: [r], expires: "+
		lapse.UTC().Format(time.RFC3339)+"}", 1))
	if !rig.r.due.Equal(lapse) {
		t.Fatalf("due %v, want the expiry %v", rig.r.due, lapse)
	}
}

// run takes SIGHUP from its channel and returns when its context ends.
func TestTheReloaderRunsOnSIGHUPUntilCancelled(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = rig.out
	ctx, cancel := context.WithCancel(context.Background())
	hup := make(chan os.Signal, 1)
	done := make(chan struct{})
	go func() { rig.r.run(ctx, hup); close(done) }()
	hup <- syscall.SIGHUP
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(rig.out.String(), "(SIGHUP)") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return when its context ended")
	}
	if !strings.Contains(rig.out.String(), "port49d: policy reload (SIGHUP)") {
		t.Fatalf("stderr: %q", rig.out.String())
	}
}

// conflictingStore loses every compare-and-set a refresh makes, as a context
// a login writes to on every attempt would.
type conflictingStore struct{ store.Store }

func (conflictingStore) SetContextPolicy(context.Context, store.ContextKey, uint64, store.ContextPolicy) error {
	return store.ErrConflict
}

// A pass that visited every context but found one still changing did not
// stop, and the store is not down: the line says which, so it is not read at
// 3am as an outage.
func TestABusyContextIsSaidAsBusyNotAsAStop(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	rig.aliceLoggedIn(t)
	rig.b.Store = conflictingStore{rig.st}
	rig.write(t, showOnly)
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	out := rig.out.String()
	if strings.Contains(out, "stopped") || !strings.Contains(out, "1 context(s) still changing after every attempt") ||
		!strings.Contains(out, "trying them again in 30s") || !rig.r.due.Equal(rig.now.Add(refreshRetry)) ||
		testutil.ToFloat64(rig.m.PolicyRefreshPending) != 1 {
		t.Fatalf("due %v, stderr %q", rig.r.due, out)
	}
}

// A token pass that met a policy swapped in after it began is said as that,
// not as busy contexts that do not exist.
func TestASwapDuringThePassIsSaidAsASwap(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	rig.r.pass = func(context.Context, []broker.Prior) (broker.RefreshReport, error) {
		return broker.RefreshReport{}, fmt.Errorf("deleting superseded tokens: %w", broker.ErrPolicySwapped)
	}
	rig.write(t, showOnly)
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	out := rig.out.String()
	if strings.Contains(out, "still changing") || !strings.Contains(out, "the policy in force changed during the pass") ||
		!strings.Contains(out, "trying again in 30s") || !rig.r.due.Equal(rig.now.Add(refreshRetry)) {
		t.Fatalf("due %v, stderr %q", rig.r.due, out)
	}
}

// A pass cut short because port49d is shutting down says nothing: "trying
// again in 30s" from a process that is exiting is a line to chase for nothing.
func TestAPassCancelledAtShutdownSaysNothing(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	rig.b.Store = failingStore{rig.st}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rig.with(func() { rig.r.refresh(ctx) })
	if rig.out.String() != "" {
		t.Fatalf("stderr: %q", rig.out.String())
	}
}

// A file that changes at every read — two tools fighting over it, or a
// templater stamping the time — never has two reads agree, so it never
// loads. That is said, once, and held in port49_policy_file_refused, rather
// than left for an operator to believe the edit is live.
func TestAFileThatNeverStopsChangingIsSaid(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	for i := 0; i < 2*stillChangingAfter; i++ {
		rig.write(t, fmt.Sprintf("# written %d\n%s", i, showOnly))
		rig.with(func() { rig.r.poll(context.Background()) })
	}
	if n := strings.Count(rig.out.String(), "has changed at each of the last"); n != 1 ||
		testutil.ToFloat64(rig.m.PolicyFileRefused) != 1 {
		t.Fatalf("said %d times: %q", n, rig.out.String())
	}
	for i := 0; i < 2; i++ {
		rig.with(func() { rig.r.poll(context.Background()) })
	}
	if rig.b.Policy.Load().Source == engine.HashOf([]byte(minimalPolicy)) || testutil.ToFloat64(rig.m.PolicyFileRefused) != 0 {
		t.Fatalf("a file that settles loads and clears the alarm: %q", rig.out.String())
	}
}

// A read that differs once and then finds the policy in force again — a
// file missing for a moment during a ConfigMap swap — is a blip, not a file
// that never settles: blips days apart must not add up to a false alarm.
func TestBlipsBetweenReadsOfThePolicyInForceRaiseNoAlarm(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	for i := 0; i < stillChangingAfter+1; i++ {
		rig.write(t, fmt.Sprintf("# blip %d\n%s", i, minimalPolicy))
		rig.with(func() { rig.r.poll(context.Background()) })
		rig.write(t, minimalPolicy)
		rig.with(func() { rig.r.poll(context.Background()) })
	}
	if strings.Contains(rig.out.String(), "has changed at each of the last") ||
		testutil.ToFloat64(rig.m.PolicyFileRefused) != 0 {
		t.Fatalf("blips raised the alarm: %q", rig.out.String())
	}
}

// A policy file deleted — or missing for a moment under a careless symlink
// swap — is refused like one that does not load: the policy in force keeps
// serving, and the refusal is said once.
func TestADeletedPolicyFileIsRefusedAndTheOldOneServes(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	before := rig.b.Policy.Load().Source
	if err := os.Remove(rig.cfg.Broker.PolicyFile); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		rig.with(func() { rig.r.poll(context.Background()) })
	}
	if rig.b.Policy.Load().Source != before || testutil.ToFloat64(rig.m.PolicyFileRefused) != 1 ||
		strings.Count(rig.out.String(), "refused") != 1 || !strings.Contains(rig.out.String(), "no such file") {
		t.Fatalf("stderr: %q", rig.out.String())
	}
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	if rig.b.Policy.Load().Source != before || testutil.ToFloat64(rig.m.PolicyReloads.WithLabelValues("refused")) != 2 {
		t.Fatalf("a SIGHUP with the file gone is refused too: %q", rig.out.String())
	}
}

// A file made unsafe with its content unchanged is refused all the same: it
// is the mode that says who could write the next edit.
func TestAPolicyFileMadeUnsafeInPlaceIsRefused(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	if err := os.Chmod(rig.cfg.Broker.PolicyFile, 0o622); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		rig.with(func() { rig.r.poll(context.Background()) })
	}
	if testutil.ToFloat64(rig.m.PolicyFileRefused) != 1 || strings.Count(rig.out.String(), "writable by others") != 1 {
		t.Fatalf("stderr: %q", rig.out.String())
	}
	if err := os.Chmod(rig.cfg.Broker.PolicyFile, 0o600); err != nil {
		t.Fatal(err)
	}
	rig.with(func() { rig.r.poll(context.Background()) })
	if testutil.ToFloat64(rig.m.PolicyFileRefused) != 0 || !strings.Contains(rig.out.String(), "is the policy in force again") {
		t.Fatalf("stderr: %q", rig.out.String())
	}
}

// With no policy SIGHUP does not end port49d, whose default action would take device AAA down, and says that the
// inventory and the device keys are the ones from the start: a removed device is still answered.
func TestRunWithNoPolicySaysWhatSIGHUPDoesNotReload(t *testing.T) {
	var out syncBuffer
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = &out
	cfgPath := writeRunConfig(t, brokerConfig(t, minimalPolicy).Broker)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(raw[:strings.Index(string(raw), "\nbroker:")+1], runDaemonKeys...), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	defer func() {
		cancel()
		<-done
	}()
	waitFor(t, &out, "port49d: listening on ")
	// The metrics address said is the one bound, as for the other listeners:
	// `:0` says nothing about which port to scrape.
	m := regexp.MustCompile(`metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())
	if m == nil || strings.HasSuffix(m[1], ":0") {
		t.Fatalf("stderr: %q", out.String())
	}
	resp, err := http.Get("http://" + m[1] + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the metrics address said is not the one serving: %v %v", resp, err)
	}
	resp.Body.Close()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, &out, "port49d: SIGHUP: the inventory file and the TACACS+ keys were not reloaded, because the config has no "+
		"`broker:` or `policy:` block. port49d still answers a device you removed from the inventory. To load both, run "+
		"`port49d check-config`, then restart port49d (with the memory store, a restart ends every session)\n")
}

// An operator withdrawing a compromised grant reads the summary line and
// stops. On a platform that never asks about a command (Junos, spec §13
// decision 21) the live shell keeps its access until logout, so the line says
// how many contexts that is; with none, it says nothing extra.
func TestTheSummarySaysWhatASessionOnlyPlatformKeeps(t *testing.T) {
	got := summary(broker.RefreshReport{Revoked: 3, Unreached: 1})
	if !strings.Contains(got, "3 revoked") ||
		!strings.Contains(got, "1 of them on platforms that do not authorize commands keep their live session "+
			"until logout") {
		t.Fatalf("summary: %q", got)
	}
	if got := summary(broker.RefreshReport{Revoked: 3}); strings.Contains(got, "until logout") {
		t.Fatalf("summary: %q", got)
	}
}

// Task 12 m3, end to end: with a named pipe swapped in at port49d.yaml's path
// after start, SIGHUP still reloads the policy, and shutdown still returns,
// so the spool drains rather than waiting on the reloader for good.
func TestRunDrainsAfterSIGHUPWithANamedPipeAsItsConfig(t *testing.T) {
	var out syncBuffer
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = &out
	cfgPath := writeRunConfig(t, brokerConfig(t, minimalPolicy).Broker)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	stopped := false
	defer func() {
		if !stopped {
			cancel()
			<-done
		}
	}()
	waitFor(t, &out, "port49d: listening on ")
	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(cfgPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, &out, "the inventory limits are not re-read from "+cfgPath)
	waitFor(t, &out, "port49d: policy reload (SIGHUP)")
	cancel() // what SIGTERM does to run's context
	select {
	case <-done:
		stopped = true
	case <-time.After(10 * time.Second):
		t.Fatalf("shutdown did not return: %s", out.String())
	}
}

// Task 10: a device admission refuses is the operator's 3am signal in three
// places, all said at start: its own stderr line with why, the listening
// line's admitted count, which leaves it out, and the gauge.
func TestRunSaysARefusedDeviceAtStart(t *testing.T) {
	var out syncBuffer
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = &out
	cfgPath := writeRunConfig(t, brokerConfig(t, minimalPolicy).Broker)
	if err := os.WriteFile(filepath.Join(filepath.Dir(cfgPath), "inventory.yaml"), []byte(`
devices:
  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}
  - {name: leaf2, platform: arista_eos, addresses: [10.9.9.9]}
key_groups:
  - {match: {cidr: 127.0.0.0/8}, key_ref: k}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	defer func() {
		cancel()
		<-done
	}()
	waitFor(t, &out, "port49d: listening on ")
	if !strings.Contains(out.String(), "port49d: admission: device leaf2 (arista_eos) is refused: ") {
		t.Fatalf("the refused device was not named at start: %s", out.String())
	}
	if !regexp.MustCompile(`port49d: listening on \S+, metrics on \S+, 1 devices admitted\n`).MatchString(out.String()) {
		t.Fatalf("the listening line does not count one admitted device: %s", out.String())
	}
	m := regexp.MustCompile(`metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("stderr: %q", out.String())
	}
	resp, err := http.Get("http://" + m[1] + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^port49_devices_admission_refused 1$`).Match(body) {
		t.Fatalf("port49_devices_admission_refused is not 1:\n%s", body)
	}
}

// A policy edit that would quarantine more than inventory.max_removed_percent
// of the devices in service is refused: the policy in force keeps serving,
// the alarm is up, and the line names the cause and the remedy, and says
// the refused file is still on disk and a restart would load it unguarded
// (decision 34; pre-flight I4). With the bound off it applies, and the
// device is quarantined live.
func TestAReloadThatQuarantinesTheFleetIsRefused(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	before := rig.b.Policy.Load().Source
	rig.write(t, unmappedLevel+strings.Replace(minimalPolicy, "privilege: admin", "privilege: unmapped", 1))
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	if rig.b.Policy.Load().Source != before {
		t.Fatal("a reload quarantining the whole fleet was applied")
	}
	if testutil.ToFloat64(rig.m.PolicyFileRefused) != 1 {
		t.Fatal("port49_policy_file_refused")
	}
	if out := rig.out.String(); !strings.Contains(out, "it quarantines 1: leaf1") ||
		!strings.Contains(out, "raise inventory.max_removed_percent") ||
		!strings.Contains(out, "is NOT what is serving: a restart of port49d would load it with no such bound") {
		t.Fatalf("stderr: %s", out)
	}
	rig.r.cfg.MaxRemovedPercent = 100
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	if _, q := rig.b.Policy.Load().Quarantined("leaf1", rig.now); !q {
		t.Fatal("with the bound off the reload applies and quarantines leaf1")
	}
}

// On port49-broker a reload refused for the bound tells a broker operator
// what a restart of port49-broker does with the refused file: the reload
// guard at a start holds that replica not ready against the bundle last
// judged, so a rollout onto it serves no mints; and the bound is raised in
// port49-broker.yaml (Task 15a review M-3). port49d's line is as it was.
func TestARefusalForTheBoundGivesTheBrokersConsequence(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	rig.r.proc = "port49-broker"
	rig.write(t, unmappedLevel+strings.Replace(minimalPolicy, "privilege: admin", "privilege: unmapped", 1))
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
	out := rig.out.String()
	if !strings.Contains(out, "port49-broker: policy reload (SIGHUP) refused") ||
		!strings.Contains(out, "is NOT what is serving: a restart of port49-broker holds that replica not ready "+
			"against the bundle last judged (and loads it unbounded when meta/judged has no policy), so a rollout "+
			"onto it serves no mints: revert or fix it now") ||
		!strings.Contains(out, "raise inventory.max_removed_percent in port49-broker.yaml and send SIGHUP") ||
		strings.Contains(out, "port49d") {
		t.Fatalf("stderr: %s", out)
	}
	both := refusalLine("port49-broker", &bundle.OverBound{}, true)
	if !strings.Contains(both, "the refused files are still on disk and are NOT what is serving: a restart of "+
		"port49-broker holds that replica not ready against the bundle last judged (and loads them unbounded when "+
		"meta/judged has no policy), so a rollout onto them serves no mints: revert or fix them now") {
		t.Fatalf("both files: %s", both)
	}
}

// A refused reload's line is redacted with the redactions of both the
// policy in force and the refused one before it reaches stderr, a log, and
// only then are its quoted values cut, so a cut never leaves a secret's
// head (spec §5.8; pre-flight I3): a quarantine's cause quotes policy text.
// The value is a Junos community, `community <c> {`: the pattern needs the
// brace past the cut, so a value cut first no longer matches and its
// secret's head would print (task 10 review M3).
func TestARefusedReloadsLineIsRedacted(t *testing.T) {
	pol := newReloadRig(t, minimalPolicy).b.Policy.Load()
	err := errors.New(`it quarantines 1: leaf1 (role r: "community ` + strings.Repeat("Hunter2", 9) + ` {")`)
	if cutFirst := platform.RedactQuoted(pol.Redactions(), oneLine(quotesCut{err})); !strings.Contains(cutFirst, "Hunter2") {
		t.Fatalf("the fixture does not tell the order apart: %s", cutFirst)
	}
	if line := refusalLine("port49d", err, false, pol, nil); strings.Contains(line, "Hunter2") || !strings.Contains(line, "leaf1") {
		t.Fatalf("%s", line)
	}
}

// What a start on a persistent store left unjudged is owed a pass: at
// once for a context still changing, at the next retry for one under an
// unheld key, with port49_policy_refresh_pending 1 until a pass completes
// (plan 7d; Rulings T12-a, T12-d).
func TestAStartThatLeftAContextOwesAPass(t *testing.T) {
	for _, c := range []struct {
		name string
		now  bool
		in   time.Duration
	}{{"still changing", true, 0}, {"under an unheld key", false, refreshRetry}} {
		t.Run(c.name, func(t *testing.T) {
			rig := newReloadRig(t, showOnly)
			rig.r.startLeft(c.now)
			if !rig.r.due.Equal(rig.now.Add(c.in)) || testutil.ToFloat64(rig.m.PolicyRefreshPending) != 1 {
				t.Fatalf("due %v (want %v from now), pending %v", rig.r.due.Sub(rig.now), c.in,
					testutil.ToFloat64(rig.m.PolicyRefreshPending))
			}
			rig.with(func() { rig.r.refresh(context.Background()) })
			if testutil.ToFloat64(rig.m.PolicyRefreshPending) != 0 || !strings.Contains(rig.out.String(),
				"policy refresh finished") {
				t.Fatalf("the owed pass: pending %v, said %q", testutil.ToFloat64(rig.m.PolicyRefreshPending),
					rig.out.String())
			}
		})
	}
}

// onSettled is told the policy in force by the settle pass that leaves
// nothing pending, and by no pass before it: the runner records meta/judged
// then, and only then (plan 7e, Ruling 7; pre-flight I2).
func TestOnlyASettledPassTellsOnSettled(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	var told []string
	rig.r.onSettled = func(pol *policy.Policy) { told = append(told, pol.Bundle) }
	swapTo(t, rig, showOnly)
	if len(told) != 0 {
		t.Fatalf("the first pass after a swap owes the settle pass, yet told %v", told)
	}
	runSettlePass(t, rig)
	if len(told) != 1 || told[0] != rig.b.Policy.Load().Bundle || testutil.ToFloat64(rig.m.PolicyRefreshPending) != 0 {
		t.Fatalf("told %v", told)
	}
	if len(rig.r.priors) != 1 || rig.r.priors[0].Policy != rig.b.Policy.Load() {
		t.Fatalf("the settled pass resets the priors to the policy in force: %+v", rig.r.priors)
	}
}

// The reload rig's helpers that name no Linux-only thing, here so the files
// that use them build wherever this one does (GOOS=darwin go vet).

const twoDevices = `devices:
  - {name: leaf1, platform: arista_eos, addresses: [10.0.0.1], key_ref: lab_key}
  - {name: leaf2, platform: arista_eos, addresses: [10.0.0.2], key_ref: lab_key}
`

// C3: the key-group move's inventories: with the block and unpinned
// devices, and without.
const withGroups = `devices:
  - {name: leaf1, platform: arista_eos, addresses: [10.0.0.1]}
  - {name: leaf2, platform: arista_eos, addresses: [10.0.0.2]}
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: lab_key}]
`
const withoutGroups = `devices:
  - {name: leaf1, platform: arista_eos, addresses: [10.0.0.1]}
  - {name: leaf2, platform: arista_eos, addresses: [10.0.0.2]}
`

const policyWithGroups = minimalPolicy + "key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: lab_key}]\n"

// mfaReloadPolicy: roles asking idp_mfa and a core scope asking
// hardware_key_touch share no method on a device with tier: core; on any other
// they compose (no scope asks there). bob's grant is the unrelated one a later
// edit revokes.
const mfaReloadPolicy = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
  - {name: core, match: {tier: core}, on_missing: include, security_log: true,
     per_login_mfa: {accept: [hardware_key_touch]}}
roles:
  - {name: r, privilege: admin, permit: ["**"], per_login_mfa: {accept: [idp_mfa]}}
  - {name: ro, privilege: readonly, permit: ["show **"], per_login_mfa: {accept: [idp_mfa]}}
subjects:
  - {name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}
  - {name: b, principal: ["user:bob@example.com"], username: bob, token_ttl: 60s}
grants:
  - {subject: s, scope: all_devices, roles: [r]}
  - {subject: b, scope: all_devices, roles: [ro]}
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: lab_key}]
` + runKeys

// A requirement whose accept holds no method this broker verifies (here none:
// no attestation roots, no human OIDC verifier) is said, naming the devices,
// at the broker's start and once at each swap that puts such a policy in
// force; neither refuses (decision 45 ruling 18; final review broker I3).
func TestAnUnverifiableRequirementIsSaidAtStartAndAtEachSwap(t *testing.T) {
	rig := newReloadRig(t, policyWithGroups)
	rig.r.mfaUnavailable = rig.b.MFAUnavailable
	rig.writeInventory(t, withoutGroups)
	rig.pollTwice()
	if strings.Contains(rig.out.String(), "per_login_mfa_unavailable") {
		t.Fatalf("said with no requirement in force:\n%s", rig.out.String())
	}
	touchOnly := strings.Replace(policyWithGroups, "{name: all_devices, match: {}}",
		"{name: all_devices, match: {}, per_login_mfa: {accept: [hardware_key_touch]}}", 1)
	swapTo(t, rig, touchOnly)
	if !strings.Contains(string(rig.b.Policy.Load().Raw()), "per_login_mfa") {
		t.Fatalf("the touch-only policy was not applied:\n%s", rig.out.String())
	}
	out := rig.out.String()
	if n := strings.Count(out, "per_login_mfa_unavailable"); n != 1 || !strings.Contains(out, "leaf1, leaf2") ||
		!strings.Contains(out, "[hardware_key_touch]") {
		t.Fatalf("the swap said it %d times, or without the devices and accept:\n%s", n, out)
	}
	rig.pollTwice() // nothing changed: nothing swapped, nothing said again
	if n := strings.Count(rig.out.String(), "per_login_mfa_unavailable"); n != 1 {
		t.Fatalf("said %d times for one policy:\n%s", n, rig.out.String())
	}

	// A start reads the inventory config.Load read (rig.cfg.Inventory: leaf1).
	var start syncBuffer
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = &start
	if _, _, err := buildBroker(rig.cfg, "inventory_file "+rig.cfg.InventoryFile, memory.New(time.Now), seedMinter(),
		decision.NewJSONLines(io.Discard), rig.m); err != nil {
		t.Fatalf("the start refused: %v", err)
	}
	if n := strings.Count(start.String(), "per_login_mfa_unavailable"); n != 1 || !strings.Contains(start.String(), ": leaf1;") {
		t.Fatalf("the start said it %d times, or without the devices:\n%s", n, start.String())
	}
}

// Ruling 18's line is said after the refresh pass, not before: the pass
// supersedes tokens a tightened requirement no longer covers, and the line is
// a walk over every subject and device that must not delay it (final
// re-review N4).
func TestTheUnverifiableLineIsSaidAfterTheRefreshPass(t *testing.T) {
	rig := newReloadRig(t, policyWithGroups)
	var mu sync.Mutex
	var order []string
	note := func(s string) { mu.Lock(); order = append(order, s); mu.Unlock() }
	pass := rig.r.pass
	rig.r.pass = func(ctx context.Context, priors []broker.Prior) (broker.RefreshReport, error) {
		note("pass")
		return pass(ctx, priors)
	}
	rig.r.mfaUnavailable = func(*policy.Policy, time.Time) string { note("line"); return "x" }
	rig.writeInventory(t, withoutGroups)
	rig.pollTwice()
	mu.Lock()
	defer mu.Unlock()
	pi, li := slices.Index(order, "pass"), slices.Index(order, "line")
	if pi < 0 || li < 0 || li < pi {
		t.Fatalf("the line was said before the refresh pass ran: %v", order)
	}
}

// mfaInventory is two devices; leaf1's tier is the argument.
func mfaInventory(leaf1Tier, leaf2Tier, third string) string {
	return "devices:\n" +
		"  - {name: leaf1, platform: arista_eos, addresses: [10.0.0.1], attributes: {tier: " + leaf1Tier + "}}\n" +
		"  - {name: leaf2, platform: arista_eos, addresses: [10.0.0.2], attributes: {tier: " + leaf2Tier + "}}\n" + third
}

// An inventory sync that moves a device into a tier whose levels share no
// method is applied, and the device is quarantined with that cause: a
// source-of-truth edit never freezes the fleet's inventory. A policy edit that
// makes another device disjoint is refused, the bundle in force kept. Then,
// with the first device still quarantined over it, an unrelated policy edit
// (a grant revoked) loads: an entry already in force freezes no edit (decision
// 45 ruling 11; pre-flight I4; re-review R5).
func TestAnMFADisjointInventoryEditQuarantinesAndAPolicyEditIsRefused(t *testing.T) {
	rig := newReloadRig(t, mfaReloadPolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // a quarantine of one device of three is not what this test is about
	watchQuarantine(rig.b.Policy, rig.m, func() time.Time { return rig.now })
	rig.writeInventory(t, mfaInventory("edge", "edge", ""))
	rig.pollTwice()
	if _, q := rig.b.Policy.Load().Quarantined("leaf1", rig.now); q || rig.b.Policy.Load().MFADisjoint() != nil {
		t.Fatal("leaf1 is quarantined before any edit")
	}
	// The sync moves leaf1 to tier core and adds leaf3, served.
	rig.writeInventory(t, mfaInventory("core", "edge", "  - {name: leaf3, platform: arista_eos, addresses: [10.0.0.3], attributes: {tier: edge}}\n"))
	rig.pollTwice()
	pol := rig.b.Policy.Load()
	cause, q := pol.Quarantined("leaf1", rig.now)
	if !q || !strings.Contains(cause, "per_login_mfa") || !strings.Contains(cause, "scope core") {
		t.Fatalf("leaf1 was not quarantined over per_login_mfa: %q, %v\n%s", cause, q, rig.out.String())
	}
	if n := testutil.ToFloat64(rig.m.DevicesQuarantined); n != 1 {
		t.Fatalf("port49_devices_quarantined = %v after the inventory quarantine, want 1", n)
	}
	if _, ok := pol.Device("leaf3"); !ok {
		t.Fatal("the inventory edit was not applied: leaf3 is not in force")
	}
	if _, q := pol.Quarantined("leaf3", rig.now); q || testutil.ToFloat64(rig.m.InventoryFileRefused) != 0 ||
		testutil.ToFloat64(rig.m.PolicyFileRefused) != 0 {
		t.Fatalf("leaf3 quarantined, or an alarm is up:\n%s", rig.out.String())
	}
	// A policy edit that makes leaf2 (tier edge) disjoint too: refused.
	before := pol.Source
	disjointEdge := strings.Replace(mfaReloadPolicy, "  - {name: core, match: {tier: core}",
		"  - {name: edge, match: {tier: edge}, on_missing: include, security_log: true,\n"+
			"     per_login_mfa: {accept: [hardware_key_touch]}}\n  - {name: core, match: {tier: core}", 1)
	swapTo(t, rig, disjointEdge)
	if rig.b.Policy.Load().Source != before {
		t.Fatalf("a policy edit that quarantines leaf2 over per_login_mfa was applied:\n%s", rig.out.String())
	}
	if testutil.ToFloat64(rig.m.PolicyFileRefused) != 1 || !strings.Contains(rig.out.String(), "per_login_mfa") {
		t.Fatalf("port49_policy_file_refused is not 1, or the line does not name per_login_mfa:\n%s", rig.out.String())
	}
	// An unrelated edit, bob's grant revoked, loads with leaf1 quarantined.
	revoked := strings.Replace(mfaReloadPolicy, "  - {subject: b, scope: all_devices, roles: [ro]}\n", "", 1)
	swapTo(t, rig, revoked)
	pol = rig.b.Policy.Load()
	if pol.Source == before || testutil.ToFloat64(rig.m.PolicyFileRefused) != 0 {
		t.Fatalf("an unrelated edit was refused because leaf1 is quarantined over per_login_mfa:\n%s", rig.out.String())
	}
	if _, q := pol.Quarantined("leaf1", rig.now); !q {
		t.Fatal("leaf1 is no longer quarantined")
	}
}

// A device quarantined over a level conflict in force refuses no grant that
// only reaches it again: an emergency all_devices grant at 3am loads, leaf1
// stays quarantined, and the grant serves the rest. A new level pair is still
// refused (decision 45 ruling 11, the controller's Task 9 review ruling).
func TestAGrantReachingAnMFAQuarantinedDeviceIsNotRefused(t *testing.T) {
	rig := newReloadRig(t, mfaReloadPolicy)
	rig.r.cfg.MaxRemovedPercent = 100
	rig.writeInventory(t, mfaInventory("core", "edge", ""))
	rig.pollTwice()
	if _, q := rig.b.Policy.Load().Quarantined("leaf1", rig.now); !q {
		t.Fatal("leaf1 is not quarantined over per_login_mfa")
	}
	before := rig.b.Policy.Load().Source
	emergency := strings.Replace(mfaReloadPolicy, "subjects:\n",
		"subjects:\n  - {name: e, principal: [\"user:oncall@example.com\"], username: oncall, token_ttl: 60s}\n", 1)
	emergency = strings.Replace(emergency, "grants:\n",
		"grants:\n  - {subject: e, scope: all_devices, roles: [r]}\n", 1)
	swapTo(t, rig, emergency)
	pol := rig.b.Policy.Load()
	if pol.Source == before || testutil.ToFloat64(rig.m.PolicyFileRefused) != 0 {
		t.Fatalf("an emergency grant was refused because leaf1 is quarantined over per_login_mfa:\n%s", rig.out.String())
	}
	if _, q := pol.Quarantined("leaf1", rig.now); !q {
		t.Fatal("leaf1 is no longer quarantined")
	}
	if _, q := pol.Quarantined("leaf2", rig.now); q {
		t.Fatal("leaf2 is quarantined: the grant did not serve the rest")
	}
	// A new conflict: a role of the same name on another level pair.
	before = pol.Source
	newPair := strings.Replace(emergency, "  - {name: core, match: {tier: core}",
		"  - {name: edge, match: {tier: edge}, on_missing: include, security_log: true,\n"+
			"     per_login_mfa: {accept: [hardware_key_touch]}}\n  - {name: core, match: {tier: core}", 1)
	swapTo(t, rig, newPair)
	if rig.b.Policy.Load().Source != before || testutil.ToFloat64(rig.m.PolicyFileRefused) != 1 {
		t.Fatalf("a new level conflict on leaf2 was applied:\n%s", rig.out.String())
	}
}

// A policy and inventory changed together (loadBoth): the inventory moves
// leaf1 to tier core, which the policy in force already makes disjoint, and
// the policy revokes an unrelated grant, moving the key group with the
// re-address. Judged against the in-force policy over the new inventory, which
// has leaf1's entry already, it is applied (re-review R5).
func TestAnMFAEntryAlreadyInForceIsNoNewEntryToLoadBoth(t *testing.T) {
	rig := newReloadRig(t, mfaReloadPolicy)
	rig.r.cfg.MaxRemovedPercent = 100
	rig.writeInventory(t, mfaInventory("edge", "edge", ""))
	rig.pollTwice()
	moved := strings.Replace(mfaReloadPolicy, "cidr: 10.0.0.0/8", "cidr: 11.0.0.0/8", 1)
	moved = strings.Replace(moved, "  - {subject: b, scope: all_devices, roles: [ro]}\n", "", 1)
	rig.write(t, moved)
	rig.writeInventory(t, strings.ReplaceAll(mfaInventory("core", "edge", ""), "10.0.0.", "11.0.0."))
	rig.sighupWithBound(t, 100)
	out := rig.out.String()
	if !strings.Contains(out, "port49d: policy and inventory reloaded together (SIGHUP)") ||
		strings.Contains(out, " refused; ") || strings.Contains(out, "refused together") ||
		testutil.ToFloat64(rig.m.PolicyFileRefused) != 0 {
		t.Fatalf("%s", out)
	}
	if _, q := rig.b.Policy.Load().Quarantined("leaf1", rig.now); !q {
		t.Fatal("leaf1 is not quarantined over per_login_mfa")
	}
}

func (rig *reloadRig) writeInventory(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(rig.cfg.InventoryFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (rig *reloadRig) pollTwice() {
	rig.with(func() {
		rig.r.poll(context.Background())
		rig.r.poll(context.Background())
	})
}

// sighupWithBound is the operator's path, through the real reload: write
// inventory.max_removed_percent into port49d.yaml and send SIGHUP (I1).
// Nothing is set in memory.
func (rig *reloadRig) sighupWithBound(t *testing.T, percent int) {
	t.Helper()
	rig.r.cfgPath = filepath.Join(t.TempDir(), "port49d.yaml")
	if err := os.WriteFile(rig.r.cfgPath, []byte(fmt.Sprintf("inventory: {max_removed_percent: %d}\n", percent)),
		0o600); err != nil {
		t.Fatal(err)
	}
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
}

// A reload whose new version cannot be read is refused, said with the
// reference, and the keys in force keep serving (Review Focus 4; decision 53
// ruling 2).
func TestAReloadWhoseSecretCannotBeReadKeepsTheKeysInForce(t *testing.T) {
	t.Setenv("PORT49_KEY_RUN", "run-test-secret")
	dir := safeDir(t)
	rig := newReloadRig(t, minimalPolicy)
	rig.r.keys = newLiveKeys(secretref.New(), secretref.Allowance{EnvPrefix: "PORT49_KEY_", FileDir: dir})
	kb, err := rig.r.keys.build(rig.b.Policy.Load())
	if err != nil {
		t.Fatal(err)
	}
	rig.r.keys.put(kb)
	missing := filepath.Join(dir, "absent")
	rig.write(t, strings.Replace(minimalPolicy, runKeys, "keys:\n  k:\n    current: {version: 2, secret_ref: file:"+
		missing+"}\n    accept: [{version: 1, secret_ref: env:PORT49_KEY_RUN, retire_after: 2099-01-01}]\n"+labKeyRun, 1))
	rig.pollTwice()
	if n := testutil.ToFloat64(rig.m.PolicyReloads.WithLabelValues("refused")); n != 1 {
		t.Fatalf("refused reloads: %v\n%s", n, rig.out.String())
	}
	if !strings.Contains(rig.out.String(), "keys.k version 2 secret_ref file:"+missing) {
		t.Fatalf("the refusal does not name the reference:\n%s", rig.out.String())
	}
	if vs := rig.r.keys.Set("k").Versions; len(vs) != 1 || vs[0].Number != 1 || string(vs[0].Secret.Bytes()) != "run-test-secret" {
		t.Fatalf("the keys in force changed: %d versions", len(vs))
	}
}

// A swap that changes the key sets says which versions it added, retired and
// removed, and the notices of spec §10 (pre-flight I8).
func TestASwapSaysItsKeyChanges(t *testing.T) {
	t.Setenv("PORT49_KEY_RUN", "run-test-secret")
	t.Setenv("PORT49_KEY_RUN2", "run-test-secret-two")
	rig := newReloadRig(t, minimalPolicy)
	rig.r.keys = newLiveKeys(secretref.New(), secretref.Allowance{}.WithDefaults())
	kb, err := rig.r.keys.build(rig.b.Policy.Load())
	if err != nil {
		t.Fatal(err)
	}
	rig.r.keys.put(kb)
	rotated := strings.Replace(minimalPolicy, runKeys, "keys:\n  k:\n    current: {version: 2, secret_ref: env:PORT49_KEY_RUN2}\n"+
		"    accept: [{version: 1, secret_ref: env:PORT49_KEY_RUN}]\n"+labKeyRun, 1)
	swapTo(t, rig, rotated)
	if out := rig.out.String(); !strings.Contains(out, "keys: k: version 2 added") ||
		!strings.Contains(out, "key k version 1 has no retire_after") {
		t.Fatalf("the swap does not say its key changes:\n%s", out)
	}
	before := strings.Count(rig.out.String(), "key k version 1 has no retire_after")
	swapTo(t, rig, strings.Replace(rotated, "token_ttl: 60s", "token_ttl: 61s", 1))
	if strings.Count(rig.out.String(), "keys: k:") != 1 ||
		strings.Count(rig.out.String(), "key k version 1 has no retire_after") != before+1 {
		t.Fatalf("a swap that changed no key said the key line, or not the notice:\n%s", rig.out.String())
	}
}

// A swap puts the keys in force before the policy, and lets go of the old
// policy's keys only after it (re-review N3 and 6, M1): a connection accepted
// between the two finds the key for a device either policy assigns it.
func TestASwapPutsTheKeysBeforeThePolicyAndDropsTheOldAfter(t *testing.T) {
	t.Setenv("PORT49_KEY_RUN", "run-test-secret")
	t.Setenv("PORT49_KEY_RUN2", "run-test-secret-two")
	rig := newReloadRig(t, minimalPolicy)
	rig.r.keys = newLiveKeys(secretref.New(), secretref.Allowance{}.WithDefaults())
	kb, err := rig.r.keys.build(rig.b.Policy.Load())
	if err != nil {
		t.Fatal(err)
	}
	rig.r.keys.put(kb)
	// The first swap re-keys k, retiring version 1 under a new current 2: a
	// key_ref both policies define must show the new versions, with the
	// retired flag, as soon as the keys are in force.
	rekeyed := "keys:\n  k:\n    current: {version: 2, secret_ref: env:PORT49_KEY_RUN2}\n" +
		"    retired: [{version: 1, secret_ref: env:PORT49_KEY_RUN}]\n" + labKeyRun +
		"  extra:\n    current: {version: 1, secret_ref: env:PORT49_KEY_RUN2}\n"
	versions := func(ref string) string {
		var out []string
		for _, v := range rig.r.keys.Set(ref).Versions {
			out = append(out, fmt.Sprintf("%d%s", v.Number, map[bool]string{true: "r", false: ""}[v.Retired]))
		}
		return strings.Join(out, ",")
	}
	var seen []string
	inForce := rig.b.Policy.Load()
	rig.r.keysPut = func() {
		seen = append(seen, fmt.Sprintf("extra=%s k=%s old_policy_in_force=%v", versions("extra"), versions("k"),
			rig.b.Policy.Load() == inForce))
	}
	swapTo(t, rig, strings.Replace(minimalPolicy, runKeys, rekeyed, 1))
	inForce = rig.b.Policy.Load()
	swapTo(t, rig, minimalPolicy)
	want := []string{"extra=1 k=2,1r old_policy_in_force=true", "extra=1 k=1 old_policy_in_force=true"}
	if !slices.Equal(seen, want) {
		t.Fatalf("between the keys and the policy: %q, want %q\n%s", seen, want, rig.out.String())
	}
	if n := len(rig.r.keys.Set("extra").Versions); n != 0 {
		t.Fatalf("a key no policy in force names is still in force (%d versions)", n)
	}
}

// Where a subject holds an admin-level right and no attestation roots are
// loaded, every admin call is refused: said once at the start and once at
// each swap that puts such a policy in force, and never where no subject
// holds one (spec §12; decision 54 ruling 15). Neither refuses.
func TestTheAdminTouchLineIsSaidWhereASubjectHoldsAnAdminRight(t *testing.T) {
	const line = adminLine
	rig := newReloadRig(t, policyWithGroups)
	rig.r.adminTouch = rig.b.AdminTouchLine
	rig.writeInventory(t, withoutGroups)
	rig.pollTwice()
	if strings.Contains(rig.out.String(), "attestation_roots_file") {
		t.Fatalf("said with no subject holding an admin-level right:\n%s", rig.out.String())
	}
	// explain_others is not admin-level.
	notAdmin := strings.Replace(policyWithGroups, "username: alice, token_ttl: 60s}",
		"username: alice, token_ttl: 60s, api: [explain_others]}", 1)
	swapTo(t, rig, notAdmin)
	if strings.Contains(rig.out.String(), "attestation_roots_file") {
		t.Fatalf("said for a right that is not admin-level:\n%s", rig.out.String())
	}
	holder := strings.Replace(policyWithGroups, "username: alice, token_ttl: 60s}",
		"username: alice, token_ttl: 60s, api: [undo_revocations]}", 1)
	swapTo(t, rig, holder)
	if !strings.Contains(string(rig.b.Policy.Load().Raw()), "undo_revocations") {
		t.Fatalf("the policy with the right was not applied:\n%s", rig.out.String())
	}
	if n := strings.Count(rig.out.String(), "port49d: "+line+"\n"); n != 1 {
		t.Fatalf("the swap said it %d times, want once, prefixed by the process:\n%s", n, rig.out.String())
	}
	rig.pollTwice() // nothing changed: nothing swapped, nothing said again
	if n := strings.Count(rig.out.String(), "attestation_roots_file"); n != 1 {
		t.Fatalf("said %d times for one policy:\n%s", n, rig.out.String())
	}

	// A start reads the policy file the rig's config names: the holder's.
	var start syncBuffer
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = &start
	if _, _, err := buildBroker(rig.cfg, "inventory_file "+rig.cfg.InventoryFile, memory.New(time.Now), seedMinter(),
		decision.NewJSONLines(io.Discard), rig.m); err != nil {
		t.Fatalf("the start refused: %v", err)
	}
	if n := strings.Count(start.String(), "port49d: "+line+"\n"); n != 1 {
		t.Fatalf("the start said it %d times, want once:\n%s", n, start.String())
	}
}
