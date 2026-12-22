package port49d

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/store"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

func daemonGrant(key string, write bool) etcdstore.Grant {
	return etcdstore.Grant{Role: etcdstore.RoleDaemon, Key: key, RangeEnd: strings.TrimSuffix(key, "/") + "0", Write: write}
}

var (
	receiptGrant = daemonGrant("/port49/v1/r/", true)
	certGrant    = daemonGrant("/port49/v1/ic/", true)
	blobGrant    = daemonGrant("/port49/v1/b/", true)
)

// naming is a scripted RefusedProbeGrant.
type naming struct {
	mu    sync.Mutex
	op    etcdstore.RefusedOp
	ok    bool
	err   error
	calls int
}

func (n *naming) refused(context.Context) (etcdstore.RefusedOp, bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls++
	return n.op, n.ok, n.err
}

func (n *naming) count() int { n.mu.Lock(); defer n.mu.Unlock(); return n.calls }

// checking is a scripted NamedGrants, which says on ran when it has answered.
type checking struct {
	mu      sync.Mutex
	refused []etcdstore.Grant
	err     error
	calls   int
	ran     chan struct{}
}

func newChecking() *checking { return &checking{ran: make(chan struct{}, 100)} }

func (c *checking) check(context.Context) ([]etcdstore.Grant, error) {
	c.mu.Lock()
	r, err := c.refused, c.err
	c.calls++
	c.mu.Unlock()
	c.ran <- struct{}{}
	return r, err
}

func (c *checking) set(err error, g ...etcdstore.Grant) {
	c.mu.Lock()
	c.refused, c.err = g, err
	c.mu.Unlock()
}

func (c *checking) count() int { c.mu.Lock(); defer c.mu.Unlock(); return c.calls }

func (c *checking) wait(t *testing.T) {
	t.Helper()
	select {
	case <-c.ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the grant check did not run")
	}
}

// A role refused a read of the receipts: the first failed probe says the key
// and the command, and the fifth closes.
func TestARefusedReadClosesAfterFiveScheduledProbes(t *testing.T) {
	x := watchWrites(t, errRole)
	n := &naming{op: etcdstore.RefusedOp{Grant: receiptGrant}, ok: true}
	x.w.refused = n.refused
	x.tick()
	want := "port49d: store: etcd refuses port49d's role reading /port49/v1/r/, which every token login needs, so token logins fail. " +
		"If the next 4 probes fail too, port49d will close its listeners at 2026-12-19T03:00:40Z, and open sessions end then. " +
		"Run: etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/r/ (" + errRole.Error() + ")\n"
	x.mustStayOpen("one refused read")
	if got := x.out.String(); got != want {
		t.Fatalf("the first line is\n%q\nwant\n%q", got, want)
	}
	for i := 0; i < 3; i++ {
		x.tick()
		x.mustStayOpen("a refused read before the fifth probe")
	}
	x.tick()
	x.mustClose("five refused reads", "reading /port49/v1/r/")
	line := x.w.state.readyLine()
	if !strings.Contains(line, "etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/r/") {
		t.Fatalf("/readyz says %q, want the etcdctl line", line)
	}
	if got := testutil.ToFloat64(x.w.state.m.StoreWritable); got != 0 {
		t.Fatalf("port49_store_writable is %v, want 0", got)
	}
}

// A refusal whose grant was not found, or whose search failed or timed out,
// is said in the generic words and still counts the same.
func TestARefusalNoProbeCouldNameIsSaidGenerically(t *testing.T) {
	for name, n := range map[string]*naming{
		"nothing found": {},
		"outage":        {err: errHang},
		"refused again": {err: errRole},
	} {
		t.Run(name, func(t *testing.T) {
			x := watchWrites(t, errRole)
			x.w.refused = n.refused
			x.tick()
			if got := x.out.String(); !strings.Contains(got, "port49d's role in etcd may not read or write a key that every token login needs, "+
				"so token logins fail. If the next 4 probes fail too") ||
				!strings.Contains(got, "Give its role the grants 'port49d store-roles' prints.") {
				t.Fatalf("the line is %q, want the generic words", got)
			}
			for i := 0; i < 4; i++ {
				x.tick()
			}
			x.mustClose("five refusals", "Give its role the grants")
		})
	}
}

// Only a refusal by the roles asks which grant: a timeout or a hanging
// member is not a refusal and names nothing.
func TestOnlyARefusalByTheRolesNamesAGrant(t *testing.T) {
	x := watchWrites(t, errHang)
	n := &naming{op: etcdstore.RefusedOp{Grant: receiptGrant}, ok: true}
	x.w.refused = n.refused
	for i := 0; i < 5; i++ {
		x.tick()
	}
	x.mustClose("five unanswered probes", "does not finish port49d's writes")
	if n.count() != 0 {
		t.Fatalf("a probe that got no answer asked which grant was refused %d times", n.count())
	}
	if strings.Contains(x.out.String(), "/port49/v1/r/") || strings.Contains(x.w.state.readyLine(), "etcdctl") {
		t.Fatalf("a timeout named a grant: %q / %q", x.out.String(), x.w.state.readyLine())
	}
}

// ic/ refused: port49d says it, counts it, closes nothing, says it again at
// ten minutes, and says when it is fixed.
func TestTheGrantCheckNamesAMissingReadAndNeverCloses(t *testing.T) {
	x := watchWrites(t, nil)
	c := newChecking()
	g := newGrantCheck(c.check, x.w.state, x.out)
	clock := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return clock }
	x.w.grants = g
	c.set(nil, certGrant)
	x.tick()
	c.wait(t)
	x.mustStayOpen("a missing ic/ read")
	first := "port49d: store: etcd refuses port49d's role reading /port49/v1/ic/. port49d keeps its listeners open. " +
		"Logins work, but a login repeated with the same token gets ERROR for tokens tied to a certificate. " +
		"A job on a certificate repeats it on every login after its first, so those jobs fail. " +
		"port49d will not start again until this is fixed. " +
		"Run: etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/ic/\n"
	if got := x.out.String(); got != first {
		t.Fatalf("the line is\n%q\nwant\n%q", got, first)
	}
	if got := testutil.ToFloat64(x.w.state.m.StoreGrantsMissing); got != 1 {
		t.Fatalf("port49_store_grants_missing is %v, want 1", got)
	}
	if got := testutil.ToFloat64(x.w.state.m.StoreWritable); got != 1 {
		t.Fatalf("port49_store_writable is %v, want 1", got)
	}
	if x.w.state.readyLine() != "" {
		t.Fatalf("/readyz says %q for a grant that closes nothing", x.w.state.readyLine())
	}
	for m := 1; m <= 9; m++ {
		clock = clock.Add(time.Minute)
		g.once(context.Background(), time.Second)
	}
	if got := x.out.String(); got != first {
		t.Fatalf("a line was added within nine minutes: %q", got)
	}
	clock = clock.Add(time.Minute)
	g.once(context.Background(), time.Second)
	if got := x.out.String(); !strings.HasSuffix(got, "/port49/v1/ic/; still refused since 2026-12-22T03:00:00Z\n") ||
		strings.Count(got, "\n") != 2 {
		t.Fatalf("the reminder at ten minutes is missing: %q", got)
	}
	c.set(nil)
	g.once(context.Background(), time.Second)
	if got := x.out.String(); !strings.HasSuffix(got, "port49d: store: etcd answers every read port49d checks again.\n") {
		t.Fatalf("the fix is not said: %q", got)
	}
	if got := testutil.ToFloat64(x.w.state.m.StoreGrantsMissing); got != 0 {
		t.Fatalf("port49_store_grants_missing is %v after the fix, want 0", got)
	}
	x.mustStayOpen("the grant check")
}

// Each family says what it breaks.
func TestEachMissingReadSaysWhatItBreaks(t *testing.T) {
	for key, want := range map[string]string{
		"/p/v1/is/": "for tokens from a sign-in.",
		"/p/v1/ip/": "for tokens with no certificate and no sign-in.",
		"/p/v1/b/":  "commands fail in sessions whose policy this port49d has not loaded yet",
	} {
		if got := grantLine(daemonGrant(key, true), time.Time{}); !strings.Contains(got, want) {
			t.Errorf("%s: %q does not say %q", key, got, want)
		}
	}
}

// A check that could not tell, an outage or a timeout, changes nothing.
func TestTheGrantCheckChangesNothingOnAnOutage(t *testing.T) {
	x := watchWrites(t, nil)
	c := newChecking()
	g := newGrantCheck(c.check, x.w.state, x.out)
	x.w.grants = g
	c.set(nil, blobGrant)
	x.tick()
	c.wait(t)
	before := x.out.String()
	for _, err := range []error{store.ErrUnavailable, errHang, errRole, context.DeadlineExceeded} {
		c.set(err)
		x.tick()
		c.wait(t)
		if got := testutil.ToFloat64(x.w.state.m.StoreGrantsMissing); got != 1 {
			t.Fatalf("after %v the gauge is %v, want 1", err, got)
		}
		if got := x.out.String(); got != before {
			t.Fatalf("after %v the output changed: %q", err, got)
		}
	}
	x.mustStayOpen("an unanswered grant check")
}

// The check runs after an accepted scheduled probe and nowhere else.
func TestTheGrantCheckRunsOnlyAfterAnAcceptedScheduledProbe(t *testing.T) {
	x := watchWrites(t, errRole, nil, errRole)
	c := newChecking()
	x.w.grants = newGrantCheck(c.check, x.w.state, x.out)
	x.tick() // refused
	x.mustStayOpen("one refused probe")
	if c.count() != 0 {
		t.Fatalf("the check ran after a refused probe")
	}
	x.refusedLogin() // accepted, but not scheduled
	if c.count() != 0 {
		t.Fatalf("the check ran after a probe a login's refusal asked for")
	}
	x.tick() // the third answer is a refusal again
	if c.count() != 0 {
		t.Fatalf("the check ran after another refused probe")
	}

	y := watchWrites(t, nil)
	d := newChecking()
	y.w.grants = newGrantCheck(d.check, y.w.state, y.out)
	y.tick()
	d.wait(t)
	if d.count() != 1 {
		t.Fatalf("the check ran %d times after one accepted scheduled probe", d.count())
	}

	// The wait to open, with the listeners closed, does not run it.
	st := &writeState{}
	st.bind(metrics.New(prometheus.NewRegistry()))
	st.close(causeRole, time.Second)
	w := newWriteWatch(newProbeScript(nil).probe, time.Second, st, io.Discard)
	ticks := make(chan time.Time)
	w.ticker = func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} }
	e := newChecking()
	w.grants = newGrantCheck(e.check, st, io.Discard)
	done := make(chan error, 1)
	go func() { done <- w.accepted(context.Background()) }()
	for i := 0; i < w.openAfter; i++ {
		ticks <- time.Time{}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wait to open did not end")
	}
	if e.count() != 0 {
		t.Fatalf("the check ran %d times while the listeners were closed", e.count())
	}
}

// Neither a refused put nor a refused read of the same key says the other.
func TestTheLineSaysReadingOrWriting(t *testing.T) {
	g := daemonGrant("/port49/v1/c/", true)
	if got := roleWordsOf(etcdstore.RefusedOp{Grant: g, Writing: true}).what; !strings.Contains(got, "role writing /port49/v1/c/,") {
		t.Errorf("a refused put is said as %q", got)
	}
	if got := roleWordsOf(etcdstore.RefusedOp{Grant: g}).what; !strings.Contains(got, "role reading /port49/v1/c/,") {
		t.Errorf("a refused read is said as %q", got)
	}
	x := watchWrites(t, errRole)
	n := &naming{op: etcdstore.RefusedOp{Grant: g, Writing: true}, ok: true}
	x.w.refused = n.refused
	x.tick()
	if got := x.out.String(); !strings.Contains(got, "etcd refuses port49d's role writing /port49/v1/c/, which every token login needs") {
		t.Fatalf("the first line is %q", got)
	}
}

// A user that lost its role is told so: no grant is named, because the role
// holds them all, and the command to give the role back is.
func TestAUserWithoutItsRoleIsNotSentToAGrant(t *testing.T) {
	x := watchWrites(t, errRole)
	n := &naming{err: fmt.Errorf("%w: permission denied", etcdstore.ErrNoRole)}
	x.w.refused = n.refused
	x.tick()
	got := x.out.String()
	for _, want := range []string{"etcd refuses port49d even the one key every role may read, so token logins fail. " +
		"port49d's etcd user, its role or that role's grants are missing. If the next 4 probes fail too",
		"Run 'port49d store-roles' and apply every command it prints, as etcd's root. " +
			"Some will say 'already exists': that is expected, go on with the next."} {
		if !strings.Contains(got, want) {
			t.Errorf("the line %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "grant-permission") {
		t.Errorf("the line names a grant: %q", got)
	}
	for i := 0; i < 4; i++ {
		x.tick()
	}
	x.mustClose("five refusals", "its role or that role's grants are missing")
}

// The wait to open names the grant too, as the first failed probe does.
func TestTheWaitToOpenNamesTheGrant(t *testing.T) {
	st := &writeState{}
	st.bind(metrics.New(prometheus.NewRegistry()))
	st.close(causeRole, time.Second)
	var out syncBuffer
	w := newWriteWatch(newProbeScript(errRole).probe, time.Second, st, &out)
	ticks := make(chan time.Time)
	w.ticker = func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} }
	n := &naming{op: etcdstore.RefusedOp{Grant: receiptGrant}, ok: true}
	w.refused = n.refused
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.accepted(ctx)
	ticks <- time.Time{}
	waitWithin(t, &out, "etcd refuses port49d's role reading /port49/v1/r/", 5*time.Second)
	if got := st.readyLine(); !strings.Contains(got, "readwrite --prefix=true /port49/v1/r/") {
		t.Fatalf("/readyz says %q", got)
	}
}

// Under unenforced roles no grant is named: the generic words are said.
func TestNoGrantIsNamedUnderUnenforcedRoles(t *testing.T) {
	for roles, want := range map[string]bool{config.RolesEnforced: true, config.RolesUnenforced: false} {
		w := &writeWatch{}
		nameRefusedGrants(w, nil, etcdstore.ScopeShared, roles)
		if (w.refused != nil) != want {
			t.Errorf("roles %s: naming wired %v, want %v", roles, w.refused != nil, want)
		}
	}
}
