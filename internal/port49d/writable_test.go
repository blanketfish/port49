package port49d

import (
	"bytes"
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
	"github.com/blanketfish/port49/internal/healthcheck"
	"github.com/blanketfish/port49/internal/store"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// The errors a probe answers, as the etcd store wraps them.
var (
	errFull    = fmt.Errorf("%w: %w", store.ErrUnavailable, etcdstore.ErrNoSpace)
	errCorrupt = fmt.Errorf("%w: %w", store.ErrUnavailable, etcdstore.ErrCorrupt)
	errRole    = fmt.Errorf("%w: permission denied", etcdstore.ErrRefused)
	errHang    = fmt.Errorf("%w: context deadline exceeded", store.ErrUnavailable)
)

// probeScript is a probe that answers from a script, the last entry repeated,
// and says on done when each probe has answered.
type probeScript struct {
	mu    sync.Mutex
	steps []error
	calls int
	done  chan struct{}
}

func newProbeScript(steps ...error) *probeScript {
	return &probeScript{steps: steps, done: make(chan struct{}, 100)}
}

func (s *probeScript) probe(context.Context) error {
	s.mu.Lock()
	err := s.steps[min(s.calls, len(s.steps)-1)]
	s.calls++
	s.mu.Unlock()
	s.done <- struct{}{}
	return err
}

func (s *probeScript) count() int { s.mu.Lock(); defer s.mu.Unlock(); return s.calls }

// watched is a write watch on a clock the test moves: a scheduled probe runs
// only when the test ticks.
type watched struct {
	t     *testing.T
	w     *writeWatch
	s     *probeScript
	ticks chan time.Time
	gone  chan error
	// handled says that the watch has handled an answer in full: counted, named and said.
	handled chan struct{}
	out     *syncBuffer
	stop    context.CancelFunc
	ctx     context.Context
}

func watchWrites(t *testing.T, steps ...error) *watched {
	t.Helper()
	x := watchWritesStopped(t, steps...)
	x.start()
	return x
}

func (x *watched) start() {
	go x.w.watch(x.ctx, func(e error) { x.gone <- e })
}

// watchWritesStopped is a watch not yet started, so a test may set a field first.
func watchWritesStopped(t *testing.T, steps ...error) *watched {
	t.Helper()
	s := newProbeScript(steps...)
	out := &syncBuffer{}
	ticks := make(chan time.Time)
	st := &writeState{}
	st.bind(metrics.New(prometheus.NewRegistry()))
	w := newWriteWatch(s.probe, 500*time.Millisecond, st, out)
	w.ticker = func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} }
	w.now = func() time.Time { return time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC) }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	x := &watched{t: t, w: w, s: s, ticks: ticks, gone: make(chan error, 1), out: out, stop: cancel, ctx: ctx,
		handled: make(chan struct{}, 1000)}
	w.handled = func() { x.handled <- struct{}{} }
	return x
}

// tick runs one scheduled probe and waits for its answer.
func (x *watched) tick() {
	x.t.Helper()
	select {
	case x.ticks <- time.Time{}:
	case <-time.After(5 * time.Second):
		x.t.Fatal("the watch took no tick: it has ended")
	}
	x.answered()
}

// refusedLogin is a login's write etcd refused: one probe at once.
func (x *watched) refusedLogin() {
	x.t.Helper()
	x.w.kick()
	x.answered()
}

func (x *watched) answered() {
	x.t.Helper()
	select {
	case <-x.s.done:
	case <-time.After(5 * time.Second):
		x.t.Fatal("no probe was made")
	}
	select {
	case <-x.handled:
	case <-time.After(5 * time.Second):
		x.t.Fatal("the watch did not finish with the probe's answer")
	}
}

// closed is the store gone the watch told, or nil when it told none.
func (x *watched) closed(wait time.Duration) error {
	select {
	case e := <-x.gone:
		return e
	case <-time.After(wait):
		return nil
	}
}

func (x *watched) mustStayOpen(why string) {
	x.t.Helper()
	if e := x.closed(50 * time.Millisecond); e != nil {
		x.t.Fatalf("%s closed the listeners: %v", why, e)
	}
}

func (x *watched) mustClose(why, want string) {
	x.t.Helper()
	e := x.closed(5 * time.Second)
	var g *storeGone
	if !errors.As(e, &g) {
		x.t.Fatalf("%s: told %v, want a store gone", why, e)
	}
	if !strings.Contains(g.why, want) {
		x.t.Fatalf("%s: the store gone says %q, want it to say %q", why, g.why, want)
	}
}

func writable(w *writeWatch) float64 { return testutil.ToFloat64(w.state.m.StoreWritable) }

// A full etcd closes at once, whichever probe sees it: the scheduled one, or
// the one made after a login's write was refused.
func TestAFullEtcdClosesTheListenersAtOnce(t *testing.T) {
	for name, by := range map[string]func(*watched){
		"a scheduled probe":               (*watched).tick,
		"the probe after a refused login": (*watched).refusedLogin,
	} {
		t.Run(name, func(t *testing.T) {
			x := watchWrites(t, errFull)
			by(x)
			x.mustClose("a probe refused for space", "is full")
			if x.s.count() != 1 {
				t.Fatalf("%d probes before the close, want 1", x.s.count())
			}
			if got := writable(x.w); got != 0 {
				t.Fatalf("port49_store_writable = %v after the close, want 0", got)
			}
			line := x.w.state.readyLine()
			for _, want := range []string{"is full", "closed its listeners", "Make room, then disarm"} {
				if !strings.Contains(line, want) {
					t.Errorf("/readyz says %q, without %q", line, want)
				}
			}
		})
	}
}

// Corruption closes at once too, in its own words: compacting is not the fix.
func TestACorruptEtcdClosesTheListenersInItsOwnWords(t *testing.T) {
	x := watchWrites(t, errCorrupt)
	x.refusedLogin()
	x.mustClose("a probe refused for corruption", "reports corruption")
	line := x.w.state.readyLine()
	if strings.Contains(line, "is full") || strings.Contains(line, "Compact and defragment") {
		t.Fatalf("/readyz gives a full store's steps for corruption: %q", line)
	}
	if strings.Contains(line, "opens again by itself") || !strings.Contains(line, etcdPage+"#etcd-corrupt") {
		t.Fatalf("/readyz for corruption: %q, want the stores page's section and no promise", line)
	}
}

// One refused write of a login closes nothing when the probe after it is
// accepted: the alarm was cleared while the login was in flight.
func TestARefusedLoginWithAnAcceptedProbeStaysOpen(t *testing.T) {
	x := watchWrites(t, nil)
	x.refusedLogin()
	x.mustStayOpen("an accepted probe after a refused login")
	if got := writable(x.w); got != 1 {
		t.Fatalf("port49_store_writable = %v, want 1", got)
	}
}

// While the role refuses writes, refused logins make probes that count for
// nothing: ten of them within a second close nothing, and the listeners
// close at the fifth scheduled probe.
func TestARoleWithoutWriteClosesAtTheFifthScheduledProbe(t *testing.T) {
	x := watchWrites(t, errRole)
	x.tick()
	for i := 0; i < 10; i++ {
		x.refusedLogin()
	}
	x.mustStayOpen("one scheduled probe and ten probes after refused logins")
	if got := writable(x.w); got != 0 {
		t.Fatalf("port49_store_writable = %v after a refused scheduled probe, want 0", got)
	}
	// The first failure says what is coming and when: four more probes, 10 s apart.
	said := x.out.String()
	for _, want := range []string{"port49d's role in etcd may not read or write a key that every token login needs", "If the next 4 probes fail too, port49d will close its listeners at 2026-12-19T03:00:40Z",
		"open sessions end then", "port49d store-roles"} {
		if !strings.Contains(said, want) {
			t.Errorf("the first refused probe said %q, without %q", said, want)
		}
	}
	if strings.Count(said, "\n") != 1 {
		t.Errorf("eleven refused probes said %d lines, want 1: %q", strings.Count(said, "\n"), said)
	}
	for i := 2; i <= 4; i++ {
		x.tick()
	}
	x.mustStayOpen("four scheduled probes")
	x.tick()
	x.mustClose("the fifth refused scheduled probe", "port49d's role in etcd may not read or write a key that every token login needs")
	if line := x.w.state.readyLine(); !strings.Contains(line, "closed its listeners") {
		t.Fatalf("/readyz after the close: %q", line)
	}
}

// Writes that hang while reads answer close after five scheduled probes in a
// row, in their own words; an accepted probe between them starts the count
// again.
func TestHangingWritesCloseAfterFiveScheduledProbesInARow(t *testing.T) {
	x := watchWrites(t, errHang, errHang, errHang, errHang, nil, errHang, errHang, errHang, errHang, errHang)
	for i := 0; i < 9; i++ {
		x.tick()
	}
	x.mustStayOpen("four failures, an accepted probe and four failures")
	if !strings.Contains(x.out.String(), "takes port49d's writes and reads again") {
		t.Errorf("the accepted probe was not said: %q", x.out.String())
	}
	x.tick()
	x.mustClose("five timed-out scheduled probes in a row", "does not finish port49d's writes within 500ms")
	if line := x.w.state.readyLine(); strings.Contains(line, "is full") || strings.Contains(line, "role") {
		t.Fatalf("/readyz for hanging writes names another cause: %q", line)
	}
}

// After a close for writes the listeners open only after five accepted probes
// in a row. A refused probe between them, as after a disarm that made no
// room, starts the count again.
func TestTheListenersOpenAfterFiveAcceptedProbesInARow(t *testing.T) {
	s := newProbeScript(nil, nil, errFull, nil, nil, nil, nil, nil)
	st := &writeState{}
	st.bind(metrics.New(prometheus.NewRegistry()))
	st.close(causeFull, 500*time.Millisecond)
	var out bytes.Buffer
	w := newWriteWatch(s.probe, 500*time.Millisecond, st, &out)
	ticks := make(chan time.Time)
	w.ticker = func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} }
	opened := make(chan error, 1)
	go func() { opened <- w.accepted(context.Background()) }()
	for i := 1; i <= 7; i++ {
		ticks <- time.Time{}
		<-s.done
		select {
		case err := <-opened:
			t.Fatalf("opened after %d probes (%v), two accepted, one refused and %d accepted", i, err, i-3)
		case <-time.After(20 * time.Millisecond):
		}
		if got := testutil.ToFloat64(st.m.StoreWritable); got != 0 {
			t.Fatalf("port49_store_writable = %v while the listeners wait to open, want 0", got)
		}
	}
	ticks <- time.Time{}
	select {
	case err := <-opened:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not opened after five accepted probes in a row")
	}
	if got := testutil.ToFloat64(st.m.StoreWritable); got != 1 || st.readyLine() != "" || st.isClosed() {
		t.Fatalf("after the open: port49_store_writable = %v, /readyz %q, closed %v", got, st.readyLine(), st.isClosed())
	}
}

// The state is the process's: the next run's registry reads 0 while the
// listeners are closed for writes, as the failure count does.
func TestStoreWritableIsKeptAcrossARun(t *testing.T) {
	st := &writeState{}
	m1 := metrics.New(prometheus.NewRegistry())
	st.bind(m1)
	if got := testutil.ToFloat64(m1.StoreWritable); got != 1 {
		t.Fatalf("port49_store_writable = %v at a start, want 1", got)
	}
	st.close(causeFull, time.Second)
	m2 := metrics.New(prometheus.NewRegistry())
	st.bind(m2)
	if got := testutil.ToFloat64(m2.StoreWritable); got != 0 {
		t.Fatalf("port49_store_writable = %v in the run after a close for writes, want 0", got)
	}
}

// Every /readyz line fits `healthcheck --ready`, which cuts a line at its limit.
func TestEveryWriteLineFitsTheHealthcheck(t *testing.T) {
	const prefix = "healthcheck: /readyz answered 503: "
	for _, c := range []writeCause{causeFull, causeCorrupt, causeRole, causeHanging} {
		st := &writeState{}
		st.close(c, 500*time.Millisecond)
		if n := len(prefix) + len(st.readyLine()); n > healthcheck.LineLimit {
			t.Errorf("%s: /readyz line is %d bytes with the healthcheck's prefix, over %d: %q", c, n,
				healthcheck.LineLimit, st.readyLine())
		}
		if strings.Contains(st.readyLine(), "\n") {
			t.Errorf("%s: /readyz line has a line break", c)
		}
	}
}

// A refused write on the session store's handle starts a probe; one on
// another store's handle does not: a full directory store never closes
// port49d.
func TestOnlyTheSessionStoresRefusalsProbe(t *testing.T) {
	var session, directory refusalTeller
	x := watchWrites(t, nil)
	x.w.follow(&session)
	directory.tell(errFull)
	select {
	case <-x.s.done:
		t.Fatal("a refused write on the directory store's handle made a probe")
	case <-time.After(50 * time.Millisecond):
	}
	session.tell(errFull)
	x.answered()
}

// refusalTeller stands for a store handle: it keeps the listener it was given.
type refusalTeller struct{ fn func(error) }

func (r *refusalTeller) OnWriteRefused(fn func(error)) { r.fn = fn }
func (r *refusalTeller) tell(err error) {
	if r.fn != nil {
		r.fn(err)
	}
}

// A probe that timed out as etcd went dark closed nothing, and the health
// checks then ended the run. The next run's gauge reads 1: the outage is the
// health checks' to page, not "etcd takes no writes".
func TestAProbeThatClosedNothingIsNotKeptAcrossARun(t *testing.T) {
	x := watchWrites(t, errHang)
	x.tick()
	if got := writable(x.w); got != 0 {
		t.Fatalf("port49_store_writable = %v after a failed scheduled probe, want 0", got)
	}
	x.stop()
	m := metrics.New(prometheus.NewRegistry())
	x.w.state.bind(m)
	if got := testutil.ToFloat64(m.StoreWritable); got != 1 || x.w.state.isClosed() || x.w.state.readyLine() != "" {
		t.Fatalf("the next run: port49_store_writable = %v, closed for writes %v, /readyz %q; want 1, false and none",
			got, x.w.state.isClosed(), x.w.state.readyLine())
	}
}

// An etcd that answers nothing is the health checks' case. With a health
// window longer than 50 s (etcd.health allows ten minutes) the write watch
// must not close first: probes that get no answer while the health checks
// fail are not counted, however many. Once reads answer again and writes
// still hang, five in a row close.
func TestADarkEtcdIsLeftToTheHealthChecks(t *testing.T) {
	x := watchWrites(t, errHang)
	var dark atomic.Bool
	dark.Store(true)
	x.w.readsFailing = dark.Load
	for i := 0; i < 12; i++ { // two minutes of probes
		x.tick()
	}
	x.mustStayOpen("twelve unanswered probes while the health checks fail")
	if got := writable(x.w); got != 1 || x.out.String() != "" {
		t.Fatalf("with reads failing: port49_store_writable = %v, said %q; want 1 and nothing", got, x.out.String())
	}
	dark.Store(false)
	for i := 0; i < 4; i++ {
		x.tick()
	}
	x.mustStayOpen("four unanswered probes while reads answer")
	x.tick()
	x.mustClose("five unanswered probes in a row while reads answer", "answers reads and does not finish port49d's writes")
}

// A role that refuses writes is counted whether or not the health checks
// pass: it is an answer, not silence.
func TestARefusalCountsWhileTheHealthChecksFail(t *testing.T) {
	x := watchWrites(t, errRole)
	x.w.readsFailing = func() bool { return true }
	for i := 0; i < 5; i++ {
		x.tick()
	}
	x.mustClose("five refused probes", "port49d's role in etcd may not read or write")
}

// While the listeners wait to open, /readyz follows the cause: closed for a
// role, then full, it says full.
func TestTheWaitToOpenTellsReadyzANewCause(t *testing.T) {
	s := newProbeScript(errFull)
	st := &writeState{}
	st.bind(metrics.New(prometheus.NewRegistry()))
	st.close(causeRole, time.Second)
	w := newWriteWatch(s.probe, time.Second, st, io.Discard)
	ticks := make(chan time.Time)
	w.ticker = func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} }
	lines := make(chan string, 4)
	w.said = func(l string) { lines <- l }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.accepted(ctx)
	ticks <- time.Time{}
	select {
	case l := <-lines:
		if !strings.Contains(l, "is full") {
			t.Fatalf("/readyz was told %q, want the full store's line", l)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("/readyz was told nothing")
	}
}

// A start is kept closed by what its probes met. slowStart is a state a start
// left closed after the given failed probes, none of them run-closed.
func slowStart(causes ...writeCause) *writeState {
	st := &writeState{}
	st.bind(metrics.New(prometheus.NewRegistry()))
	for _, c := range causes {
		st.keepClosed(c, 500*time.Millisecond)
	}
	return st
}

// A cold start whose probes only timed out opens at the first accepted one.
func TestAStartThatOnlyTimedOutOpensAtTheFirstAcceptedProbe(t *testing.T) {
	for _, causes := range [][]writeCause{{causeHanging}, {causeHanging, causeHanging}} {
		if st := slowStart(causes...); !st.opensAtOnce(false) {
			t.Fatalf("after %v: the start does not open at the first accepted probe", causes)
		}
	}
}

// Every other cause at a start keeps the five accepted probes, whether it came
// first, last or between timeouts; each is a mutation of the rule above.
func TestAStartThatMetAnythingButATimeoutKeepsTheFiveProbes(t *testing.T) {
	for _, other := range []writeCause{causeFull, causeCorrupt, causeRole} {
		for _, causes := range [][]writeCause{{other}, {causeHanging, other}, {other, causeHanging}, {causeHanging, other, causeHanging}} {
			if st := slowStart(causes...); st.opensAtOnce(false) {
				t.Fatalf("after %v the start opens at the first accepted probe", causes)
			}
		}
	}
}

// A run after a store gone, whether the write watch or the health checks made
// it, keeps the five probes even when its start probe only timed out.
func TestARunAfterAStoreGoneKeepsTheFiveProbes(t *testing.T) {
	if slowStart(causeHanging).opensAtOnce(true) {
		t.Fatal("a run after a store gone (health close) opens at the first accepted probe")
	}
	st := slowStart()
	st.close(causeHanging, time.Second)
	st.keepClosed(causeHanging, time.Second)
	if st.opensAtOnce(true) {
		t.Fatal("a run after a close for writes opens at the first accepted probe")
	}
}

// What a start met is forgotten when the listeners open: a later slow start
// is judged by its own probes.
func TestWhatAStartMetIsForgottenWhenItOpens(t *testing.T) {
	st := slowStart(causeFull)
	st.ok()
	st.keepClosed(causeHanging, time.Second)
	if !st.opensAtOnce(false) {
		t.Fatal("a full store at an earlier start still keeps the five")
	}
}

// After the open the next probe comes within firstIn, not after a full
// interval, and then the schedule is the ordinary one: five scheduled probes
// in a row that fail close, counting the soon one.
func TestTheProbeAfterASlowStartComesSoon(t *testing.T) {
	x := watchWritesSoon(t, 20*time.Millisecond, errHang)
	select {
	case <-x.s.done:
	case <-time.After(3 * time.Second):
		t.Fatal("no probe was made within 3s of the open, with the ticker still")
	}
	select {
	case <-x.handled:
	case <-time.After(3 * time.Second):
		t.Fatal("the soon probe was not handled")
	}
	if !strings.Contains(x.out.String(), "will close its listeners") {
		t.Fatalf("a soon probe that failed was not said as a first failure:\n%s", x.out.String())
	}
	x.mustStayOpen("one failed probe after the open")
	// four more failed scheduled probes close it, as for a running port49d.
	x.s.mu.Lock()
	x.s.steps = []error{errHang}
	x.s.mu.Unlock()
	for i := 0; i < 3; i++ {
		x.tick()
		x.mustStayOpen("a failed probe before the fifth")
	}
	x.tick()
	x.mustClose("the fifth failed scheduled probe in a row", "does not finish")
}

// Without firstIn, nothing probes before a tick: the running port49d's
// schedule is unchanged.
func TestARunningWatchHasNoSoonProbe(t *testing.T) {
	x := watchWrites(t, nil)
	select {
	case <-x.s.done:
		t.Fatal("a watch with no firstIn made a probe before its first tick")
	case <-time.After(150 * time.Millisecond):
	}
}

// watchWritesSoon is watchWrites with firstIn set before the watch starts.
func watchWritesSoon(t *testing.T, firstIn time.Duration, steps ...error) *watched {
	t.Helper()
	x := watchWritesStopped(t, steps...)
	x.w.firstIn = firstIn
	x.start()
	return x
}
