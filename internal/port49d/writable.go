package port49d

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// The write probe's schedule (spec §13, decision 35, the write probe; issue
// #227). None of it is a setting.
// writeProbeEvery is the time between scheduled probes. Each is one raft log
// entry on etcd: 8,640 a day for each port49d. It is a variable only so that
// a test of the whole process need not wait minutes.
var writeProbeEvery = 10 * time.Second

// probeWrites is the write probe, a variable so that a test of the whole
// process can make one time out or be refused.
var probeWrites = func(ctx context.Context, s *etcdstore.Store, scope etcdstore.Scope) error {
	return s.ProbeWrites(ctx, scope)
}

// writeSoonEvery is when the probe after a start that only timed out comes. It
// is a variable only so that a test of the whole process need not wait.
var writeSoonEvery = time.Second

const (
	// writeCloseAfter scheduled probes failed in a row close every listener,
	// when the failure is not one that closes at once.
	writeCloseAfter = 5
	// writeOpenAfter probes accepted in a row open them again.
	writeOpenAfter = 5
)

// etcdPage is the operator's page on a store that is down, full or damaged.
const etcdPage = "https://blanketfish.github.io/port49/latest/troubleshoot/etcd/"

// writeCause is why etcd does not take port49d's writes while it answers reads.
type writeCause string

const (
	causeFull    writeCause = "full"    // over its space quota (alarm NOSPACE)
	causeCorrupt writeCause = "corrupt" // a member reported corruption (alarm CORRUPT)
	causeRole    writeCause = "role"    // port49d's role may not write a key every login writes, or read one every login reads
	causeHanging writeCause = "hanging" // the write got no answer in time
)

// writeCauseOf is the cause a failed probe's error names.
func writeCauseOf(err error) writeCause {
	switch {
	case errors.Is(err, etcdstore.ErrNoSpace):
		return causeFull
	case errors.Is(err, etcdstore.ErrCorrupt):
		return causeCorrupt
	case errors.Is(err, etcdstore.ErrRefused):
		return causeRole
	}
	return causeHanging
}

// atOnce says whether one refused probe is enough to close: the alarm is the
// whole cluster's and stays until someone mends etcd. A refusal by the roles
// can be a role being edited, and a timeout one slow moment.
func (c writeCause) atOnce() bool { return c == causeFull || c == causeCorrupt }

// what says what is wrong and what it costs. timeout is the probe's bound.
func (c writeCause) what(timeout time.Duration) string {
	switch c {
	case causeFull:
		return "etcd, the session store, is full: it answers reads and refuses writes, so no token login can work."
	case causeCorrupt:
		return "etcd, the session store, reports corruption: it refuses every write, so no token login works."
	case causeRole:
		return "port49d's role in etcd may not read or write a key that every token login needs, so token logins fail."
	}
	return fmt.Sprintf("etcd, the session store, answers reads and does not finish port49d's writes within %v, "+
		"so no token login can work.", timeout)
}

// steps says what to do. etcd's refusal by the roles does not name the key,
// so the role's line names the command that prints every grant. Corruption
// gets no steps here: the page has them.
func (c writeCause) steps() string {
	switch c {
	case causeFull:
		return "Make room, then disarm: " + etcdPage + "#etcd-make-room."
	case causeCorrupt:
		return "Compacting does not help: see " + etcdPage + "#etcd-corrupt"
	case causeRole:
		return "Give its role the grants 'port49d store-roles' prints."
	}
	return "Check that every etcd member is healthy and that its disk keeps up."
}

// byItself is the promise that nothing more is asked of the operator. It is
// not made for corruption: a member restored from a snapshot comes under the
// rules for a restored store.
func (c writeCause) byItself() string {
	if c == causeCorrupt {
		return ""
	}
	return " port49d opens again by itself."
}

const (
	writesClosed     = "port49d closed its listeners so devices use local accounts."
	writesStayClosed = "port49d keeps its listeners closed so devices use local accounts."
)

// goneWhy is the store gone a close for c is told as. The run's own lines
// go on from it with "; closing every listener ...", so it ends on no period.
func (c writeCause) goneWhy(timeout time.Duration) string {
	return strings.TrimSuffix(c.what(timeout)+" "+c.steps()+c.byItself(), ".")
}

// writesRefused is a start's probe that etcd did not accept, with the store
// answering reads: an outage to the start's wait (it carries
// store.ErrUnavailable), said in its own words.
type writesRefused struct {
	cause   writeCause
	timeout time.Duration
	err     error
}

func (e *writesRefused) Error() string {
	return fmt.Sprintf("%s %s (%v)", e.cause.what(e.timeout), e.cause.steps(), e.err)
}
func (e *writesRefused) Unwrap() error { return e.err }

// writeState is whether etcd takes port49d's writes, owned by `run` beside
// the failed-check count, so that it outlives a run: the registry is per run,
// and the run after a close must still read 0 and still know that it may
// bind only after writeOpenAfter accepted probes.
type writeState struct {
	mu     sync.Mutex
	cause  writeCause // "" while etcd takes writes
	closed bool       // the listeners are closed for it, or kept closed
	line   string     // what /readyz answers while closed
	m      *metrics.Metrics
	// role is what the last refusal by the roles named: the key and the
	// etcdctl line. Nil when no probe has named one, which leaves the generic
	// words (issue #236).
	role *roleWords
	// missing is how many reads port49d's role is refused that close nothing
	// (grantCheck). Run-owned like cause, so it survives a store gone.
	missing int
	// other: a failed probe of the start was full, corrupt or refused, not a
	// timeout (decision 35, a start that only timed out).
	other bool
}

// roleWords is a refusal by the roles said as the key it names.
type roleWords struct{ what, steps string }

// roleless is said when etcd refuses even the one key every role may read.
// Four things cause it: the user lost its role, the role was deleted, the user
// was deleted, or the role lost several grants, meta/ping among them. One
// repair fits all four, so the words do not guess which.
var roleless = &roleWords{
	what: "etcd refuses port49d even the one key every role may read, so token logins fail. " +
		"port49d's etcd user, its role or that role's grants are missing.",
	steps: "Run 'port49d store-roles' and apply every command it prints, as etcd's root. " +
		"Some will say 'already exists': that is expected, go on with the next.",
}

// roleWordsOf says a refused op of the probe: the key, whether port49d was
// reading or writing it, and the command that grants it.
func roleWordsOf(op etcdstore.RefusedOp) *roleWords {
	verb := "reading"
	if op.Writing {
		verb = "writing"
	}
	return &roleWords{
		what:  fmt.Sprintf("etcd refuses port49d's role %s %s, which every token login needs, so token logins fail.", verb, op.Grant.Key),
		steps: "Run: " + etcdstore.GrantLine(op.Grant),
	}
}

// words are what c is told as, and what to do: the key a probe named for a
// refusal by the roles, when one did. The caller holds s.mu.
func (s *writeState) words(c writeCause, timeout time.Duration) (what, steps string) {
	if c == causeRole && s.role != nil {
		return s.role.what, s.role.steps
	}
	return c.what(timeout), c.steps()
}

// name keeps the grant a refused probe named; nil keeps the generic words.
func (s *writeState) name(r *roleWords) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.role = r
}

// why is the store gone a close for c is told as (writeCause.goneWhy, with the
// key a probe named).
func (s *writeState) why(c writeCause, timeout time.Duration) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	what, steps := s.words(c, timeout)
	return strings.TrimSuffix(what+" "+steps+c.byItself(), ".")
}

// setMissing is the count of reads the role is refused that close nothing.
func (s *writeState) setMissing(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.missing = n
	s.gauge()
}

// bind points the state at a run's registry and gauges it at once. A cause
// that closed nothing is the last run's and is dropped: one probe that timed
// out as etcd went dark would otherwise read 0 through the whole outage,
// beside the health checks' own count, with no watch running to clear it.
func (s *writeState) bind(m *metrics.Metrics) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = m
	if !s.closed {
		s.cause, s.other = "", false
	}
	s.gauge()
}

func (s *writeState) gauge() {
	if s.m == nil {
		return
	}
	s.m.StoreGrantsMissing.Set(float64(s.missing))
	if s.cause == "" {
		s.m.StoreWritable.Set(1)
	} else {
		s.m.StoreWritable.Set(0)
	}
}

// failing records a failed scheduled probe that has not closed anything yet.
func (s *writeState) failing(c writeCause) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cause = c
	s.gauge()
}

// close records that the listeners are closed for c.
func (s *writeState) close(c writeCause, timeout time.Duration) { s.shut(c, timeout, writesClosed) }

// keepClosed records that a start, or a wait to open, found c: the listeners
// were closed already and stay so.
func (s *writeState) keepClosed(c writeCause, timeout time.Duration) {
	s.shut(c, timeout, writesStayClosed)
}

func (s *writeState) shut(c writeCause, timeout time.Duration, how string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if how != writesClosed && c != causeHanging {
		s.other = true
	}
	s.cause, s.closed = c, true
	what, steps := s.words(c, timeout)
	s.line = what + " " + how + " " + steps
	s.gauge()
}

// ok records that etcd takes writes: an accepted scheduled probe while the
// listeners are open, or the last of the probes that open them.
func (s *writeState) ok() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cause, s.closed, s.line, s.role = "", false, "", nil
	s.other = false
	s.gauge()
}

// opensAtOnce says that a start, not a run after a store gone, is closed for
// writes only by timeouts: the first accepted probe then opens the listeners.
func (s *writeState) opensAtOnce(again bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !again && s.closed && !s.other
}

// isClosed says whether the listeners are closed for writes.
func (s *writeState) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// readyLine is what /readyz answers while the listeners are closed for
// writes, and "" otherwise.
func (s *writeState) readyLine() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.line
}

// writeWatch is port49d's write probe on the session store.
type writeWatch struct {
	every, timeout        time.Duration
	closeAfter, openAfter int
	probe                 func(context.Context) error
	// refused, when set, names the grant a probe refused by the roles was
	// refused (RefusedProbeGrant). It names and decides nothing: a failure of
	// its own leaves the generic words.
	refused func(context.Context) (etcdstore.RefusedOp, bool, error)
	// grants, when set, is the check of the reads that close nothing, run
	// after each accepted scheduled probe.
	grants *grantCheck
	kicks  chan struct{} // a login's write was refused: probe at once
	// firstIn, when set, is when the first scheduled probe comes, instead of
	// every: after a start that only timed out, so that a store that hangs
	// again is seen within a second.
	firstIn time.Duration
	state   *writeState
	out     io.Writer
	now     func() time.Time
	// ticker is the schedule; a test's is one it moves by hand.
	ticker func(time.Duration) (<-chan time.Time, func())
	// readsFailing, when set, says that the store health checks are failing
	// now. A probe that got no answer then is not counted: an etcd that
	// answers nothing is the health checks' to close on, at the window
	// etcd.health sets, and it is not "reads answer and writes hang".
	readsFailing func() bool
	// said, when set, is told the line /readyz answers each time the wait to
	// open finds another cause.
	said func(line string)
	// handled, when set, is called after each probe's answer has been handled
	// in full: counted, named and said. A test waits on it, so it reads the
	// watch's lines after they are written and never before.
	handled func()
}

// newWriteWatch is the watch at the fixed schedule, each probe bounded by
// timeout (call_timeout).
func newWriteWatch(probe func(context.Context) error, timeout time.Duration, state *writeState, out io.Writer) *writeWatch {
	return &writeWatch{every: writeProbeEvery, timeout: timeout, closeAfter: writeCloseAfter, openAfter: writeOpenAfter,
		probe: probe, kicks: make(chan struct{}, 1), state: state, out: out, now: time.Now,
		ticker: func(d time.Duration) (<-chan time.Time, func()) {
			t := time.NewTicker(d)
			return t.C, t.Stop
		}}
}

// follow has st's refused writes start a probe. It is given the session
// store's handle alone: a full directory store returns the same refusal and
// must not close port49d.
func (w *writeWatch) follow(st interface{ OnWriteRefused(func(error)) }) {
	st.OnWriteRefused(func(error) { w.kick() })
}

// kick asks for one probe at once. It never blocks: while one is already
// asked for, another adds nothing.
func (w *writeWatch) kick() {
	select {
	case w.kicks <- struct{}{}:
	default:
	}
}

// name asks which grant the roles refused, within w.timeout, and keeps the
// answer for the lines. No answer keeps the generic words.
func (w *writeWatch) name(ctx context.Context) {
	if w.refused == nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	op, ok, err := w.refused(cctx)
	switch {
	case errors.Is(err, etcdstore.ErrNoRole):
		w.state.name(roleless)
	case ok && err == nil:
		w.state.name(roleWordsOf(op))
	default:
		w.state.name(nil)
	}
}

// once is one probe within w.timeout.
func (w *writeWatch) once(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	return w.probe(cctx)
}

// watch probes every w.every, and at once after a kick, until ctx ends, and
// tells gone once, a storeGone:
//
//   - at once when any probe is refused for space or for corruption;
//   - when closeAfter scheduled probes in a row failed any other way. A probe
//     that got no answer while the health checks fail too is passed over: it
//     neither counts nor starts the count again.
//
// A probe made after a kick changes nothing unless it closes at once: a few
// refused logins while a role is edited would otherwise be five failures
// within a second. The first failed scheduled probe is said, with the time
// the listeners will close.
func (w *writeWatch) watch(ctx context.Context, gone func(error)) {
	ticks, stop := w.ticker(w.every)
	defer stop()
	fails := 0
	var soon <-chan time.Time
	if w.firstIn > 0 {
		t := time.NewTimer(w.firstIn)
		defer t.Stop()
		soon = t.C
	}
	for {
		scheduled := false
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			scheduled = true
		case <-soon:
			scheduled, soon = true, nil
		case <-w.kicks:
		}
		done := w.step(ctx, scheduled, &fails, gone)
		if w.handled != nil {
			w.handled()
		}
		if done {
			return
		}
	}
}

// step is one probe and what follows it, and says whether the watch is over.
func (w *writeWatch) step(ctx context.Context, scheduled bool, fails *int, gone func(error)) (done bool) {
	err := w.once(ctx)
	if ctx.Err() != nil {
		return true // the run ending is not the store refusing
	}
	if err == nil {
		if scheduled {
			if *fails > 0 {
				fmt.Fprintln(w.out, "port49d: store: etcd takes port49d's writes and reads again; the listeners stay open")
			}
			*fails = 0
			w.state.ok()
			if w.grants != nil {
				w.grants.once(ctx, w.timeout)
			}
		}
		return false
	}
	cause := writeCauseOf(err)
	if cause.atOnce() {
		w.state.close(cause, w.timeout)
		gone(&storeGone{why: w.state.why(cause, w.timeout)})
		return true
	}
	if !scheduled {
		return false
	}
	if cause == causeHanging && w.readsFailing != nil && w.readsFailing() {
		return false // etcd answers nothing: the health checks' case
	}
	if cause == causeRole {
		w.name(ctx)
	}
	*fails++
	if *fails >= w.closeAfter {
		w.state.close(cause, w.timeout)
		gone(&storeGone{why: w.state.why(cause, w.timeout)})
		return true
	}
	w.state.failing(cause)
	if *fails == 1 {
		at := w.now().Add(time.Duration(w.closeAfter-1) * w.every)
		w.state.mu.Lock()
		what, steps := w.state.words(cause, w.timeout)
		w.state.mu.Unlock()
		fmt.Fprintf(w.out, "port49d: store: %s If the next %d probes fail too, port49d will close its listeners at %s, "+
			"and open sessions end then. %s (%v)\n", what, w.closeAfter-1, at.UTC().Format(time.RFC3339), steps, err)
	}
	return false
}

// openAtOnce is the open after a start that only timed out: the probe that
// was accepted is the first, and it opens the listeners. The next probe is
// made soon, and a running port49d's rules follow.
func (w *writeWatch) openAtOnce() {
	fmt.Fprintf(w.out, "port49d: store: etcd takes a write again after a slow answer; the listeners open now and "+
		"the next write probe is in %v\n", writeSoonEvery)
	w.state.ok()
	w.firstIn = writeSoonEvery
}

// accepted probes every w.every until openAfter probes in a row were
// accepted, and returns nil then, or ctx's error. A failed probe starts the
// count again and is said once per run of failures. The state stays closed
// until the way out, so port49_store_writable reads 0 and /readyz says why
// for as long as the listeners are closed. It says the wait and its end.
func (w *writeWatch) accepted(ctx context.Context) error {
	fmt.Fprintf(w.out, "port49d: store: etcd takes a write again; the listeners open after %d consecutive write "+
		"probes are accepted, one every %v\n", w.openAfter, w.every)
	ticks, stop := w.ticker(w.every)
	defer stop()
	ok, failing := 0, false
	for ok < w.openAfter {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticks:
		}
		err := w.once(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			ok, failing = ok+1, false
			continue
		}
		ok = 0
		cause := writeCauseOf(err)
		if cause == causeRole {
			w.name(ctx)
		}
		w.state.keepClosed(cause, w.timeout)
		if w.said != nil {
			w.said(w.state.readyLine())
		}
		if !failing {
			w.state.mu.Lock()
			what, steps := w.state.words(cause, w.timeout)
			w.state.mu.Unlock()
			fmt.Fprintf(w.out, "port49d: store: %s %s %s counting %d accepted write probes again (%v)\n",
				what, writesStayClosed, steps, w.openAfter, err)
			failing = true
		}
	}
	w.state.ok()
	fmt.Fprintf(w.out, "port49d: store: %d consecutive write probes were accepted\n", w.openAfter)
	return nil
}
