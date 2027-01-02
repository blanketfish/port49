package port49d

import (
	"context"
	"fmt"
	"io"
	"log"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/logqueue"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
)

// linePolicy is the policy whose redact: patterns every operator's line is
// read with, beside the built-in ones: the last put in force here. lineValues
// is the config's, the policy's and the inventory's text that holds a secret,
// a refused file's included.
var (
	linePolicy atomic.Pointer[policy.Policy]
	lineValues platform.FileSecrets
)

// redacted is w as stderr and check-config's output are written (spec §5.8).
func redacted(w io.Writer) io.Writer {
	return platform.NewLineRedactor(w, func() []platform.Redaction {
		if p := linePolicy.Load(); p != nil {
			return p.Redactions()
		}
		return platform.AllRedactions()
	}, &lineValues)
}

// logToStderr puts the log package's lines, which the broker's engine and the
// decision log's writer use, through the same redaction, and behind a queue:
// no line is written from a device's path, so a reader of stderr that has
// stopped (it is often the decision log's socket) holds nobody up. The returned
// stop writes what is queued, within what is left of flushBudget, and puts
// stderr back; a process calls it when it ends, after its last line.
func logToStderr() (stop func()) {
	prev := stderr
	flushSpent.Store(0)
	var q *logqueue.Queue
	q = logqueue.New(prev, logqueue.Options{
		Stalled: func() {
			sayLate(q, "the process log has taken no line for a second, so whatever reads standard error is stuck. "+
				"port49 goes on without waiting for it and keeps the lines in order; fix the reader")
		},
		Recovered: func(dropped, kept int) {
			sayLate(q, fmt.Sprintf("standard error is read again; the lines kept were written in order, and %d did not fit "+
				"and were dropped", dropped+kept))
		}})
	stderr = q
	log.SetOutput(q)
	return func() {
		if lost := flushWithin(q.Drain); lost > 0 {
			sayDirect(prev, fmt.Sprintf("port49: standard error was stuck or too slow at the stop, so %d line(s) were not written "+
				"and are lost", lost))
		}
		stderr = prev
		log.SetOutput(prev)
	}
}

// sayLate queues a line about the log itself.
func sayLate(w io.Writer, line string) { fmt.Fprintf(w, "port49: %s\n", line) }

// When a process ends it goes on writing what its logs still hold for as long as writes keep finishing. It gives up
// on a log when no write has finished for flushIdle, and on all of them after flushBudget in all, and the whole stop
// (the listeners, the accounting spool, the logs) is meant to end within stopLimit of the signal, so that a grace
// period of the preStop sleep plus stopLimit plus some slack is enough (spec §9, the log queue).
const (
	flushIdle   = 3 * time.Second
	flushBudget = 20 * time.Second
	stopLimit   = 55 * time.Second
)

// sayDirect writes a line to w without waiting for it: w may be the stuck log the process is giving up on, so the
// write is left to its own goroutine, and the stop waits at most a moment for it.
func sayDirect(w io.Writer, line string) {
	done := make(chan struct{})
	go func() { fmt.Fprintln(w, line); close(done) }()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
	}
}

// flushSpent is how much of flushBudget the logs flushed so far in this process's stop have used; stopStarted is
// when the stop began (unix nanoseconds, 0 before).
var (
	flushSpent  atomic.Int64
	stopStarted atomic.Int64
)

// noteStop remembers when ctx ended, the start of the stop's limit.
func noteStop(ctx context.Context) (forget func() bool) {
	stopStarted.Store(0)
	return context.AfterFunc(ctx, func() { stopStarted.Store(time.Now().UnixNano()) })
}

// flushWithin runs drain with what is left of flushBudget and of the stop's limit (never under 2 s: the logs get a
// moment even when the rest of the stop was slow), charges it what it took, and returns how many records it did not write.
func flushWithin(drain func(idle, total time.Duration) int) int {
	left := flushBudget - time.Duration(flushSpent.Load())
	if at := stopStarted.Load(); at != 0 {
		left = min(left, max(stopLimit-time.Since(time.Unix(0, at)), 2*time.Second))
	}
	if left < 0 {
		left = 0
	}
	start := time.Now()
	lost := drain(min(flushIdle, left), left)
	flushSpent.Add(int64(time.Since(start)))
	return lost
}

// processLog is the decision log of a process: one queue, made when the process starts and drained once, when it
// ends. A run of port49d that ends because the store is gone and starts again does not drain it or drop anything:
// each run attaches its own metrics to it.
type processLog struct {
	b     *decision.Bounded
	proc  atomic.Pointer[string]
	cur   atomic.Pointer[metrics.Metrics]
	carry atomic.Int64 // failed writes counted while no run was attached
	done  sync.Once
}

func newProcessLog(w io.Writer) *processLog {
	p := &processLog{}
	say := stderr // read now: the two lines are said from goroutines of their own, later
	name := func() string {
		if s := p.proc.Load(); s != nil {
			return *s
		}
		return "port49d"
	}
	p.b = decision.NewBoundedJSONLines(w, func() {
		if m := p.cur.Load(); m != nil {
			m.DecisionLogWriteFailures.Inc()
		} else {
			p.carry.Add(1)
		}
	}, logqueue.Options{
		Stalled: func() {
			fmt.Fprintf(say, "%s: the decision log has taken no record for a second, so whatever reads standard output is "+
				"stuck (a full pipe, a log collector, journald on a hung disk). Logins and commands go on without it, and the "+
				"records are kept in order for when it answers. Fix the reader; "+
				"port49_decision_log_oldest_unwritten_seconds is how long the oldest record has waited\n", name())
		},
		Recovered: func(shed, kept int) {
			fmt.Fprintf(say, "%s: the decision log is read again, and the records kept were written in order. %d record(s) of "+
				"unlisted addresses and unvalidated requests and %d other record(s) did not fit while it was stuck, and are "+
				"lost\n", name(), shed, kept)
		}})
	return p
}

// attach gives the run's metrics their gauge and counter, and returns the log for the run to write to.
func (p *processLog) attach(m *metrics.Metrics, proc string) namesHidden {
	p.proc.Store(&proc)
	m.WatchDecisionLog(func() float64 { return p.b.OldestAge().Seconds() })
	p.cur.Store(m)
	if n := p.carry.Swap(0); n > 0 {
		m.DecisionLogWriteFailures.Add(float64(n))
	}
	return namesHidden{p.b}
}

// detach ends a run's use of the log: nothing is drained or dropped.
func (p *processLog) detach() { p.cur.Store(nil) }

// drain writes what is queued, as far as the stop's limits allow, and says what it did not. It does so once.
func (p *processLog) drain() {
	p.done.Do(func() {
		lost := flushWithin(p.b.Drain)
		shed, kept := p.b.Dropped()
		proc := "port49d"
		if s := p.proc.Load(); s != nil {
			proc = *s
		}
		if lost > 0 || shed+kept > 0 {
			fmt.Fprintf(stderr, "%s: at the stop the decision log's reader was stuck or too slow: %d record(s) were not written and "+
				"are lost, and %d more were dropped earlier because the queue was full. Only this line tells it\n", proc, lost, shed+kept)
		}
	})
}

// newDecisionLog is the decision log of a process that runs once (port49-broker): one queue, and its stop.
func newDecisionLog(w io.Writer, m *metrics.Metrics, proc string) (log namesHidden, stop func()) {
	p := newProcessLog(w)
	return p.attach(m, proc), p.drain
}

// sayExit says the error that ends proc, on stderr with the rest of its lines.
// An error with no text is still said, so that an exit is never silent.
func sayExit(proc string, err error) {
	text := err.Error()
	if strings.TrimSpace(text) == "" {
		text = fmt.Sprintf("stopped with an error that has no text (%T); that is a bug in %s: please report it", err, proc)
	}
	fmt.Fprintf(stderr, "%s: %s\n", proc, text)
}

// hideConfigValues and hideBundleValues give lineValues the text a process is
// about to run from, before anything is said of it.
func hideConfigValues(cfg config.Config) {
	cfg.Notices, cfg.Admission = nil, nil // port49's own sentences
	lineValues.Add(textOf(reflect.ValueOf(cfg), nil))
}

func hideBundleValues(policyFile []byte, inv admission.Inventory) {
	values := textOf(reflect.ValueOf(inv), nil)
	var doc yaml.Node
	if yaml.Unmarshal(policyFile, &doc) == nil { // a file that does not parse is refused without its text
		values = textOf(reflect.ValueOf(doc.Content), values)
	}
	lineValues.Add(values)
}

// textOf is every string v's exported fields, elements and keys hold. An
// interface or a function is not followed, nor a YAML alias, which is not a
// field of its own text.
func textOf(v reflect.Value, out []string) []string {
	switch v.Kind() {
	case reflect.String:
		return append(out, v.String())
	case reflect.Pointer:
		if !v.IsNil() {
			return textOf(v.Elem(), out)
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return out
		}
		for i := range v.Len() {
			out = textOf(v.Index(i), out)
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			out = textOf(it.Value(), textOf(it.Key(), out))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() && f.Name != "Alias" {
				out = textOf(v.Field(i), out)
			}
		}
	}
	return out
}

// namesHidden is an Emitter that hides a secret pasted into a device's name
// or platform, or into what an inventory change says of them, in every record:
// one device has one name in the whole log.
type namesHidden struct{ decision.Sink }

func (n namesHidden) Emit(r decision.Record)        { n.Sink.Emit(hideNames(r)) }
func (n namesHidden) Write(r decision.Record) error { return n.Sink.Write(hideNames(r)) }

// WriteQueued is decision.Bounded's, for a record no caller offers again; a sink without it has Write.
func (n namesHidden) WriteQueued(r decision.Record) error {
	if q, ok := n.Sink.(interface{ WriteQueued(decision.Record) error }); ok {
		return q.WriteQueued(hideNames(r))
	}
	return n.Sink.Write(hideNames(r))
}

// Forget and LastWrite are decision.Bounded's, which the accounting spool uses through this wrapper.
func (n namesHidden) Forget() int {
	if b, ok := n.Sink.(interface{ Forget() int }); ok {
		return b.Forget()
	}
	return 0
}

func (n namesHidden) LastWrite() time.Time {
	if b, ok := n.Sink.(interface{ LastWrite() time.Time }); ok {
		return b.LastWrite()
	}
	return time.Time{}
}

func hideNames(r decision.Record) decision.Record {
	if r.Device != nil {
		d := *r.Device
		d.Name, d.Platform = platform.HideSecrets(d.Name), platform.HideSecrets(d.Platform)
		r.Device = &d
	}
	if r.Change != nil {
		c := *r.Change
		c.From, c.To = platform.HideSecrets(c.From), platform.HideSecrets(c.To)
		c.Scope = platform.HideSecrets(c.Scope) // c.Address is written from a parsed address
		r.Change = &c
	}
	return r
}

// spoolLine is the line that ends a stop: it says the spool is drained only when it is, and otherwise how many records
// stay in it for the next start.
func spoolLine(remaining int) string {
	if remaining <= 0 {
		return "port49d: accounting spool drained, exiting"
	}
	return fmt.Sprintf("port49d: %d accounting record(s) stay in the spool for the next start, exiting", remaining)
}
