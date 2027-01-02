package port49d

import (
	"fmt"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
)

// A stop goes on writing while the log's reader takes records, slowly: 20 records at 250 ms each need 5 s, more than
// the 2 s the first version gave the stop.
func TestAStopOnASlowDecisionLogWritesEverythingQueued(t *testing.T) {
	sw := newStallWriter()
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	m := metrics.New(prometheus.NewRegistry())
	dl, stop := newDecisionLog(sw, m, "port49d")
	sw.stop()
	for i := range 20 {
		dl.Emit(decision.Record{TS: time.Unix(int64(i), 0), Event: "authen"})
	}
	sw.delay = 250 * time.Millisecond
	sw.resume()
	start := time.Now()
	stop()
	if n := strings.Count(sw.text(), `"event":`); n != 20 {
		t.Fatalf("%d of 20 records written after %v", n, time.Since(start))
	}
	if d := time.Since(start); d < 3*time.Second {
		t.Fatalf("the stop took %v: the queue needs 5 s, so it did not wait for it", d)
	}
	if got := testutil.ToFloat64(m.DecisionLogWriteFailures); got != 0 {
		t.Fatalf("%v failures counted for records that were all written", got)
	}
}

// The same for standard error.
func TestAStopOnASlowStderrWritesEveryLineQueued(t *testing.T) {
	sw := newStallWriter()
	e := stderr
	t.Cleanup(func() { stderr = e; log.SetOutput(e) })
	stderr = sw
	stop := logToStderr()
	sw.stop()
	for i := range 20 {
		log.Printf("line %d", i)
	}
	sw.delay = 250 * time.Millisecond
	sw.resume()
	stop()
	for i := range 20 {
		if !strings.Contains(sw.text(), fmt.Sprintf("line %d\n", i)) {
			t.Fatalf("line %d was not written", i)
		}
	}
}

// A stop gives up after 20 s in all even if writes keep finishing, and says, with a count, what it did not write; the
// records are counted as failed writes.
func TestAStopOnAReaderThatTakesNothingGivesUpAndCountsWhatItLost(t *testing.T) {
	sw := newStallWriter()
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	m := metrics.New(prometheus.NewRegistry())
	dl, stop := newDecisionLog(sw, m, "port49d")
	sw.stop()
	for i := range 5 {
		dl.Emit(decision.Record{TS: time.Unix(int64(i), 0), Event: "authen"})
	}
	start := time.Now()
	stop() // the reader takes nothing: gives up after the idle limit
	if d := time.Since(start); d < flushIdle-500*time.Millisecond || d > flushIdle+time.Second {
		t.Fatalf("stop took %v, want about %v", d, flushIdle)
	}
	if !strings.Contains(out.String(), "5 record(s) were not written and are lost") {
		t.Fatalf("no count of what was lost: %q", out.String())
	}
	if got := testutil.ToFloat64(m.DecisionLogWriteFailures); got != 5 {
		t.Fatalf("%v failures counted, want the 5 lost records", got)
	}
	sw.resume()
}

// The logs of one stop share 20 s in all, and none waits longer than 3 s for a write to finish.
func TestTheLogsOfOneStopShareTheTotalBudget(t *testing.T) {
	type call struct{ idle, total time.Duration }
	var got []call
	drain := func(idle, total time.Duration) int { got = append(got, call{idle, total}); return 0 }
	flushSpent.Store(0)
	flushWithin(drain)
	flushSpent.Store(int64(19 * time.Second))
	flushWithin(drain)
	flushSpent.Store(int64(25 * time.Second))
	flushWithin(drain)
	flushSpent.Store(0)
	want := []call{{3 * time.Second, 20 * time.Second}, {time.Second, time.Second}, {0, 0}}
	for i, w := range want {
		if i >= len(got) || got[i].idle != w.idle || got[i].total > w.total || got[i].total < w.total-time.Second {
			t.Fatalf("call %d: got %v, want about %v", i, got, want)
		}
	}
}

// A run that ends because the store is gone, and the run after it, share one decision log: nothing is drained or dropped
// between them, and the new run's metrics show what waits.
func TestTheDecisionLogOutlivesARunAndTheNextRunsMetricsShowIt(t *testing.T) {
	sw := newStallWriter()
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	p := newProcessLog(sw)
	m1 := metrics.New(prometheus.NewRegistry())
	dl := p.attach(m1, "port49d")
	sw.stop()
	for i := range 3 {
		dl.Emit(decision.Record{TS: time.Unix(int64(i), 0), Event: "authen"})
	}
	p.detach()
	m2 := metrics.New(prometheus.NewRegistry())
	dl = p.attach(m2, "port49d")
	if age := testutil.ToFloat64(m2.DecisionLogOldestUnwritten); age < 1 {
		t.Fatalf("the second run's gauge says %v s: the queue was lost between the runs", age)
	}
	sw.resume()
	p.drain()
	if n := strings.Count(sw.text(), `"event":`); n != 3 {
		t.Fatalf("%d of 3 records written at the end of the process", n)
	}
	p.drain() // once
}

func TestAFailedWriteBetweenRunsIsCountedByTheNextRun(t *testing.T) {
	p := newProcessLog(failingWriter{})
	m1 := metrics.New(prometheus.NewRegistry())
	dl := p.attach(m1, "port49d")
	p.detach()
	dl.Emit(decision.Record{TS: time.Unix(1, 0), Event: "authen"})
	m2 := metrics.New(prometheus.NewRegistry())
	p.attach(m2, "port49d")
	if got := testutil.ToFloat64(m2.DecisionLogWriteFailures); got != 1 {
		t.Fatalf("the next run counts %v failed writes, want 1", got)
	}
	if got := testutil.ToFloat64(m1.DecisionLogWriteFailures); got != 0 {
		t.Fatalf("the ended run counts %v", got)
	}
	p.drain()
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, fmt.Errorf("no space left on device") }

func TestTheStopLineSaysSpoolDrainedOnlyWhenItIs(t *testing.T) {
	if got := spoolLine(0); got != "port49d: accounting spool drained, exiting" {
		t.Fatal(got)
	}
	if got := spoolLine(7); !strings.Contains(got, "7 accounting record(s) stay in the spool for the next start") || strings.Contains(got, "drained") {
		t.Fatal(got)
	}
}

// The whole stop is meant to end within stopLimit of the signal: the logs get what is left, and never under 2 s.
func TestTheLogsGetWhatIsLeftOfTheStopsLimit(t *testing.T) {
	var total time.Duration
	drain := func(_, tt time.Duration) int { total = tt; return 0 }
	t.Cleanup(func() { stopStarted.Store(0); flushSpent.Store(0) })
	flushSpent.Store(0)
	stopStarted.Store(time.Now().Add(-30 * time.Second).UnixNano())
	flushWithin(drain)
	if total < 19*time.Second || total > 20*time.Second {
		t.Fatalf("30 s into the stop the logs get %v, want the 20 s budget", total)
	}
	stopStarted.Store(time.Now().Add(-45 * time.Second).UnixNano())
	flushWithin(drain)
	if total < 9*time.Second || total > 10*time.Second {
		t.Fatalf("45 s into the stop the logs get %v, want 10 s", total)
	}
	stopStarted.Store(time.Now().Add(-70 * time.Second).UnixNano())
	flushWithin(drain)
	if total != 2*time.Second {
		t.Fatalf("70 s into the stop the logs get %v, want 2 s", total)
	}
}

// The stop's drain happens once: a second call neither waits nor says its line again.
func TestTheProcessLogIsDrainedOnce(t *testing.T) {
	sw := newStallWriter()
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	flushSpent.Store(0)
	p := newProcessLog(sw)
	dl := p.attach(metrics.New(prometheus.NewRegistry()), "port49d")
	sw.stop()
	dl.Emit(decision.Record{TS: time.Unix(1, 0), Event: "authen"})
	p.drain()
	start := time.Now()
	p.drain()
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("the second drain took %v", d)
	}
	if n := strings.Count(out.String(), "were not written and are lost"); n != 1 {
		t.Fatalf("the line was said %d times: %q", n, out.String())
	}
	sw.resume()
}
