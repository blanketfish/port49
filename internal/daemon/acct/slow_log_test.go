package acct

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/logqueue"
)

// slowLog is a reader that takes each write for d; with gate set it takes nothing until the gate is closed.
type slowLog struct {
	mu   sync.Mutex
	d    time.Duration
	gate chan struct{}
	buf  strings.Builder
}

func (s *slowLog) Write(p []byte) (int, error) {
	if s.gate != nil {
		<-s.gate
	}
	time.Sleep(s.d)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Write(p)
	return len(p), nil
}

func (s *slowLog) count(event string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Count(s.buf.String(), `"event":"`+event+`"`)
}

func (s *slowLog) text() string { s.mu.Lock(); defer s.mu.Unlock(); return s.buf.String() }

func spoolOn(t *testing.T, w *slowLog, o logqueue.Options) (*Spool, *decision.Bounded) {
	t.Helper()
	b := decision.NewBoundedJSONLines(w, nil, o)
	sp, err := NewSpool(1000, filepath.Join(t.TempDir(), "o.jsonl"), b, metrics.New(prometheus.NewRegistry()))
	if err != nil {
		t.Fatal(err)
	}
	return sp, b
}

// A reader that moves but has a backlog over the wait (here 2 s, against a wait of 0.3 s): each accounting record reaches
// the log, once, while the process runs. The first version's retry started again at the end of the queue, so none did.
func TestAccountingReachesALogWhoseBacklogIsOverTheWait(t *testing.T) {
	w := &slowLog{d: 100 * time.Millisecond}
	sp, b := spoolOn(t, w, logqueue.Options{Wait: 300 * time.Millisecond})
	for i := range 20 {
		go b.Emit(decision.Record{TS: time.Now(), Event: "burst", TaskID: fmt.Sprint(i)})
	}
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sp.Run(ctx); close(done) }()
	for i := range 5 {
		if err := sp.Offer(decision.Record{TS: time.Now(), Event: "accounting", TaskID: fmt.Sprintf("a%d", i)}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	deadline := time.Now().Add(8 * time.Second)
	for w.count("accounting") < 5 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := w.count("accounting"); n != 5 {
		t.Fatalf("%d of 5 accounting records in the log after 8 s while the process runs", n)
	}
	cancel()
	<-done
	b.Close(time.Second)
	if n := w.count("accounting"); n != 5 {
		t.Fatalf("%d accounting records in the log at the end, want 5 (each once)", n)
	}
	if sp.Remaining() != 0 {
		t.Fatalf("%d records left in the spool", sp.Remaining())
	}
}

// A stop on a slow reader with a backlog writes the spool's records too, as v0.1.1 did, and the spool says it is empty.
func TestAStopWritesTheSpoolThroughASlowLog(t *testing.T) {
	w := &slowLog{d: 100 * time.Millisecond}
	sp, b := spoolOn(t, w, logqueue.Options{Wait: 300 * time.Millisecond})
	for i := range 30 {
		go b.Emit(decision.Record{TS: time.Now(), Event: "burst", TaskID: fmt.Sprint(i)})
	}
	time.Sleep(50 * time.Millisecond)
	for i := range 5 {
		if err := sp.Offer(decision.Record{TS: time.Now(), Event: "accounting", TaskID: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	sp.Run(ctx)
	if n := w.count("accounting"); n != 5 || sp.Remaining() != 0 {
		t.Fatalf("after %v: %d of 5 accounting records written, %d left in the spool", time.Since(start), n, sp.Remaining())
	}
	b.Close(time.Second)
}

// A stop that gives up (the reader takes nothing) leaves the records in the spool for the next start, says how many, and
// takes them out of the queue, so that the reader coming back does not write them too.
func TestAStopThatGivesUpLeavesTheRecordsInTheSpoolAndOutOfTheQueue(t *testing.T) {
	w := &slowLog{gate: make(chan struct{})}
	sp, b := spoolOn(t, w, logqueue.Options{Wait: 50 * time.Millisecond})
	go b.Emit(decision.Record{TS: time.Now(), Event: "burst"}) // the reader holds this one, so the spool's record waits in the queue
	time.Sleep(100 * time.Millisecond)
	for i := range 5 {
		if err := sp.Offer(decision.Record{TS: time.Now(), Event: "accounting", TaskID: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sp.Run(ctx); close(done) }()
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the spool's stop did not end")
	}
	if sp.Remaining() != 5 {
		t.Fatalf("%d records left in the spool, want 5", sp.Remaining())
	}
	close(w.gate)
	b.Close(2 * time.Second)
	if n := w.count("accounting"); n != 0 {
		t.Fatalf("%d records written after the spool gave them up: they would be written again at the next start", n)
	}
}

// One unreadable line and a stalled log: the gap record is written once, with the time it was built.
func TestAGapRecordIsWrittenOnceWhateverTheStallDoes(t *testing.T) {
	w := &slowLog{gate: make(chan struct{})}
	b := decision.NewBoundedJSONLines(w, nil, logqueue.Options{Wait: 100 * time.Millisecond})
	p := filepath.Join(t.TempDir(), "o.jsonl")
	if err := os.WriteFile(p, []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sp, err := NewSpool(1000, p, b, metrics.New(prometheus.NewRegistry()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sp.Run(ctx); close(done) }()
	time.Sleep(4 * time.Second)
	close(w.gate)
	time.Sleep(3 * time.Second)
	cancel()
	<-done
	b.Close(time.Second)
	if n := w.count("account_gap"); n != 1 {
		t.Fatalf("%d gap records for one dropped record:\n%s", n, w.text())
	}
}

// The spool's stop has a limit even while the log moves: what it has not written stays on disk for the next start.
func TestTheSpoolDrainHasALimit(t *testing.T) {
	old := stopLimit
	stopLimit = 600 * time.Millisecond
	t.Cleanup(func() { stopLimit = old })
	w := &slowLog{d: 100 * time.Millisecond}
	sp, b := spoolOn(t, w, logqueue.Options{Wait: 300 * time.Millisecond})
	for i := range 30 {
		if err := sp.Offer(decision.Record{TS: time.Now(), Event: "accounting", TaskID: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	sp.Run(ctx)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the stop took %v with a limit of 600 ms", d)
	}
	if n := sp.Remaining(); n == 0 || n > 29 {
		t.Fatalf("%d records left in the spool: the limit did not end the drain part way", n)
	}
	b.Close(time.Second)
	if n := w.count("accounting"); n+sp.Remaining() < 30 || n == 0 {
		t.Fatalf("%d written and %d left of 30", n, sp.Remaining())
	}
}

// A record that the decision log holds in its queue is no refusal: the next pass asks again soon (the queue decides when it
// is written), and nothing is counted or backed off as for a log that refuses.
type queuedSink struct {
	decision.Sink
	err error
}

func (q queuedSink) Write(decision.Record) error { return q.err }

func TestARecordQueuedInTheLogIsNoRefusalAndIsAskedAgainSoon(t *testing.T) {
	sp, err := NewSpool(16, filepath.Join(t.TempDir(), "o.jsonl"), queuedSink{err: logqueue.ErrStalled}, metrics.New(prometheus.NewRegistry()))
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.Offer(decision.Record{TS: time.Now(), Event: "accounting", TaskID: "t1"}); err != nil {
		t.Fatal(err)
	}
	sp.drainOnce()
	if !sp.sinkRefused || !sp.sinkQueued || sp.sinkRefusals != 0 {
		t.Fatalf("refused %v, queued %v, refusals %d: a queued record is waiting, not refused", sp.sinkRefused, sp.sinkQueued, sp.sinkRefusals)
	}
	sp.sink = queuedSink{err: errors.New("no space left on device")}
	sp.drainOnce()
	if !sp.sinkRefused || sp.sinkQueued {
		t.Fatalf("a write error: refused %v, queued %v", sp.sinkRefused, sp.sinkQueued)
	}
}
