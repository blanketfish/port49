package decision

import (
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/logqueue"
)

// hung is a log whose reader has stopped until release is closed.
type hung struct {
	release chan struct{}
	in      chan struct{}
	mu      sync.Mutex
	got     strings.Builder
}

func newHung() *hung { return &hung{release: make(chan struct{}), in: make(chan struct{}, 64)} }

func (h *hung) Write(p []byte) (int, error) {
	h.in <- struct{}{}
	<-h.release
	h.mu.Lock()
	defer h.mu.Unlock()
	h.got.Write(p)
	return len(p), nil
}

func (h *hung) text() string { h.mu.Lock(); defer h.mu.Unlock(); return h.got.String() }

func rec(event string) Record { return Record{TS: time.Unix(1, 0), Event: event} }

func TestEmitOnAStalledLogAnswersAfterTheWaitAndCountsNoFailure(t *testing.T) {
	h := newHung()
	var fails atomic.Int32
	b := NewBoundedJSONLines(h, func() { fails.Add(1) }, logqueue.Options{Wait: 30 * time.Millisecond})
	b.Emit(rec("a"))
	b.Emit(rec("b"))
	if fails.Load() != 0 {
		t.Fatalf("%d failures counted for records that are queued, want 0", fails.Load())
	}
	close(h.release)
	if !b.Close(time.Second) {
		t.Fatal("not flushed")
	}
	got := h.text()
	if strings.Index(got, `"event":"a"`) < 0 || strings.Index(got, `"event":"a"`) > strings.Index(got, `"event":"b"`) {
		t.Fatalf("the queued records were not written in order: %q", got)
	}
}

func TestWriteOnAStalledLogKeepsItsRecordQueuedAndForgetTakesItBack(t *testing.T) {
	h := newHung()
	b := NewBoundedJSONLines(h, nil, logqueue.Options{Wait: 30 * time.Millisecond})
	go b.Emit(rec("held"))
	<-h.in
	if err := b.Write(rec("again")); !errors.Is(err, logqueue.ErrStalled) {
		t.Fatalf("%v", err)
	}
	if n := b.Forget(); n != 1 {
		t.Fatalf("took back %d records, want 1", n)
	}
	close(h.release)
	b.Close(time.Second)
	if strings.Contains(h.text(), "again") {
		t.Fatalf("a record its caller took back was written: %q", h.text())
	}
}

func TestAFullQueueDropsUnvalidatedRecordsBeforeDecisions(t *testing.T) {
	h := newHung()
	b := NewBoundedJSONLines(h, nil, logqueue.Options{MaxRecords: 8, Wait: 20 * time.Millisecond})
	go b.Emit(rec("held"))
	<-h.in
	b.Emit(rec("stall"))
	u := rec(EventUnvalidated)
	u.Unvalidated = &Unvalidated{Source: "192.0.2.1", Diagnosis: "not_tacacs"}
	for range 20 {
		b.Emit(u)
	}
	for range 7 {
		b.Emit(rec("decision"))
	}
	close(h.release)
	b.Close(time.Second)
	got := h.text()
	if n := strings.Count(got, `"event":"decision"`); n != 7 {
		t.Fatalf("%d decisions written, want all 7: the unvalidated records took their room", n)
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

// A refused write is counted once and said with its cause, at most once a minute, as an unqueued log says it.
func TestAFailedWriteIsCountedOnceAndSaidWithItsCause(t *testing.T) {
	var out strings.Builder
	var mu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return out.Write(p) }))
	defer log.SetOutput(os.Stderr)
	var fails atomic.Int32
	b := NewBoundedJSONLines(fullDisk{}, func() { fails.Add(1) }, logqueue.Options{})
	for range 3 {
		if err := b.Write(rec("x")); err == nil {
			t.Fatal("no error for a refused write")
		}
	}
	b.Close(time.Second)
	if fails.Load() != 3 {
		t.Fatalf("%d failures counted for 3 refused writes", fails.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if n := strings.Count(out.String(), "decision: write failed: no space left on device"); n != 1 {
		t.Fatalf("the cause was said %d times, want once: %q", n, out.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// A record no caller offers again (a mint's) has landed once it is queued, and stays queued behind a stalled log.
func TestAQueuedRecordHasLandedAndIsWrittenWhenTheReaderReturns(t *testing.T) {
	h := newHung()
	var fails atomic.Int32
	b := NewBoundedJSONLines(h, func() { fails.Add(1) }, logqueue.Options{Wait: 30 * time.Millisecond})
	for _, ev := range []string{"a", "b", "c"} {
		if err := b.WriteQueued(rec(ev)); err != nil {
			t.Fatalf("%s: %v", ev, err)
		}
	}
	if fails.Load() != 0 {
		t.Fatalf("a queued record is no failed write: %d", fails.Load())
	}
	close(h.release)
	b.Close(time.Second)
	if n := strings.Count(h.text(), `"event":`); n != 3 {
		t.Fatalf("%d of 3 records written", n)
	}
}

// A Buffer's records reach a bounded sink as queued, not withdrawn.
func TestBufferedRecordsStayQueuedBehindAStalledLog(t *testing.T) {
	h := newHung()
	b := NewBoundedJSONLines(h, nil, logqueue.Options{Wait: 30 * time.Millisecond})
	buf := NewBuffer()
	for _, ev := range []string{"a", "b", "c"} {
		buf.Emit(rec(ev))
	}
	var landed int
	buf.Flush(b, func(_ Record, err error) {
		if err == nil {
			landed++
		}
	})
	if landed != 3 {
		t.Fatalf("%d of 3 buffered records landed", landed)
	}
	close(h.release)
	b.Close(time.Second)
	if n := strings.Count(h.text(), `"event":`); n != 3 {
		t.Fatalf("%d of 3 written", n)
	}
}

// A token request that names no one goes first when the queue is full.
func TestARequestThatNamedNoOneIsDroppedBeforeADecision(t *testing.T) {
	anon := Record{Event: EventMint, Verdict: VerdictDeny}
	if classOf(anon) != logqueue.Shed {
		t.Fatal("an anonymous mint refusal is not shed first")
	}
	named := Record{Event: EventMint, Verdict: VerdictDeny, Principal: "user:alice@example.com"}
	if classOf(named) != logqueue.Keep {
		t.Fatal("a named one is shed")
	}
}

func TestADroppedRecordAndALostOneAreCountedAsFailures(t *testing.T) {
	h := newHung()
	var fails atomic.Int32
	b := NewBoundedJSONLines(h, func() { fails.Add(1) }, logqueue.Options{MaxRecords: 2, Wait: 20 * time.Millisecond})
	for _, e := range []string{"a", "b", "c", "d"} { // the writer holds a; b and c fill the queue; d is dropped
		b.Emit(rec(e))
	}
	if got := fails.Load(); got != 1 {
		t.Fatalf("%d failures counted for one dropped record, want 1", got)
	}
	if lost := b.Drain(50*time.Millisecond, time.Second); lost != 3 {
		t.Fatalf("lost %d at the stop, want 3", lost)
	}
	if got := fails.Load(); got != 4 {
		t.Fatalf("%d failures counted after the stop gave up on 3 records, want 4", got)
	}
	close(h.release)
}

// An accounting record the full queue has no room for is kept by the spool: it is no lost record, and no failed write.
func TestAnAccountingRecordThatFindsTheQueueFullIsNotCountedAsFailed(t *testing.T) {
	h := newHung()
	var fails atomic.Int32
	b := NewBoundedJSONLines(h, func() { fails.Add(1) }, logqueue.Options{MaxRecords: 1, Wait: 20 * time.Millisecond})
	b.Emit(rec("a"))
	b.Emit(rec("b"))
	if err := b.Write(rec("acct")); !errors.Is(err, logqueue.ErrFull) {
		t.Fatalf("%v", err)
	}
	if fails.Load() != 0 {
		t.Fatalf("%d failures counted for a record its caller keeps", fails.Load())
	}
	close(h.release)
	b.Close(time.Second)
}
