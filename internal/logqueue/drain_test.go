package logqueue

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// slow is a log that takes each write for a fixed time.
type slow struct {
	each time.Duration
	mu   sync.Mutex
	got  []string
	n    atomic.Int64
}

func (s *slow) Write(p []byte) (int, error) {
	time.Sleep(s.each)
	s.mu.Lock()
	s.got = append(s.got, string(p))
	s.mu.Unlock()
	s.n.Add(1)
	return len(p), nil
}

func (s *slow) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

func queueUp(t *testing.T, q *Queue, n int) {
	t.Helper()
	for range n {
		_ = q.Put([]byte("x\n"), Keep, true)
	}
}

func TestADrainGoesOnWhileEveryWriteFinishesWithinTheIdleLimit(t *testing.T) {
	s := &slow{each: 40 * time.Millisecond}
	q := New(s, Options{Wait: 5 * time.Millisecond})
	for range 30 {
		go func() { _ = q.Put([]byte("x\n"), Keep, true) }()
	}
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	lost := q.Drain(300*time.Millisecond, 20*time.Second)
	if lost != 0 || s.count() != 30 {
		t.Fatalf("lost %d, written %d of 30 (took %v)", lost, s.count(), time.Since(start))
	}
	if time.Since(start) < 800*time.Millisecond {
		t.Fatalf("the drain took %v: it did not write through a queue that needs over a second", time.Since(start))
	}
}

func TestADrainGivesUpWhenNoWriteHasFinishedForTheIdleLimit(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{Wait: 5 * time.Millisecond})
	queueUp(t, q, 5)
	start := time.Now()
	lost := q.Drain(200*time.Millisecond, 20*time.Second)
	d := time.Since(start)
	if d < 150*time.Millisecond || d > time.Second {
		t.Fatalf("gave up after %v, want about 200 ms", d)
	}
	if lost != 5 {
		t.Fatalf("lost %d, want 5 (one in the writer's hands, four queued)", lost)
	}
}

func TestADrainGivesUpAtTheTotalLimitEvenWhileWritesFinish(t *testing.T) {
	s := &slow{each: 20 * time.Millisecond}
	q := New(s, Options{Wait: time.Millisecond})
	for range 300 {
		go func() { _ = q.Put([]byte("x\n"), Keep, true) }()
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	lost := q.Drain(time.Second, 300*time.Millisecond)
	d := time.Since(start)
	if d < 250*time.Millisecond || d > 900*time.Millisecond {
		t.Fatalf("stopped after %v, want about 300 ms", d)
	}
	if lost == 0 || lost+s.count() < 299 {
		t.Fatalf("lost %d and wrote %d: the two must add up to the 300 records (one may be in a write)", lost, s.count())
	}
}

func TestADrainOfAnEmptyQueueIsAtOnceAndLosesNothing(t *testing.T) {
	q := New(&slow{}, Options{})
	start := time.Now()
	if lost := q.Drain(0, 0); lost != 0 || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("lost %d after %v", lost, time.Since(start))
	}
}

func TestTheOldestUnwrittenRecordHasAnAgeThatEndsWhenItIsWritten(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{Wait: 10 * time.Millisecond})
	if a := q.OldestAge(); a != 0 {
		t.Fatalf("empty queue: age %v", a)
	}
	queueUp(t, q, 1)
	time.Sleep(60 * time.Millisecond)
	if a := q.OldestAge(); a < 60*time.Millisecond {
		t.Fatalf("one record in the writer's hands, none queued: age %v", a)
	}
	queueUp(t, q, 2)
	time.Sleep(120 * time.Millisecond)
	if a := q.OldestAge(); a < 120*time.Millisecond || a > 2*time.Second {
		t.Fatalf("age %v, want over 120 ms (the first record, which the writer holds)", a)
	}
	g.release()
	waitUntil(t, "an empty queue", func() bool { return q.OldestAge() == 0 })
	if len(g.lines()) != 3 {
		t.Fatalf("wrote %d", len(g.lines()))
	}
}

func TestTheAgeFollowsTheOldestRecordStillQueuedNotTheNewest(t *testing.T) {
	s := &slow{each: 100 * time.Millisecond}
	q := New(s, Options{Wait: time.Millisecond})
	for range 6 {
		go func() { _ = q.Put([]byte("x\n"), Keep, true) }()
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(250 * time.Millisecond)
	a := q.OldestAge()
	if a < 150*time.Millisecond || a > 450*time.Millisecond {
		t.Fatalf("age %v: the oldest record unwritten is about 250 ms old, minus what has been written", a)
	}
	q.Drain(time.Second, 5*time.Second)
}

// A record put with keep false (an accounting record) keeps its place when its caller gives up, and the retry of the same
// bytes waits for that record: it is written once, and the caller is told so only when it is written.
func TestARecordOfACallerThatRetriesKeepsItsPlaceAndIsWrittenOnce(t *testing.T) {
	s := &slow{each: 40 * time.Millisecond}
	q := New(s, Options{Wait: 100 * time.Millisecond})
	for range 30 { // a backlog of 1.2 s, well over the wait
		go func() { _ = q.Put([]byte("d\n"), Keep, true) }()
	}
	time.Sleep(30 * time.Millisecond)
	tries, start := 0, time.Now()
	for {
		tries++
		err := q.Put([]byte("acct\n"), Keep, false)
		if err == nil {
			break
		}
		if !errors.Is(err, ErrStalled) || tries > 40 {
			t.Fatalf("try %d: %v", tries, err)
		}
	}
	if tries < 2 {
		t.Fatalf("the record got through at the first try: the backlog was not over the wait")
	}
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Fatalf("took %v for a backlog of 1.2 s: the retries started at the end of the queue", d)
	}
	q.Drain(time.Second, 5*time.Second)
	n := 0
	for _, l := range s.got {
		if l == "acct\n" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("written %d times, want 1", n)
	}
}

func TestARetryAfterTheRecordWasWrittenIsToldSoAndWritesNothing(t *testing.T) {
	s := &slow{each: 150 * time.Millisecond}
	q := New(s, Options{Wait: 20 * time.Millisecond})
	if err := q.Put([]byte("a\n"), Keep, false); !errors.Is(err, ErrStalled) {
		t.Fatalf("first: %v", err)
	}
	waitUntil(t, "the write", func() bool { return s.count() == 1 })
	if err := q.Put([]byte("a\n"), Keep, false); err != nil {
		t.Fatalf("retry after it was written: %v", err)
	}
	q.Close(time.Second)
	if s.count() != 1 {
		t.Fatalf("written %d times", s.count())
	}
}

func TestAStoppingCallerTakesItsUnwrittenRecordsBackOutOfTheQueue(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{Wait: 10 * time.Millisecond})
	_ = q.Put([]byte("held\n"), Keep, true) // in the writer's hands
	for range 3 {
		_ = q.Put([]byte("acct\n"), Keep, false)
		_ = q.Put([]byte("acct2\n"), Keep, false)
	}
	if n := q.Forget(); n != 2 {
		t.Fatalf("took back %d, want 2 (the record in the writer's hands cannot be)", n)
	}
	g.release()
	q.Close(time.Second)
	for _, l := range g.lines() {
		if l != "held\n" {
			t.Fatalf("a record its caller took back was written: %q", g.lines())
		}
	}
}

func TestTheLastWriteIsWhenAWriteLastFinished(t *testing.T) {
	s := &slow{each: time.Millisecond}
	q := New(s, Options{})
	if !q.LastWrite().IsZero() {
		t.Fatal("a write before any")
	}
	_ = q.Put([]byte("a\n"), Keep, true)
	if time.Since(q.LastWrite()) > time.Second {
		t.Fatalf("last write %v", q.LastWrite())
	}
}

func TestARetryAfterACleanCloseIsToldHowTheWriteEndedAndWritesNothing(t *testing.T) {
	s := &slow{each: 100 * time.Millisecond}
	q := New(s, Options{Wait: 20 * time.Millisecond})
	if err := q.Put([]byte("a\n"), Keep, false); !errors.Is(err, ErrStalled) {
		t.Fatalf("first: %v", err)
	}
	if !q.Close(2 * time.Second) {
		t.Fatal("Close did not write it")
	}
	if err := q.Put([]byte("a\n"), Keep, false); err != nil {
		t.Fatalf("retry after the close: %v", err)
	}
	if s.count() != 1 {
		t.Fatalf("written %d times, want once", s.count())
	}
}

// A record the queue has no room for, put with keep false, is not lost: its caller keeps it. It is not counted as dropped.
func TestARecordOfACallerThatKeepsItIsNotCountedWhenTheQueueIsFull(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{MaxRecords: 1, Wait: 10 * time.Millisecond})
	_ = q.Put([]byte("held\n"), Keep, true)
	_ = q.Put([]byte("queued\n"), Keep, true)
	if err := q.Put([]byte("acct\n"), Keep, false); !errors.Is(err, ErrFull) {
		t.Fatalf("%v", err)
	}
	if shed, kept := q.Dropped(); shed+kept != 0 {
		t.Fatalf("%d counted as dropped", shed+kept)
	}
	_ = q.Put([]byte("emit\n"), Keep, true) // a caller that does not keep its record: this one is dropped
	if _, kept := q.Dropped(); kept != 1 {
		t.Fatalf("%d counted, want 1", kept)
	}
	g.release()
	q.Close(time.Second)
}

// The record the writer holds when a caller stops stays known, so the next caller's retry is told how it ended.
func TestAStoppingCallerLeavesTheRecordInTheWritersHandsKnown(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{Wait: 10 * time.Millisecond})
	if err := q.Put([]byte("acct\n"), Keep, false); !errors.Is(err, ErrStalled) {
		t.Fatalf("%v", err)
	}
	if n := q.Forget(); n != 0 {
		t.Fatalf("took back %d", n)
	}
	g.release()
	waitUntil(t, "the write", func() bool { return len(g.lines()) == 1 })
	if err := q.Put([]byte("acct\n"), Keep, false); err != nil {
		t.Fatalf("the next caller's retry: %v", err)
	}
	q.Close(time.Second)
	if len(g.lines()) != 1 {
		t.Fatalf("written %d times", len(g.lines()))
	}
}
