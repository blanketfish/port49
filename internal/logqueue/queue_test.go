package logqueue

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// gate is a log whose reader can be stopped: Write blocks while it is closed.
type gate struct {
	mu   sync.Mutex
	open chan struct{}
	got  []string
	in   chan struct{} // one send per Write that has started
}

func newGate(closed bool) *gate {
	g := &gate{open: make(chan struct{}), in: make(chan struct{}, 1024)}
	if !closed {
		close(g.open)
	}
	return g
}

func (g *gate) Write(p []byte) (int, error) {
	g.in <- struct{}{}
	<-g.open
	g.mu.Lock()
	g.got = append(g.got, string(p))
	g.mu.Unlock()
	return len(p), nil
}

func (g *gate) release() { close(g.open) }

func (g *gate) lines() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.got...)
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestARecordIsWrittenBeforePutReturns(t *testing.T) {
	g := newGate(false)
	q := New(g, Options{})
	for _, s := range []string{"a\n", "b\n", "c\n"} {
		if err := q.Put([]byte(s), Keep, true); err != nil {
			t.Fatal(err)
		}
		if got := g.lines(); got[len(got)-1] != s {
			t.Fatalf("after Put(%q) the log holds %q", s, got)
		}
	}
	if !q.Close(time.Second) {
		t.Fatal("Close did not flush")
	}
}

func TestAStalledLogHoldsACallerForWaitOnlyAndLaterOnesNotAtAll(t *testing.T) {
	g := newGate(true)
	var recovered struct {
		sync.Mutex
		shed, kept int
		n          int
	}
	stalled := make(chan struct{}, 4)
	q := New(g, Options{Wait: 50 * time.Millisecond, Stalled: func() { stalled <- struct{}{} },
		Recovered: func(s, k int) {
			recovered.Lock()
			recovered.shed, recovered.kept, recovered.n = s, k, recovered.n+1
			recovered.Unlock()
		}})
	start := time.Now()
	if err := q.Put([]byte("1\n"), Keep, true); !errors.Is(err, ErrStalled) {
		t.Fatalf("first: %v", err)
	}
	if d := time.Since(start); d < 50*time.Millisecond {
		t.Fatalf("returned before the wait: %v", d)
	}
	<-stalled
	for _, s := range []string{"2\n", "3\n"} {
		start = time.Now()
		if err := q.Put([]byte(s), Keep, true); !errors.Is(err, ErrStalled) {
			t.Fatalf("%q: %v", s, err)
		}
		if d := time.Since(start); d >= 40*time.Millisecond {
			t.Fatalf("a call during the stall waited %v", d)
		}
	}
	g.release()
	waitUntil(t, "the queue written", func() bool { return len(g.lines()) == 3 })
	if got := strings.Join(g.lines(), ""); got != "1\n2\n3\n" {
		t.Fatalf("written %q, want them in order", got)
	}
	waitUntil(t, "Recovered", func() bool { recovered.Lock(); defer recovered.Unlock(); return recovered.n == 1 })
	if len(stalled) != 0 {
		t.Fatal("Stalled called twice for one stall")
	}
	if !q.Close(time.Second) {
		t.Fatal("Close did not flush")
	}
}

func TestARecordOfACallerThatGaveUpIsWrittenOnceWhenTheReaderReturns(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{Wait: 30 * time.Millisecond})
	// The first record is in the writer's hands; the second is queued behind it.
	go q.Put([]byte("held\n"), Keep, true)
	<-g.in
	if err := q.Put([]byte("again\n"), Keep, false); !errors.Is(err, ErrStalled) {
		t.Fatalf("%v", err)
	}
	g.release()
	if !q.Close(time.Second) {
		t.Fatal("Close did not flush")
	}
	if got := strings.Join(g.lines(), ""); got != "held\nagain\n" {
		t.Fatalf("written %q: the record keeps its place and is written once", got)
	}
}

func TestAStalledLogQueuesARecordOfACallerThatWillPutItAgain(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{Wait: 30 * time.Millisecond})
	go q.Put([]byte("held\n"), Keep, true)
	<-g.in
	q.Put([]byte("x\n"), Keep, true) // the stall begins
	if err := q.Put([]byte("w\n"), Keep, false); !errors.Is(err, ErrStalled) {
		t.Fatalf("%v", err)
	}
	g.release()
	q.Close(time.Second)
	if got := strings.Join(g.lines(), ""); got != "held\nx\nw\n" {
		t.Fatalf("written %q", got)
	}
}

func TestAFullQueueDropsTheShedClassFirstAndKeepsRoomForTheRest(t *testing.T) {
	g := newGate(true)
	var said struct {
		sync.Mutex
		shed, kept int
	}
	done := make(chan struct{})
	q := New(g, Options{MaxRecords: 10, Wait: 20 * time.Millisecond,
		Recovered: func(s, k int) { said.Lock(); said.shed, said.kept = s, k; said.Unlock(); close(done) }})
	go q.Put([]byte("held\n"), Keep, true)
	<-g.in
	q.Put([]byte("k0\n"), Keep, true) // stall
	// A flood of Shed records takes at most half the queue.
	var full int
	for range 30 {
		if err := q.Put([]byte("s\n"), Shed, true); errors.Is(err, ErrFull) {
			full++
		}
	}
	if full != 25 {
		t.Fatalf("%d Shed records refused, want 25 (5 fit)", full)
	}
	// Keep records still fit, evicting Shed ones when the queue fills.
	for range 9 {
		if err := q.Put([]byte("k\n"), Keep, true); errors.Is(err, ErrFull) {
			t.Fatalf("a Keep record was dropped with Shed records queued")
		}
	}
	// Only Keep records remain: the next is dropped and counted.
	if err := q.Put([]byte("k\n"), Keep, true); !errors.Is(err, ErrFull) {
		t.Fatalf("the queue took a record past its bound: %v", err)
	}
	g.release()
	<-done
	q.Close(time.Second)
	said.Lock()
	defer said.Unlock()
	if said.shed != 25+5 || said.kept != 1 {
		t.Fatalf("said shed=%d kept=%d, want 30 and 1", said.shed, said.kept)
	}
	got := g.lines()
	if strings.Count(strings.Join(got, ""), "s\n") != 0 {
		t.Fatalf("a Shed record was written although Keep records needed the room: %q", got)
	}
}

func TestTheQueueIsBoundedByBytes(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{MaxBytes: 100, Wait: 20 * time.Millisecond})
	go q.Put([]byte("held\n"), Keep, true)
	<-g.in
	q.Put([]byte("x\n"), Keep, true)
	if err := q.Put([]byte(strings.Repeat("a", 60)), Keep, true); !errors.Is(err, ErrStalled) {
		t.Fatalf("a record that fits: %v", err)
	}
	if err := q.Put([]byte(strings.Repeat("b", 60)), Keep, true); !errors.Is(err, ErrFull) {
		t.Fatalf("a record past the byte bound: %v", err)
	}
	g.release()
	q.Close(time.Second)
}

func TestCloseEndsAfterTheBudgetOnAStalledLog(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{Wait: 20 * time.Millisecond})
	q.Put([]byte("a\n"), Keep, true)
	start := time.Now()
	if q.Close(100 * time.Millisecond) {
		t.Fatal("Close reported a flush on a stalled log")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v", d)
	}
	if err := q.Put([]byte("late\n"), Keep, true); !errors.Is(err, ErrClosed) {
		t.Fatalf("a Put after a Close that gave up: %v", err)
	}
	g.release()
}

func TestAPutAfterACleanCloseIsWrittenDirectly(t *testing.T) {
	g := newGate(false)
	q := New(g, Options{})
	q.Put([]byte("a\n"), Keep, true)
	if !q.Close(time.Second) {
		t.Fatal("not flushed")
	}
	if err := q.Put([]byte("last words\n"), Keep, true); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(g.lines(), ""); got != "a\nlast words\n" {
		t.Fatalf("written %q", got)
	}
}

func TestWriteNeverFailsAndCopiesItsLine(t *testing.T) {
	g := newGate(false)
	q := New(g, Options{})
	p := []byte("line\n")
	if n, err := q.Write(p); n != 5 || err != nil {
		t.Fatal(n, err)
	}
	p[0] = 'X'
	q.Close(time.Second)
	if got := g.lines(); len(got) != 1 || got[0] != "line\n" {
		t.Fatalf("%q", got)
	}
}
