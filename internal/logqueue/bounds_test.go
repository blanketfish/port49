package logqueue

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A long stall in which strangers' records and decisions alternate must stay inside the queue's bounds.
func TestTheQueueHoldsNothingBeyondItsBoundsInALongStall(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{MaxRecords: 100, MaxBytes: 100 << 10, Wait: 20 * time.Millisecond})
	q.Put(make([]byte, 10), Keep, true)
	for range 200 {
		q.Put(make([]byte, 1000), Keep, true)
	}
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	for range 50000 {
		q.Put(make([]byte, 1000), Shed, true)
		q.Put(make([]byte, 1000), Keep, true)
	}
	runtime.GC()
	runtime.ReadMemStats(&b)
	q.mu.Lock()
	n, held := len(q.items), 0
	for _, it := range q.items {
		held += len(it.b)
	}
	q.mu.Unlock()
	t.Logf("slice holds %d items, %d bytes; heap grew %d KiB", n, held, (int64(b.HeapAlloc)-int64(a.HeapAlloc))>>10)
	if n > 200 || held > 200<<10 {
		t.Errorf("bounds are 100 records and 100 KiB")
	}
	g.release()
}

func TestBothClassesTogetherStayInsideTheBounds(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{MaxRecords: 100, MaxBytes: 1 << 20, Wait: 20 * time.Millisecond})
	for range 150 {
		q.Put(make([]byte, 10), Keep, true)
	}
	for range 150 {
		q.Put(make([]byte, 10), Shed, true)
	}
	q.mu.Lock()
	n := q.n[Keep] + q.n[Shed]
	q.mu.Unlock()
	if n > 100 {
		t.Errorf("%d records queued, the bound is 100", n)
	}
	g.release()
}

// rateWriter is a reader that takes one line per every.
type rateWriter struct {
	mu    sync.Mutex
	every time.Duration
	got   []string
}

func (r *rateWriter) Write(p []byte) (int, error) {
	time.Sleep(r.every)
	r.mu.Lock()
	r.got = append(r.got, string(p))
	r.mu.Unlock()
	return len(p), nil
}

// The process log's own wiring: both lines go into the queue they are about. Nobody else logs after the first ten lines.
func TestASlowReaderIsSaidOnceNotOnAndOff(t *testing.T) {
	for _, every := range []time.Duration{20 * time.Millisecond, 60 * time.Millisecond, 120 * time.Millisecond} { // wait 100ms: 5, 1.7 and 0.8 lines per wait
		r := &rateWriter{every: every}
		var q *Queue
		var st, re atomic.Int64
		q = New(r, Options{Wait: 100 * time.Millisecond,
			Stalled:   func() { st.Add(1); q.Write([]byte("stalled\n")) },
			Recovered: func(int, int) { re.Add(1); q.Write([]byte("recovered\n")) }})
		for range 10 {
			go q.Write([]byte("line\n"))
		}
		time.Sleep(4 * time.Second)
		q.mu.Lock()
		left := len(q.items)
		q.mu.Unlock()
		t.Logf("one line per %v (wait 100ms): said stalled %d times, recovered %d times; %d still queued", every, st.Load(), re.Load(), left)
		if st.Load() > 2 {
			t.Errorf("one slow spell was said %d times", st.Load())
		}
	}
}

// errThen blocks once, fails that write, and works from then on.
type errThen struct {
	release chan struct{}
	n       atomic.Int64
	ok      atomic.Int64
}

func (e *errThen) Write(p []byte) (int, error) {
	if e.n.Add(1) == 1 {
		<-e.release
		return 0, errors.New("input/output error")
	}
	e.ok.Add(1)
	return len(p), nil
}

// A stall that ends in a write error, and then a log that works: a caller that withdraws (the accounting spool) must get through.
func TestAStallThatEndsInAWriteErrorEnds(t *testing.T) {
	e := &errThen{release: make(chan struct{})}
	q := New(e, Options{Wait: 30 * time.Millisecond})
	q.Put([]byte("a\n"), Keep, false)
	close(e.release)
	time.Sleep(50 * time.Millisecond)
	var err error
	for range 50 {
		if err = q.Put([]byte("a\n"), Keep, false); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("the log works again and 50 tries were all refused: %v (writes that reached it: %d)", err, e.ok.Load())
}

// A record longer than the queue, on a log that works.
func TestARecordLongerThanTheQueueIsWrittenByALogThatWorks(t *testing.T) {
	r := &rateWriter{}
	q := New(r, Options{})
	if err := q.Put([]byte(strings.Repeat("x", 9<<20)), Keep, true); err != nil {
		t.Errorf("9 MiB on a log that works: %v", err)
	}
}

// Every write takes longer than the wait: a caller that tries again must get on.
func TestARetryGetsThroughAWriteSlowerThanTheWait(t *testing.T) {
	r := &rateWriter{every: 60 * time.Millisecond}
	q := New(r, Options{Wait: 40 * time.Millisecond})
	for i := range 20 {
		if q.Put([]byte("acct 1\n"), Keep, false) == nil {
			t.Logf("through at try %d", i+1)
			return
		}
		time.Sleep(70 * time.Millisecond)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t.Errorf("20 tries refused, and the log holds the record %d times", len(r.got))
}

// Many writers, flapping reader, Close during it: no deadlock, no reorder per writer, nothing doubled.
func TestManyWritersAFlappingReaderAndACloseLoseNothingAndKeepOrder(t *testing.T) {
	r := &rateWriter{}
	q := New(r, Options{Wait: 5 * time.Millisecond, MaxRecords: 1 << 20})
	stop := make(chan struct{})
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(3 * time.Millisecond):
				q.Put([]byte("noise\n"), Shed, i%2 == 0)
			}
		}
	}()
	var wg sync.WaitGroup
	for w := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 500 {
				q.Put([]byte{byte('a' + w), byte(i >> 8), byte(i), '\n'}, Keep, true)
			}
		}()
	}
	wg.Wait()
	close(stop)
	if !q.Close(20 * time.Second) {
		t.Fatal("not flushed")
	}
	next := map[byte]int{}
	for _, s := range r.got {
		if len(s) != 4 {
			continue
		}
		i := int(s[1])<<8 | int(s[2])
		if i != next[s[0]] {
			t.Fatalf("writer %c: %d after %d", s[0], i, next[s[0]])
		}
		next[s[0]]++
	}
	for w, n := range next {
		if n != 500 {
			t.Fatalf("writer %c: %d of 500", w, n)
		}
	}
}

// A log that takes each write within the wait is slow, not stalled: callers are let go after the wait with no error.
func TestASlowLogThatKeepsMovingIsNotAStall(t *testing.T) {
	r := &rateWriter{every: 30 * time.Millisecond}
	var said atomic.Int64
	q := New(r, Options{Wait: 100 * time.Millisecond, Stalled: func() { said.Add(1) }})
	var wg sync.WaitGroup
	var errs atomic.Int64
	for range 20 { // twenty callers at 30 ms a write: the last waits 600 ms for its turn, some longer than the wait
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := q.Put([]byte("line\n"), Keep, true); err != nil {
				errs.Add(1)
			}
		}()
	}
	wg.Wait()
	if errs.Load() != 0 || said.Load() != 0 {
		t.Fatalf("%d callers got an error and the stall was said %d times, for a log that kept moving", errs.Load(), said.Load())
	}
	if !q.Close(5 * time.Second) {
		t.Fatal("not flushed")
	}
	if len(r.got) != 20 {
		t.Fatalf("%d of 20 written", len(r.got))
	}
}

// A stall ends when the queue is empty, not at the first write that returns.
func TestAStallEndsOnlyWhenTheQueueIsEmpty(t *testing.T) {
	g := newGate(true)
	recovered := make(chan struct{}, 4)
	q := New(g, Options{Wait: 20 * time.Millisecond, Recovered: func(int, int) { recovered <- struct{}{} }})
	for range 5 {
		q.Put([]byte("x\n"), Keep, true)
	}
	g.release()
	waitUntil(t, "the queue written", func() bool { return len(g.lines()) == 5 })
	waitUntil(t, "Recovered", func() bool { return len(recovered) == 1 })
	time.Sleep(20 * time.Millisecond)
	if len(recovered) != 1 {
		t.Fatalf("Recovered said %d times for one stall", len(recovered))
	}
	q.Close(time.Second)
}

// stepWriter takes one write per receive on allow.
type stepWriter struct{ allow chan struct{} }

func (s stepWriter) Write(p []byte) (int, error) { <-s.allow; return len(p), nil }

// Each line is said at most once every SayEvery: a second stall soon after the first says nothing new.
func TestTheStalledLineIsSaidAtMostOnceEverySayEvery(t *testing.T) {
	var st, re atomic.Int64
	w := stepWriter{make(chan struct{})}
	q := New(w, Options{Wait: 10 * time.Millisecond, SayEvery: time.Hour,
		Stalled: func() { st.Add(1) }, Recovered: func(int, int) { re.Add(1) }})
	for range 2 {
		if err := q.Put([]byte("x\n"), Keep, true); !errors.Is(err, ErrStalled) {
			t.Fatalf("%v", err)
		}
		w.allow <- struct{}{}
		waitUntil(t, "the stall to end", func() bool {
			q.mu.Lock()
			defer q.mu.Unlock()
			return !q.writing && !q.announced
		})
	}
	time.Sleep(20 * time.Millisecond)
	if st.Load() != 1 || re.Load() != 1 {
		t.Fatalf("said stalled %d times and recovered %d times for two stalls, want once each", st.Load(), re.Load())
	}
	q.Close(time.Second)
}

// A keep-false caller whose record the writer already holds is told how that write ended, not written again.
func TestARetryOfARecordTheWriterHoldsIsNotWrittenTwice(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{Wait: 20 * time.Millisecond})
	rec := []byte("acct 1\n")
	if err := q.Put(rec, Keep, false); !errors.Is(err, ErrStalled) {
		t.Fatalf("%v", err)
	}
	g.release()
	waitUntil(t, "the write to end", func() bool { return len(g.lines()) == 1 })
	if err := q.Put(rec, Keep, false); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	q.Close(time.Second)
	if n := len(g.lines()); n != 1 {
		t.Fatalf("the record was written %d times", n)
	}
}

// A write error reaches the callback even when nobody is waiting for the record.
func TestAWriteErrorAfterTheCallerLeftIsReported(t *testing.T) {
	e := &errThen{release: make(chan struct{})}
	got := make(chan error, 2)
	q := New(e, Options{Wait: 20 * time.Millisecond, WriteFailed: func(err error) { got <- err }})
	q.Put([]byte("a\n"), Keep, true)
	close(e.release)
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the failed write was not reported")
	}
	q.Close(time.Second)
}

// A record the queue drops is freed, not left in the slice: the slice holds exactly what is counted.
func TestADroppedRecordIsFreedFromTheQueue(t *testing.T) {
	g := newGate(true)
	q := New(g, Options{MaxRecords: 10, Wait: 10 * time.Millisecond})
	q.Put([]byte("held\n"), Keep, true) // in the writer's hands
	for range 5 {
		q.Put([]byte("s\n"), Shed, true)
	}
	for range 25 {
		q.Put([]byte("k\n"), Keep, true)
	}
	q.mu.Lock()
	items, nk, ns := len(q.items), q.n[Keep], q.n[Shed]
	q.mu.Unlock()
	if items != 10 || nk != 10 || ns != 0 {
		t.Fatalf("slice holds %d records; counted %d kept and %d shed; want 10, 10 and 0", items, nk, ns)
	}
	g.release()
	q.Close(time.Second)
}

// The stall is over when the queue is empty, not at the first write that returns.
func TestRecoveredIsNotSaidWhileRecordsAreStillQueued(t *testing.T) {
	w := stepWriter{make(chan struct{})}
	var re atomic.Int64
	q := New(w, Options{Wait: 10 * time.Millisecond, Recovered: func(int, int) { re.Add(1) }})
	for range 3 {
		q.Put([]byte("x\n"), Keep, true)
	}
	w.allow <- struct{}{} // one write ends; two are still queued
	waitUntil(t, "the first write to end", func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		return len(q.items) == 1 && q.writing
	})
	if re.Load() != 0 {
		t.Fatal("Recovered was said with records still queued")
	}
	w.allow <- struct{}{}
	w.allow <- struct{}{}
	waitUntil(t, "Recovered", func() bool { return re.Load() == 1 })
	q.Close(time.Second)
}
