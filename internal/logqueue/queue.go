// Package logqueue writes a process's log from one goroutine, out of a bounded queue, so that whatever reads the log
// being stuck (a full pipe, a journald on a hung disk) holds up nobody who writes to it.
//
// A caller waits at most Wait for its own record. Past that its record stays queued and the caller goes on. The log
// is stalled when one write has taken longer than Wait; while it is, later callers do not wait at all. A log that is
// slow but takes each write within Wait is not stalled. When the reader comes back, the queue is written in order. The
// queue is bounded by records and by bytes; when it is full the records that matter least go first.
package logqueue

import (
	"errors"
	"io"
	"sync"
	"time"
)

// Class says how much a record matters when the queue is full.
type Class int

const (
	// Keep is a record that is dropped last: a decision about a listed device, an accounting record, a line.
	Keep Class = iota
	// Shed is a record dropped first: one about an address nobody listed, or a request no key validated. It can
	// be sent in any number by someone who is not a device.
	Shed
)

var (
	// ErrStalled: a write to the log has taken longer than Wait. The record is still queued, unless it was a Put with
	// keep false.
	ErrStalled = errors.New("the log is stalled: its reader is not taking what is written")
	// ErrFull: the queue had no room, and the record was dropped.
	ErrFull = errors.New("the log's queue is full; the record was dropped")
	// ErrClosed: the queue ended before the record was written.
	ErrClosed = errors.New("the log has ended")
)

// Options are a queue's bounds and its lines. The zero value is the default: 8192 records, 8 MiB, one second, and
// each line said at most once a minute.
type Options struct {
	MaxRecords int
	MaxBytes   int
	Wait       time.Duration
	SayEvery   time.Duration
	// Stalled is called when a stall is first seen, in a goroutine of its own.
	Stalled func()
	// Recovered is called when the queue is empty again after a stall or after drops, with how many records of each
	// class were dropped since it was last called, in a goroutine of its own.
	Recovered func(shed, kept int)
	// WriteFailed is called, in the writer's goroutine, for each write that returned an error, whether or not its
	// caller is still waiting.
	WriteFailed func(err error)
}

const (
	defaultRecords = 8192
	defaultBytes   = 8 << 20
	defaultWait    = time.Second
	defaultSay     = time.Minute
)

type item struct {
	b     []byte
	class Class
	taken bool      // the writer has it
	at    time.Time // when it was queued
	done  chan error
}

// Queue is the writer and its queue.
type Queue struct {
	w    io.Writer
	opts Options

	mu         sync.Mutex
	wake       chan struct{} // the writer waits here
	idle       chan struct{} // closed-and-replaced when the queue empties and the writer is idle
	items      []*item       // queued, not yet taken
	n          [2]int        // queued records by Class
	sz         [2]int        // and their bytes
	writing    bool
	inHand     *item // the record being written
	writeStart time.Time
	pending    map[string]*item // records put with keep false whose caller gave up and will put them again, by bytes
	announced  bool             // Stalled was considered for this stall
	shed, kept int              // dropped since Recovered was last called
	lastStall  time.Time
	lastRecov  time.Time
	closed     bool
	ended      chan struct{} // closed when the writer goroutine ends
	abandon    bool          // Close gave up on a stuck writer
	progress   time.Time     // when the writer last finished a write
	lost       int           // what Close gave up on
	lastWrite  time.Time     // when the writer last finished a write
}

// New starts the writer goroutine for w.
func New(w io.Writer, o Options) *Queue {
	if o.MaxRecords <= 0 {
		o.MaxRecords = defaultRecords
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = defaultBytes
	}
	if o.Wait <= 0 {
		o.Wait = defaultWait
	}
	if o.SayEvery <= 0 {
		o.SayEvery = defaultSay
	}
	q := &Queue{w: w, opts: o, wake: make(chan struct{}, 1), ended: make(chan struct{})}
	go q.run()
	return q
}

// stuck reports whether the write in the writer's hands has taken longer than Wait. q.mu is held.
func (q *Queue) stuck() bool { return q.writing && time.Since(q.writeStart) > q.opts.Wait }

// noteStall says whether the Stalled line is due now, and remembers that this stall was seen. q.mu is held.
func (q *Queue) noteStall() bool {
	if q.announced {
		return false
	}
	q.announced = true
	if !q.lastStall.IsZero() && time.Since(q.lastStall) < q.opts.SayEvery {
		return false
	}
	q.lastStall = time.Now()
	return q.opts.Stalled != nil
}

func (q *Queue) said(due bool) {
	if due {
		go q.opts.Stalled()
	}
}

// Put queues b and waits at most Wait for it to be written. It returns nil once it is written, or once it has
// waited Wait and the log is still taking records (a slow log is not a stalled one); ErrStalled when a write has
// taken longer than Wait; ErrFull when the record was dropped; a write's own error when its caller saw it.
//
// With keep true a record that returned ErrStalled stays queued and is written when the reader comes back. With keep
// false (a caller that keeps the record itself and puts it again, the accounting spool) the record stays queued too, in
// its place, and Put returns ErrStalled, never nil, until it is written. The same bytes put again wait for that same
// record and are told how its write ended: it is written once, and the caller may drop its copy only after a nil. A
// caller that will not put it again calls Forget. Put owns b from here on.
func (q *Queue) Put(b []byte, c Class, keep bool) error {
	q.mu.Lock()
	if !keep {
		if err, handled := q.retried(b); handled {
			return err // unlocks
		}
	}
	if q.closed {
		return q.putClosed(b) // unlocks
	}
	it := &item{b: b, class: c, done: make(chan error, 1), at: time.Now()}
	if !q.admit(it) {
		if keep { // a caller that keeps its record (keep false) has not lost it
			q.count(c)
		}
		q.mu.Unlock()
		return ErrFull
	}
	if !keep && !q.track(it) {
		q.remove(it) // too many to keep in mind: it cannot be told apart later, so it is not left queued
		q.mu.Unlock()
		return ErrStalled
	}
	if q.stuck() {
		due := q.noteStall()
		q.mu.Unlock()
		q.kick()
		q.said(due)
		return ErrStalled
	}
	q.mu.Unlock()
	q.kick()
	t := time.NewTimer(q.opts.Wait)
	defer t.Stop()
	select {
	case err := <-it.done:
		q.forgetOne(it)
		return err
	case <-t.C:
	}
	q.mu.Lock()
	select {
	case err := <-it.done: // written as the timer fired
		q.untrack(it)
		q.mu.Unlock()
		return err
	default:
	}
	stuck := q.stuck()
	due := false
	if stuck {
		due = q.noteStall()
	}
	q.mu.Unlock()
	q.said(due)
	if stuck || !keep {
		return ErrStalled
	}
	return nil
}

// maxPending is how many records of callers that put them again are kept in mind.
const maxPending = 1024

// track remembers it, put with keep false. q.mu is held. It reports whether it could.
func (q *Queue) track(it *item) bool {
	if len(q.pending) >= maxPending {
		return false
	}
	if q.pending == nil {
		q.pending = map[string]*item{}
	}
	q.pending[string(it.b)] = it
	return true
}

func (q *Queue) untrack(it *item) {
	if q.pending[string(it.b)] == it {
		delete(q.pending, string(it.b))
	}
}

func (q *Queue) forgetOne(it *item) {
	q.mu.Lock()
	q.untrack(it)
	q.mu.Unlock()
}

// Forget takes every record put with keep false and not yet written out of the queue, for a caller that will not put
// them again (it is stopping, and keeps them elsewhere for the next start). The one the writer holds cannot be taken
// back. It returns how many it took.
func (q *Queue) Forget() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for k, it := range q.pending {
		if it.taken {
			continue // the writer has it: it stays known, so that a retry is told how the write ended
		}
		delete(q.pending, k)
		q.remove(it)
		n++
	}
	return n
}

// LastWrite is when the writer last finished a write, zero if none.
func (q *Queue) LastWrite() time.Time {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.lastWrite
}

// Dropped is how many records the queue has dropped (Shed and Keep) and not yet reported through Recovered.
func (q *Queue) Dropped() (shed, kept int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.shed, q.kept
}

// retried handles a keep-false Put of the record already queued for an earlier Put of the same bytes: how its write
// ended, if it has; ErrStalled if it is still waiting and the log is stuck, or after Wait. It unlocks q.mu when it
// handles the Put.
func (q *Queue) retried(b []byte) (error, bool) {
	o := q.pending[string(b)]
	if o == nil {
		return nil, false
	}
	select {
	case err := <-o.done:
		q.untrack(o)
		q.mu.Unlock()
		return err, true
	default:
	}
	if q.abandon {
		q.untrack(o)
		q.mu.Unlock()
		return ErrClosed, true
	}
	if q.stuck() {
		due := q.noteStall()
		q.mu.Unlock()
		q.said(due)
		return ErrStalled, true
	}
	q.mu.Unlock()
	t := time.NewTimer(q.opts.Wait)
	defer t.Stop()
	select {
	case err := <-o.done:
		q.forgetOne(o)
		return err, true
	case <-t.C:
		return ErrStalled, true
	}
}

// Write is an io.Writer for a line: queued as Keep, waited for at most Wait, and never an error. A line that
// does not fit is dropped and counted.
func (q *Queue) Write(p []byte) (int, error) {
	_ = q.Put(append([]byte(nil), p...), Keep, true)
	return len(p), nil
}

// putClosed is a Put after Close. With the writer gone cleanly it writes at once, as an unqueued log would; with it
// stuck the record is lost. It unlocks q.mu.
func (q *Queue) putClosed(b []byte) error {
	if q.abandon || q.writing {
		q.mu.Unlock()
		return ErrClosed
	}
	defer q.mu.Unlock()
	_, err := q.w.Write(b)
	if err != nil && q.opts.WriteFailed != nil {
		q.opts.WriteFailed(err)
	}
	return err
}

// admit puts it at the end of the queue if it fits, making room by dropping queued Shed records first. A Shed
// record may hold no more than half of either bound, and both classes together no more than the whole. A record
// longer than the byte bound is taken when the queue is empty. It reports whether it was queued. q.mu is held.
func (q *Queue) admit(it *item) bool {
	n := len(it.b)
	recs, bytes := q.opts.MaxRecords, q.opts.MaxBytes
	if it.class == Shed {
		recs, bytes = recs/2, bytes/2
	}
	for len(q.items) > 0 {
		have, size := q.room(it.class)
		tot, totsz := q.room(Keep)
		if have < recs && size+n <= bytes && tot < q.opts.MaxRecords && totsz+n <= q.opts.MaxBytes {
			break
		}
		if it.class == Shed || !q.evictOldestShed() {
			return false
		}
	}
	q.items = append(q.items, it)
	q.n[it.class]++
	q.sz[it.class] += n
	return true
}

// room is how many records and bytes are queued that a record of class c competes with: a Shed record with the
// Shed ones only, a Keep record with all.
func (q *Queue) room(c Class) (n, sz int) {
	if c == Shed {
		return q.n[Shed], q.sz[Shed]
	}
	return q.n[Keep] + q.n[Shed], q.sz[Keep] + q.sz[Shed]
}

// evictOldestShed drops the oldest queued Shed record. q.mu is held.
func (q *Queue) evictOldestShed() bool {
	for _, it := range q.items {
		if it.class == Shed {
			q.remove(it)
			q.shed++
			it.done <- ErrFull
			return true
		}
	}
	return false
}

func (q *Queue) count(c Class) {
	if c == Shed {
		q.shed++
	} else {
		q.kept++
	}
}

// remove takes it out of the queue and frees it. q.mu is held.
func (q *Queue) remove(it *item) {
	for i := len(q.items) - 1; i >= 0; i-- {
		if q.items[i] == it {
			copy(q.items[i:], q.items[i+1:])
			q.items[len(q.items)-1] = nil
			q.items = q.items[:len(q.items)-1]
			q.n[it.class]--
			q.sz[it.class] -= len(it.b)
			return
		}
	}
}

func (q *Queue) kick() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// next is the oldest record, marked taken, or nil.
func (q *Queue) next() *item {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return nil
	}
	it := q.items[0]
	q.items[0] = nil
	q.items = q.items[1:]
	if len(q.items) == 0 {
		q.items = nil
	}
	it.taken = true
	q.inHand = it
	q.n[it.class]--
	q.sz[it.class] -= len(it.b)
	q.writing, q.writeStart = true, time.Now()
	return it
}

func (q *Queue) run() {
	defer close(q.ended)
	for {
		it := q.next()
		if it == nil {
			q.mu.Lock()
			if q.closed {
				q.mu.Unlock()
				return
			}
			if q.idle != nil {
				close(q.idle)
				q.idle = nil
			}
			q.mu.Unlock()
			<-q.wake
			continue
		}
		_, err := q.w.Write(it.b)
		q.mu.Lock()
		q.writing = false
		q.progress = time.Now()
		q.lastWrite = q.progress
		recovered, shed, kept := false, 0, 0
		if len(q.items) == 0 && (q.announced || q.shed+q.kept > 0) {
			q.announced = false
			if q.lastRecov.IsZero() || time.Since(q.lastRecov) >= q.opts.SayEvery {
				recovered, shed, kept = true, q.shed, q.kept
				q.shed, q.kept = 0, 0
				q.lastRecov = time.Now()
			}
		}
		it.done <- err
		q.mu.Unlock()
		if err != nil && q.opts.WriteFailed != nil {
			q.opts.WriteFailed(err)
		}
		if recovered && q.opts.Recovered != nil {
			go q.opts.Recovered(shed, kept)
		}
	}
}

// OldestAge is how long the oldest record not yet written has been waiting: the one in the writer's hands, or the
// first in the queue. It is 0 when there is none.
func (q *Queue) OldestAge() time.Duration {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case q.writing && q.inHand != nil:
		return time.Since(q.inHand.at)
	case len(q.items) > 0:
		return time.Since(q.items[0].at)
	}
	return 0
}

// Close is Drain that gives up when no write has finished for d, or after d in all. It reports whether all of the
// queue was written.
func (q *Queue) Close(d time.Duration) bool { return q.Drain(d, d) == 0 }

// Drain stops taking records and writes what is queued, for as long as writes keep finishing. It gives up when no
// write has finished for idle, or after total in all, and then ends. It returns how many records were not written (up
// to one more than were queued: the write in the writer's hands may still end). Puts after a Drain that wrote everything
// are written directly; after one that gave up they are lost.
func (q *Queue) Drain(idle, total time.Duration) int {
	start := time.Now()
	q.mu.Lock()
	if q.closed {
		n := q.lost
		q.mu.Unlock()
		return n
	}
	q.mu.Unlock()
	t := time.NewTimer(total)
	defer t.Stop()
	for {
		q.mu.Lock()
		if len(q.items) == 0 && !q.writing {
			q.closed = true
			q.mu.Unlock()
			q.kick()
			<-q.ended
			return 0
		}
		last := q.progress
		if last.Before(start) {
			last = start
		}
		wait := time.Until(last.Add(idle))
		if left := time.Until(start.Add(total)); left < wait {
			wait = left
		}
		if wait <= 0 {
			n := len(q.items)
			if q.writing {
				n++
			}
			q.closed, q.abandon, q.lost = true, true, n
			for _, it := range q.items {
				it.done <- ErrClosed
			}
			q.items, q.n, q.sz = nil, [2]int{}, [2]int{}
			q.mu.Unlock()
			q.kick()
			return n
		}
		if q.idle == nil {
			q.idle = make(chan struct{})
		}
		idleCh := q.idle
		q.mu.Unlock()
		w := time.NewTimer(wait)
		select {
		case <-idleCh:
		case <-w.C:
		case <-t.C:
		}
		w.Stop()
	}
}
