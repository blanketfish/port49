package server

import (
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// Slots is port49d's global connection cap (design §11; decision 53 ruling
// 8): one pool across both TACACS+ listeners, held by accepted connections
// alone. It is taken after Accept and after the per-source checks, so those
// bind first, and a full pool sheds: the connection is reset at once and the
// device takes its next server, since "a request answered after the device
// has already given up is worse than a refused connection". Nil is no cap.
type Slots struct {
	c   chan struct{}
	now func() time.Time

	// The shed line's state. Shed runs only after a shed, off the served
	// path, and from at most one accept loop per listener, so a mutex costs
	// nothing and keeps the line exact: one onset line, counts that sum.
	// The times are time.Time from the clock given, so with time.Now they
	// carry the monotonic reading and a wall-clock step is no step.
	mu        sync.Mutex
	lastShed  time.Time // the last shed, to tell a new run of shedding
	said      time.Time // when a shedding line was last said
	sinceSaid int       // sheds since then

	// The pool for sources the inventory does not admit (StrangerSlots), taken
	// in place of the shared one, so a flood of such connections cannot turn a
	// listed device away. Its own shed line has its own state.
	sc        chan struct{}
	smu       sync.Mutex
	holders   map[netip.Addr]int // slots held per address, at most cap(sc) in all
	sLast     time.Time
	sSaid     time.Time
	sSinceSay int

	// The line for addresses the table of strikes had no room for.
	tLast, tSaid time.Time
	tSince       int
}

// StrangerSlots is the size of the pool for connections from sources the
// inventory does not admit: a sixteenth of the cap, and at least 32 (less, at least 8, when an explicit
// cap leaves the open-file limit no room for more). These
// descriptors are in addition to the cap, so the open-file limit leaves room
// for both (internal/port49d connectionCap).
func StrangerSlots(n int) int { return max(n/16, 32) }

func NewSlots(n int, now func() time.Time) *Slots {
	return NewSlotsWithPool(n, StrangerSlots(n), now)
}

// NewSlotsWithPool is NewSlots with a pool for sources the inventory does not
// admit of the given size, for an open-file limit that cannot hold StrangerSlots.
func NewSlotsWithPool(n, pool int, now func() time.Time) *Slots {
	return &Slots{c: make(chan struct{}, n), now: now, sc: make(chan struct{}, pool), holders: map[netip.Addr]int{}}
}

// TryAcquireStranger takes a slot of the pool for sources the inventory does
// not admit, never waiting. release frees it once, however often it is called.
func (s *Slots) TryAcquireStranger(src netip.Addr) (release func(), ok bool) {
	if s == nil {
		return func() {}, true
	}
	select {
	case s.sc <- struct{}{}:
	default:
		return nil, false
	}
	s.smu.Lock()
	s.holders[src]++
	s.smu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.smu.Lock()
			if s.holders[src]--; s.holders[src] <= 0 {
				delete(s.holders, src)
			}
			s.smu.Unlock()
			<-s.sc
		})
	}, true
}

// ShedStranger counts one connection reset because the pool for sources the
// inventory does not admit was full, and returns the line to say now: at once
// when shedding begins, then at most once a minute, with the number since and
// the address holding most of the pool. Nothing here keeps an address that
// does not hold a slot.
func (s *Slots) ShedStranger() string {
	if s == nil {
		return ""
	}
	s.smu.Lock()
	defer s.smu.Unlock()
	now := s.now()
	due := func(since time.Time) bool {
		d := now.Sub(since)
		return d < 0 || d >= shedQuiet
	}
	begins := s.sLast.IsZero() || due(s.sLast)
	s.sLast = now
	s.sSinceSay++
	if !begins && !due(s.sSaid) {
		return ""
	}
	var busiest netip.Addr
	var most int
	for a, n := range s.holders {
		if n > most || n == most && a.Less(busiest) {
			busiest, most = a, n
		}
	}
	n := s.sSinceSay
	s.sSaid, s.sSinceSay = now, 0
	// The last holder can let go between the refusal and this line: then no
	// address is named.
	holder := ""
	if most > 0 {
		holder = fmt.Sprintf(", %d of them by %s", most, busiest)
	}
	if begins {
		return fmt.Sprintf("port49d: shedding: all %d places for connections from addresses that are not in the "+
			"inventory are in use%s. Each new one is reset at Accept. "+strangerAdvice, cap(s.sc), holder)
	}
	if most == 0 {
		return fmt.Sprintf("port49d: still shedding: %d connections from addresses that are not in the inventory were "+
			"reset at Accept in the last minute; all %d places are in use", n, cap(s.sc))
	}
	return fmt.Sprintf("port49d: still shedding: %d connections from addresses that are not in the inventory were "+
		"reset at Accept in the last minute; the busiest address holds %d of %d places: %s", n, most, cap(s.sc), busiest)
}

// strangerAdvice ends both lines about addresses that are not in the
// inventory, so an operator who sees one or both does the same.
const strangerAdvice = "Devices in the inventory are not affected. If a new device is among them, read its address on the " +
	"device and put it in the inventory. If the addresses are not yours, block them in the firewall: only your " +
	"devices need ports 49 and 300"

// ShedStrangerTable counts one connection reset because the table of strikes
// for addresses the inventory does not name had no room (a flood, or a whole
// network of new devices), and returns the line to say now: when it begins,
// then at most once a minute, with the number since and how long a record and
// a back-off are kept (window).
func (s *Slots) ShedStrangerTable(window time.Duration) string {
	if s == nil {
		return ""
	}
	s.smu.Lock()
	defer s.smu.Unlock()
	now := s.now()
	due := func(since time.Time) bool {
		d := now.Sub(since)
		return d < 0 || d >= shedQuiet
	}
	begins := s.tLast.IsZero() || due(s.tLast)
	s.tLast = now
	s.tSince++
	if !begins && !due(s.tSaid) {
		return ""
	}
	n := s.tSince
	s.tSaid, s.tSince = now, 0
	return fmt.Sprintf("port49d: shedding: %d connection(s) from addresses that are not in the inventory were reset "+
		"without a record, because port49d keeps a record and a back-off for at most 16384 of them, and 256 in one "+
		"IPv6 /64, for %s (limits.malformed_window). "+strangerAdvice, n, window)
}

// StrangerCap is the size of the pool for sources the inventory does not admit.
func (s *Slots) StrangerCap() int { return cap(s.sc) }

// StrangersInUse is how many of its places are held.
func (s *Slots) StrangersInUse() int { return len(s.sc) }

// TryAcquire takes a slot if one is free, never waiting. release frees it
// once, however often it is called.
func (s *Slots) TryAcquire() (release func(), ok bool) {
	if s == nil {
		return func() {}, true
	}
	select {
	case s.c <- struct{}{}:
	default:
		return nil, false
	}
	var once sync.Once
	return func() { once.Do(func() { <-s.c }) }, true
}

// shedQuiet is how long without a shed ends a run of shedding, and how often
// a run that goes on is said.
const shedQuiet = time.Minute

// Shed counts one shed connection and returns the line to say now (spec §12,
// "Connection shedding"): at once when shedding begins, then at most once a
// minute with the number shed since, so a cap that engages is seen the
// moment it bites and never silently (design §11).
func (s *Slots) Shed() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	// An elapsed time below zero is a clock that stepped back where the
	// reading carries no monotonic part: a line is due, never silence.
	due := func(since time.Time) bool {
		d := now.Sub(since)
		return d < 0 || d >= shedQuiet
	}
	begins := s.lastShed.IsZero() || due(s.lastShed)
	s.lastShed = now
	s.sinceSaid++
	switch {
	case begins:
		s.said, s.sinceSaid = now, 0
		return fmt.Sprintf("port49d: shedding: all %d TACACS+ connection slots (limits.max_connections) are in "+
			"use; each new connection is reset at Accept and the device tries its next server", cap(s.c))
	case due(s.said):
		n := s.sinceSaid
		s.said, s.sinceSaid = now, 0
		return fmt.Sprintf("port49d: still shedding: %d connections reset at Accept in the last minute; %d of %d "+
			"slots in use", n, len(s.c), cap(s.c))
	}
	return ""
}

func (s *Slots) Cap() int   { return cap(s.c) }
func (s *Slots) InUse() int { return len(s.c) }
