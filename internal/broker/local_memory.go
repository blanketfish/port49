package broker

import (
	"sync"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

// This file holds what one broker keeps in its own memory because the store
// cannot be trusted with it: whoever can write etcd can delete a once-only
// record or a try count. A restart empties it and several brokers each keep
// their own, so it narrows what a writer of etcd can repeat; it is no
// replacement for the store's record.

// localMax bounds each map below. At the bound the oldest entry goes.
const localMax = 4096

// spentSet remembers keys taken once, for mfaChallengeTTL, so that a real
// record written back to the store inside its lifetime is taken once only.
type spentSet struct {
	mu   sync.Mutex
	seen map[string]time.Time // key -> when it is forgotten
}

// spend marks key spent and reports whether it was not spent already.
func (s *spentSet) spend(key string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	if end, ok := s.seen[key]; ok && now.Before(end) {
		return false
	}
	if len(s.seen) >= localMax {
		dropOldest(s.seen, func(end time.Time) time.Time { return end }, now)
	}
	s.seen[key] = now.Add(mfaChallengeTTL)
	return true
}

// dropOldest forgets what has ended, and if the map is still full the one
// entry that ends first.
func dropOldest[V any](m map[string]V, end func(V) time.Time, now time.Time) {
	var oldest string
	var first time.Time
	for k, v := range m {
		e := end(v)
		if !now.Before(e) {
			delete(m, k)
			continue
		}
		if oldest == "" || e.Before(first) {
			oldest, first = k, e
		}
	}
	if len(m) >= localMax {
		delete(m, oldest)
	}
}

// localTries is a second count of a person's sign-in tries, kept by key in
// this broker's memory with the same schedule and limit as the store's
// (store.SignInWait): the higher of the two applies, so deleting the store's
// count between tries does not remove the wait.
type localTries struct {
	mu sync.Mutex
	m  map[string]localTry
}

type localTry struct {
	n           int
	last, until time.Time
}

func (t localTry) end() time.Time { return t.last.Add(store.SignInCountLife) }

// note is store.Store.NoteSignInTry on this memory.
func (l *localTries) note(key string, free int, now time.Time) store.SignInTry {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]localTry{}
	}
	t := l.m[key]
	if !now.Before(t.end()) {
		t = localTry{}
	}
	if now.Before(t.until) {
		return store.SignInTry{Held: true, Until: t.until}
	}
	try := store.SignInTry{Prev: t.until}
	t.n++
	t.last = now
	if w := store.SignInWait(t.n, free); w > 0 {
		t.until = now.Add(w)
		try.Until = t.until
	}
	try.N = t.n
	if _, ok := l.m[key]; !ok && len(l.m) >= localMax {
		dropOldest(l.m, localTry.end, now)
	}
	l.m[key] = t
	return try
}

// undo is store.Store.UndoSignInTry.
func (l *localTries) undo(key string, try store.SignInTry, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t, ok := l.m[key]
	if !ok || !now.Before(t.end()) || t.n <= 0 {
		return
	}
	t.n--
	if !try.Until.IsZero() && t.until.Equal(try.Until) {
		t.until = try.Prev
	}
	l.m[key] = t
}

// clear drops the key's count.
func (l *localTries) clear(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, key)
}
