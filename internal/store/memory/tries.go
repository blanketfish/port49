package memory

import (
	"context"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

// memTries is a person's try count: the last counted try's time (the count
// ends store.SignInCountLife after it) and the end of the wait in force.
type memTries struct {
	n     int
	last  time.Time
	until time.Time
}

func (m memTries) live(now time.Time) bool { return now.Before(m.last.Add(store.SignInCountLife)) }

func (s *Store) NoteSignInTry(_ context.Context, key string, free int) (store.SignInTry, error) {
	if key == "" {
		return store.SignInTry{}, store.ErrNoKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	m := s.tries[key]
	if !m.live(now) {
		m = memTries{}
	}
	if now.Before(m.until) {
		return store.SignInTry{Held: true, Until: m.until}, nil // refused: nothing written
	}
	try := store.SignInTry{Prev: m.until}
	m.n++
	m.last = now
	if w := store.SignInWait(m.n, free); w > 0 {
		m.until = now.Add(w)
		try.Until = m.until
	}
	try.N = m.n
	s.tries[key] = m
	s.wroteLocked()
	return try, nil
}

func (s *Store) UndoSignInTry(_ context.Context, key string, t store.SignInTry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.tries[key]
	if !ok || !m.live(s.now()) || m.n <= 0 {
		return nil
	}
	m.n--
	if !t.Until.IsZero() && m.until.Equal(t.Until) {
		m.until = t.Prev
	}
	s.tries[key] = m
	return nil
}

func (s *Store) ClearSignInTries(_ context.Context, key string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.tries[key]
	delete(s.tries, key)
	if !ok || !m.live(s.now()) {
		return 0, nil
	}
	return m.n, nil
}
