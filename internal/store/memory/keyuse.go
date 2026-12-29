package memory

import (
	"context"
	"net/netip"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

// keyUseKey is one record's identity. It is a struct, so no name can run into
// another.
type keyUseKey struct {
	keyRef  string
	version int
	device  string
	addr    netip.Addr
	server  string
}

var _ store.KeyUses = (*Store)(nil)

func (s *Store) PutKeyUses(_ context.Context, us []store.KeyUse) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range us {
		if u.First.IsZero() || u.First.After(u.At) {
			u.First = u.At
		}
		k := keyUseKey{u.KeyRef, u.Version, u.Device, u.Addr, u.Server}
		if old, ok := s.keyUses[k]; ok && old.First.Before(u.First) {
			u.First = old.First
		}
		s.keyUses[k] = u
	}
	return nil
}

func (s *Store) PutKeyReporter(_ context.Context, r store.KeyReporter) (*store.KeyReporter, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var replaced *store.KeyReporter
	if old, ok := s.keyReporters[r.Server]; ok {
		replaced = &old
	}
	s.keyReporters[r.Server] = r
	return replaced, nil
}

func (s *Store) DropKeyVersion(_ context.Context, keyRef string, version int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.keyUses {
		if k.keyRef == keyRef && k.version == version {
			delete(s.keyUses, k)
		}
	}
	return nil
}

func (s *Store) DropKeyUses(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.keyUses)
	return nil
}

func (s *Store) KeyUses(_ context.Context) ([]store.KeyUse, []store.KeyReporter, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	us := make([]store.KeyUse, 0, len(s.keyUses))
	for _, u := range s.keyUses {
		us = append(us, u)
	}
	rs := make([]store.KeyReporter, 0, len(s.keyReporters))
	for _, r := range s.keyReporters {
		rs = append(rs, r)
	}
	return us, rs, nil
}

func (s *Store) PruneKeyUses(_ context.Context, uses, reporters time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, u := range s.keyUses {
		if u.At.Before(uses) {
			delete(s.keyUses, k)
			n++
		}
	}
	for k, r := range s.keyReporters {
		if r.At.Before(reporters) {
			delete(s.keyReporters, k)
			n++
		}
	}
	return n, nil
}
