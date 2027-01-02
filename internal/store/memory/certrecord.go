package memory

import (
	"context"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/store"
)

var _ store.CertRecords = (*Store)(nil)

type certEntry struct {
	rec     store.CertRecord
	version int64
}

func (s *Store) PutCertRecord(_ context.Context, r store.CertRecord) error {
	if r.Key == "" {
		return store.ErrNoKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certSeq++
	s.certs[r.Key] = certEntry{rec: store.CertRecord{Key: r.Key, Sealed: slices.Clone(r.Sealed), WrittenAt: r.WrittenAt}, version: s.certSeq}
	return nil
}

func (s *Store) ListCertRecords(_ context.Context) ([]store.CertRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.CertRecord, 0, len(s.certs))
	for _, e := range s.certs {
		r := e.rec
		r.Sealed = slices.Clone(r.Sealed)
		r.Version = e.version
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b store.CertRecord) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}

func (s *Store) SwapCertRecord(_ context.Context, r store.CertRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.certs[r.Key]
	if !ok || e.version != r.Version {
		return store.ErrConflict
	}
	s.certSeq++
	e.rec.Sealed, e.rec.WrittenAt, e.version = slices.Clone(r.Sealed), r.WrittenAt, s.certSeq
	s.certs[r.Key] = e
	return nil
}

func (s *Store) DeleteCertRecord(_ context.Context, key string, version int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.certs[key]
	if !ok {
		return nil
	}
	if e.version != version {
		return store.ErrConflict
	}
	delete(s.certs, key)
	return nil
}
