package etcd

import (
	"context"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// The sealed part of a proof is kept and given back, and follows the later
// At as the method does.
func TestTheEtcdStoreKeepsAProofsSealedPart(t *testing.T) {
	t.Parallel()
	s := newStore(etcdtest.Client(t), etcdtest.Client(t), Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 }})
	ctx := context.Background()
	put := func(at time.Time, sealed string) {
		t.Helper()
		if err := s.PutMFAProof(ctx, store.MFAProof{Key: "k/touch", At: at, Sealed: []byte(sealed)}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	put(t0, "one")
	put(t0.Add(-time.Minute), "older")
	if p, err := s.GetMFAProof(ctx, "k/touch"); err != nil || string(p.Sealed) != "one" {
		t.Fatalf("after an older write: %q %v", p.Sealed, err)
	}
	put(t0.Add(time.Minute), "newer")
	if p, err := s.GetMFAProof(ctx, "k/touch"); err != nil || string(p.Sealed) != "newer" {
		t.Fatalf("after a later write: %q %v", p.Sealed, err)
	}
}
