package etcd

import (
	"context"
	"errors"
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

// A record that is not JSON never stands in the way: a proof, a once-only
// record and an unlock read as none and the next write replaces them; a
// second factor comes back with its revision, so a reset can replace it.
func TestARecordThatIsNotJSONIsRepaired(t *testing.T) {
	t.Parallel()
	cli := etcdtest.Client(t)
	s := newStore(cli, cli, Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 }})
	ctx := context.Background()
	garble := func(key string) {
		t.Helper()
		if _, err := cli.Put(ctx, key, "not json"); err != nil {
			t.Fatal(err)
		}
	}

	garble(s.k.mfaProof("p/touch"))
	if _, err := s.GetMFAProof(ctx, "p/touch"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a proof that is not JSON: %v", err)
	}
	if err := s.PutMFAProof(ctx, store.MFAProof{Key: "p/touch", At: t0, Sealed: []byte("s")}, time.Hour); err != nil {
		t.Fatalf("a proof written over one that is not JSON: %v", err)
	}
	if p, err := s.GetMFAProof(ctx, "p/touch"); err != nil || string(p.Sealed) != "s" {
		t.Fatalf("after the repair: %v", err)
	}

	garble(s.k.once("handle x"))
	if _, err := s.TakeOnce(ctx, "handle x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a once-only record that is not JSON: %v", err)
	}
	if ok, err := s.PutOnce(ctx, "handle x", []byte("v"), time.Hour); !ok || err != nil {
		t.Fatalf("a once-only record after it was taken: %v %v", ok, err)
	}
	garble(s.k.once("handle y"))
	if ok, err := s.PutOnce(ctx, "handle y", []byte("v"), time.Hour); ok || err == nil {
		t.Fatalf("a once-only record that is not JSON may mark a use, so it must not be written over: %v %v", ok, err)
	}

	garble(s.k.unlock("user:a"))
	if _, err := s.GetUnlock(ctx, "user:a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unlock that is not JSON: %v", err)
	}
	if err := s.PutUnlock(ctx, "user:a", t0); err != nil {
		t.Fatalf("an unlock written over one that is not JSON: %v", err)
	}
	if at, err := s.GetUnlock(ctx, "user:a"); err != nil || !at.Equal(t0) {
		t.Fatalf("after the repair: %v %v", at, err)
	}
	rec, err := s.ReadUnlock(ctx, "user:a")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SwapUnlock(ctx, "user:a", t0, []byte("seal"), rec.Rev); err != nil {
		t.Fatal(err)
	}
	if rec, err := s.ReadUnlock(ctx, "user:a"); err != nil || string(rec.Sealed) != "seal" || !rec.At.Equal(t0) {
		t.Fatalf("the unlock and its sealed part: %+v %v", rec, err)
	}
	if err := s.SwapUnlock(ctx, "user:a", t0, []byte("other"), rec.Rev); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a swap on a revision that moved: %v", err)
	}

	garble(s.k.secondFactor("user:a"))
	f, err := s.GetSecondFactor(ctx, "user:a")
	if err == nil || errors.Is(err, store.ErrNotFound) || f.Rev == 0 {
		t.Fatalf("a second factor that is not JSON: rev %d, %v", f.Rev, err)
	}
	if err := s.SwapSecondFactor(ctx, store.SecondFactor{Principal: "user:a", State: store.SecondFactorReopened,
		Until: t0.Add(time.Hour)}, f.Rev); err != nil {
		t.Fatalf("a reset over it: %v", err)
	}
}
