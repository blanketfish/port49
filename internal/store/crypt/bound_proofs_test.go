package crypt

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

func failureCounter() *prometheus.CounterVec {
	return prometheus.NewCounterVec(prometheus.CounterOpts{Name: "t"}, []string{"record"})
}

// A kept proof is sealed to its key: the backend holds neither method nor
// time in the clear, and it opens under the previous key after a rotation.
func TestAKeptProofIsSealedAndSurvivesARotation(t *testing.T) {
	ctx := context.Background()
	inner := memory.New(time.Now)
	k := keys()
	at := time.Now().Truncate(time.Second)
	if err := Wrap(inner, Keys{Current: *k.Previous}, nil).PutMFAProof(ctx,
		store.MFAProof{Key: "p/hardware_key_touch", Method: "hardware_key_touch", At: at}, time.Hour); err != nil {
		t.Fatal(err)
	}
	raw, _ := inner.GetMFAProof(ctx, "p/hardware_key_touch")
	if raw.Method != "" || len(raw.Sealed) == 0 {
		t.Fatalf("the backend holds the method %q in the clear, %d sealed bytes", raw.Method, len(raw.Sealed))
	}
	got, err := Wrap(inner, k, nil).GetMFAProof(ctx, "p/hardware_key_touch")
	if err != nil || got.Method != "hardware_key_touch" || !got.At.Equal(at) {
		t.Fatalf("after a rotation: %q %v %v", got.Method, got.At, err)
	}
}

// A proof a store writer made up, or copied from another key, is no proof:
// it reads as none, is counted, and is never handed out.
func TestAForgedOrMovedProofIsNoProof(t *testing.T) {
	ctx := context.Background()
	inner := memory.New(time.Now)
	failures := failureCounter()
	s := Wrap(inner, keys(), failures)
	now := time.Now()
	if err := inner.PutMFAProof(ctx, store.MFAProof{Key: "forged", Method: "hardware_key_touch", At: now}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMFAProof(ctx, "forged"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a forged proof read as %v", err)
	}
	if err := s.PutMFAProof(ctx, store.MFAProof{Key: "alice", Method: "hardware_key_touch", At: now}, time.Hour); err != nil {
		t.Fatal(err)
	}
	real, _ := inner.GetMFAProof(ctx, "alice")
	if err := inner.PutMFAProof(ctx, store.MFAProof{Key: "bob", At: now, Sealed: real.Sealed}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMFAProof(ctx, "bob"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a moved proof read as %v", err)
	}
	if n := testutil.ToFloat64(failures.WithLabelValues("mfa proof")); n != 2 {
		t.Fatalf("two unopenable proofs counted %v times", n)
	}
	if _, err := s.GetMFAProof(ctx, "alice"); err != nil {
		t.Fatalf("a real proof: %v", err)
	}
}

// The once-only record of a proved challenge is sealed to its key; every
// other once-only record passes through as it was.
func TestAProvedChallengeIsSealedToItsKey(t *testing.T) {
	ctx := context.Background()
	inner := memory.New(time.Now)
	failures := failureCounter()
	k := keys()
	s := Wrap(inner, k, failures)
	a, b := store.ProvedOncePrefix+"a", store.ProvedOncePrefix+"b"
	if ok, err := Wrap(inner, Keys{Current: *k.Previous}, nil).PutOnce(ctx, a, []byte(`{"method":"x"}`), time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if v, _ := inner.TakeOnce(ctx, a); string(v) == `{"method":"x"}` || len(v) == 0 {
		t.Fatalf("the backend holds the proved record in the clear")
	}
	// Written again, taken after a rotation.
	if ok, err := Wrap(inner, Keys{Current: *k.Previous}, nil).PutOnce(ctx, a, []byte(`{"method":"x"}`), time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if v, err := s.TakeOnce(ctx, a); err != nil || string(v) != `{"method":"x"}` {
		t.Fatalf("a real record after a rotation: %d bytes, %v", len(v), err)
	}
	// Forged: written in the clear under the prefix.
	if ok, err := inner.PutOnce(ctx, a, []byte(`{"method":"x"}`), time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := s.TakeOnce(ctx, a); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a forged proved record read as %v", err)
	}
	// Moved: a real record copied to another key.
	if ok, err := s.PutOnce(ctx, a, []byte(`{"method":"x"}`), time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	real, _ := inner.TakeOnce(ctx, a)
	if ok, err := inner.PutOnce(ctx, b, real, time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := s.TakeOnce(ctx, b); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a moved proved record read as %v", err)
	}
	if n := testutil.ToFloat64(failures.WithLabelValues("proved challenge")); n != 2 {
		t.Fatalf("two unopenable records counted %v times", n)
	}
	if ok, err := s.PutOnce(ctx, "jti x", []byte("v"), time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if v, _ := inner.TakeOnce(ctx, "jti x"); string(v) != "v" {
		t.Fatalf("another once-only record was changed: %q", v)
	}
}
