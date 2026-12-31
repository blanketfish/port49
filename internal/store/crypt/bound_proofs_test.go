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

// Every once-only record that holds a value is sealed to its key, whatever
// the key is; one with no value has nothing to seal and passes through, so a
// logout needs no encryption key.
func TestAOnceOnlyValueIsSealedToItsKey(t *testing.T) {
	ctx := context.Background()
	inner := memory.New(time.Now)
	failures := failureCounter()
	k := keys()
	s := Wrap(inner, k, failures)
	a, b := "any key a", "any key b"
	v := []byte(`{"method":"x"}`)
	if ok, err := Wrap(inner, Keys{Current: *k.Previous}, nil).PutOnce(ctx, a, v, time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if got, _ := inner.TakeOnce(ctx, a); string(got) == string(v) || len(got) == 0 {
		t.Fatalf("the backend holds the value in the clear")
	}
	// Written again, taken after a rotation.
	if ok, err := Wrap(inner, Keys{Current: *k.Previous}, nil).PutOnce(ctx, a, v, time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if got, err := s.TakeOnce(ctx, a); err != nil || string(got) != string(v) {
		t.Fatalf("a real record after a rotation: %d bytes, %v", len(got), err)
	}
	// Forged: written in the clear.
	if ok, err := inner.PutOnce(ctx, a, v, time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := s.TakeOnce(ctx, a); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a forged record read as %v", err)
	}
	// Moved: a real record copied to another key.
	if ok, err := s.PutOnce(ctx, a, v, time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	real, _ := inner.TakeOnce(ctx, a)
	if ok, err := inner.PutOnce(ctx, b, real, time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := s.TakeOnce(ctx, b); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a moved record read as %v", err)
	}
	if n := testutil.ToFloat64(failures.WithLabelValues("once-only record")); n != 2 {
		t.Fatalf("two unopenable records counted %v times", n)
	}
}

// A record with no value is written and taken with no key at all: logout
// and a spent sign-in work without the encryption key.
func TestAOnceOnlyRecordWithNoValueNeedsNoKey(t *testing.T) {
	ctx := context.Background()
	inner := memory.New(time.Now)
	s := Wrap(inner, keys(), nil)
	if ok, err := s.PutOnce(ctx, "jti x", nil, time.Hour); !ok || err != nil {
		t.Fatal(ok, err)
	}
	// Read through a layer that holds a different key.
	var other [32]byte
	copy(other[:], "cccccccccccccccccccccccccccccccc")
	if v, err := Wrap(inner, Keys{Current: NewKey("v9", other)}, nil).TakeOnce(ctx, "jti x"); err != nil || len(v) != 0 {
		t.Fatalf("a record with no value: %d bytes, %v", len(v), err)
	}
	if ok, _ := inner.PutOnce(ctx, "jti x", nil, time.Hour); !ok {
		t.Fatal("the backend held something for a record with no value")
	}
}
