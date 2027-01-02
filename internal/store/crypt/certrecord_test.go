package crypt

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

func certKeys(id string) Keys { return Keys{Current: NewKey(id, [32]byte{1, 2, 3})} }

func TestCertRecordsAreSealedToTheirKey(t *testing.T) {
	ctx := context.Background()
	mem := memory.New(time.Now)
	s := SealCertRecords(mem, certKeys("k1"), nil)
	if err := s.PutCertRecord(ctx, store.CertRecord{Key: "CN=ca|64", Leaf: []byte("LEAF"), Issuer: []byte("ISSUER"), WrittenAt: time.Unix(10, 0)}); err != nil {
		t.Fatal(err)
	}
	raw, _ := mem.ListCertRecords(ctx)
	if len(raw) != 1 || string(raw[0].Sealed) == "" || contains(raw[0].Sealed, "LEAF") || contains(raw[0].Sealed, "ISSUER") {
		t.Fatalf("what the backend holds is not sealed: %q", raw[0].Sealed)
	}
	got, err := s.ListCertRecords(ctx)
	if err != nil || len(got) != 1 || got[0].Unopened != nil || string(got[0].Leaf) != "LEAF" || string(got[0].Issuer) != "ISSUER" {
		t.Fatalf("%+v %v", got, err)
	}
}

// A record moved to another key, written in the clear or sealed under a key
// that is gone is not a certificate to ask about, and is said.
func TestACertRecordThatWasMovedOrNotSealedIsNotUsed(t *testing.T) {
	ctx := context.Background()
	mem := memory.New(time.Now)
	s := SealCertRecords(mem, certKeys("k1"), nil)
	if err := s.PutCertRecord(ctx, store.CertRecord{Key: "CN=ca|64", Leaf: []byte("L"), Issuer: []byte("I")}); err != nil {
		t.Fatal(err)
	}
	raw, _ := mem.ListCertRecords(ctx)
	sealed := raw[0].Sealed
	_ = mem.PutCertRecord(ctx, store.CertRecord{Key: "CN=ca|65", Sealed: sealed}) // moved
	_ = mem.PutCertRecord(ctx, store.CertRecord{Key: "CN=ca|66", Sealed: []byte(`{"leaf":"TA==","issuer":"SQ=="}`)})
	old := SealCertRecords(memory.New(time.Now), certKeys("gone"), nil)
	_ = old.PutCertRecord(ctx, store.CertRecord{Key: "CN=ca|67", Leaf: []byte("L"), Issuer: []byte("I")})
	var said []string
	s2 := SealCertRecords(mem, certKeys("k1"), nil, OnUnopenable(func(record, keyID string, why error) { said = append(said, record) }))
	got, err := s2.ListCertRecords(ctx)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]store.CertRecord{}
	for _, r := range got {
		by[r.Key] = r
	}
	if by["CN=ca|64"].Unopened != nil || len(by["CN=ca|64"].Leaf) == 0 {
		t.Errorf("the record at its own key did not open: %+v", by["CN=ca|64"])
	}
	for _, k := range []string{"CN=ca|65", "CN=ca|66"} {
		if by[k].Unopened == nil || len(by[k].Leaf) != 0 {
			t.Errorf("%s was used: %+v", k, by[k])
		}
	}
	if len(said) != 2 {
		t.Errorf("said %v, want two unopened records", said)
	}
}

func TestACertRecordUnderThePreviousKeyIsStaleAndSealedAgain(t *testing.T) {
	ctx := context.Background()
	mem := memory.New(time.Now)
	oldKeys := certKeys("old")
	if err := SealCertRecords(mem, oldKeys, nil).PutCertRecord(ctx, store.CertRecord{Key: "k", Leaf: []byte("L"), Issuer: []byte("I"), WrittenAt: time.Unix(5, 0)}); err != nil {
		t.Fatal(err)
	}
	prev := oldKeys.Current
	now := SealCertRecords(mem, Keys{Current: NewKey("new", [32]byte{9}), Previous: &prev}, nil)
	got, _ := now.ListCertRecords(ctx)
	if len(got) != 1 || !got[0].Stale || string(got[0].Leaf) != "L" {
		t.Fatalf("%+v", got)
	}
	if err := now.SwapCertRecord(ctx, got[0]); err != nil {
		t.Fatal(err)
	}
	got, _ = now.ListCertRecords(ctx)
	if got[0].Stale || string(got[0].Leaf) != "L" || !got[0].WrittenAt.Equal(time.Unix(5, 0)) {
		t.Fatalf("after the swap: %+v", got[0])
	}
	if err := now.SwapCertRecord(ctx, store.CertRecord{Key: "k", Leaf: []byte("x"), Issuer: []byte("y"), Version: 1}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a swap at a stale version = %v", err)
	}
}

func contains(b []byte, s string) bool {
	return len(s) > 0 && string(b) != "" && indexOf(string(b), s) >= 0
}
func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}
