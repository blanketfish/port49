package token

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	"github.com/blanketfish/port49/internal/store/memory"
)

// One person's kept answer copied to another person's request key, as a
// writer of the store with no encryption key could, is not handed to the
// other person: they are minted their own tokens.
func TestACopiedAnswerIsNotHandedToAnotherPerson(t *testing.T) {
	ctx := context.Background()
	raw := memory.New(time.Now)
	st := crypt.Wrap(raw, crypt.Keys{Current: crypt.NewKey("k1", [32]byte{1})}, nil)
	m := NewMinter(st, decision.NewJSONLines(&bytes.Buffer{}), rand.Reader, TagKey([]byte("k")), time.Now, 3)
	a := reserved(t, m, Request{Subject: subject(), Device: "leaf-01", BlobHash: "sha256:b", BodyHash: "A"}, "ka")
	alice, err := m.Mint(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Minute)
	rec, _, err := raw.ReserveIdempotency(ctx, "user:alice@example.com", idemScope("ka", "leaf-01"),
		store.Idempotency{BodyHash: "A", Holder: "x", Pending: true, ExpiresAt: exp})
	if err != nil || len(rec.Sealed) == 0 {
		t.Fatalf("the raw record: sealed %d bytes, %v", len(rec.Sealed), err)
	}
	rec.BodyHash, rec.Holder = "B", "h"
	pend := store.Idempotency{BodyHash: "B", Holder: "h", Pending: true, ExpiresAt: exp}
	bobKey := idemScope("kb", "leaf-01")
	if _, ok, err := raw.ReserveIdempotency(ctx, "user:bob@example.com", bobKey, pend); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := raw.CompleteIdempotency(ctx, "user:bob@example.com", bobKey, "h", rec); err != nil {
		t.Fatal(err)
	}
	s := subject()
	s.Principal, s.Username = "user:bob@example.com", "bob"
	b := reserved(t, m, Request{Subject: s, Device: "leaf-01", BlobHash: "sha256:b", BodyHash: "B"}, "kb")
	got, err := m.Mint(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != "bob" || got.Login == alice.Login || got.Login == "" {
		t.Fatalf("bob was handed username %q, alice's login %v, replayed %v", got.Username, got.Login == alice.Login, got.Replayed)
	}
	if got.Replayed {
		t.Fatal("an answer that did not open was replayed")
	}
}

// Whatever a store does, an answer that names another user is never replayed.
func TestAnAnswerForAnotherUserIsNeverReplayed(t *testing.T) {
	m := NewMinter(memory.New(time.Now), decision.NewJSONLines(&bytes.Buffer{}), rand.Reader, TagKey([]byte("k")), time.Now, 3)
	body, _ := json.Marshal(Result{Login: "l", Username: "alice", MintedAt: time.Now()})
	rec := store.Idempotency{Response: body}
	if _, why := m.replayOf(rec, time.Time{}, "alice"); why != "" {
		t.Fatalf("the answer for alice was refused for alice: %s", why)
	}
	if _, why := m.replayOf(rec, time.Time{}, "bob"); why == "" {
		t.Fatal("alice's answer was replayed to bob")
	}
}
