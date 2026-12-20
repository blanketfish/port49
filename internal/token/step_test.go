package token

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

// stepStore is memory with one store call made to fail, by the step of Mint it belongs to.
type stepStore struct {
	*memory.Store
	hold, count, put error
}

func (s *stepStore) CompleteIdempotency(ctx context.Context, principal, key, expect string, rec store.Idempotency) error {
	if s.hold != nil && rec.Pending {
		return s.hold
	}
	return s.Store.CompleteIdempotency(ctx, principal, key, expect, rec)
}

func (s *stepStore) Candidates(ctx context.Context, k store.TokenKey) ([]store.Token, error) {
	if s.count != nil {
		return nil, s.count
	}
	return s.Store.Candidates(ctx, k)
}

func (s *stepStore) PutToken(ctx context.Context, k store.TokenKey, t store.Token) (int, error) {
	if s.put != nil {
		return 0, s.put
	}
	return s.Store.PutToken(ctx, k, t)
}

// A mint that fails on a store call says which step it was in, and keeps the store's error under it. A mint that fails
// for any other reason says no step: nothing was asked of the store.
func TestAFailedMintNamesTheStoreStepItWasIn(t *testing.T) {
	cause := errors.New("store said no")
	for _, tc := range []struct {
		name string
		st   func() *stepStore
		step string
	}{
		{"holding the key", func() *stepStore { return &stepStore{hold: cause} }, StepHoldIdempotencyKey},
		{"counting the unused tokens", func() *stepStore { return &stepStore{count: cause} }, StepCountUnusedTokens},
		{"writing the token", func() *stepStore { return &stepStore{put: cause} }, StepWriteToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := tc.st()
			st.Store = memory.New(time.Now)
			m := NewMinter(st, decision.NewJSONLines(&bytes.Buffer{}), rand.Reader, TagKey([]byte("k")), time.Now, 3)
			req := reserved(t, m, Request{Subject: subject(), Device: "leaf-01", BlobHash: "sha256:b"}, "key-1")
			_, err := m.Mint(context.Background(), req)
			var se *StepError
			if !errors.As(err, &se) || se.Step != tc.step || !errors.Is(err, cause) {
				t.Fatalf("err %v, want step %q over the store's error", err, tc.step)
			}
		})
	}
}

func TestAMintRefusedForNoStoreReasonNamesNoStep(t *testing.T) {
	m, _, _ := minter(t)
	bad := subject()
	bad.Username = "root" // reserved
	for name, req := range map[string]Request{
		"a reserved username": {Subject: bad, Device: "leaf-01", BlobHash: "sha256:b"},
		"no principal":        {Subject: Subject{Username: "alice", TokenTTL: time.Minute}, Device: "leaf-01"},
	} {
		_, err := m.Mint(context.Background(), req)
		var se *StepError
		if err == nil || errors.As(err, &se) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}
