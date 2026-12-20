package broker

import (
	"context"
	"crypto/rand"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/token"
)

// releaseHook is a store whose ReleaseIdempotency can be made to fail, which hookStore has no hook for.
type releaseHook struct {
	hookStore
	failRelease *atomic.Bool
}

func (h releaseHook) ReleaseIdempotency(ctx context.Context, principal, scope, holder string) error {
	if h.failRelease.Load() {
		return store.ErrUnavailable
	}
	return h.hookStore.ReleaseIdempotency(ctx, principal, scope, holder)
}

// storeUnderBroker puts h under both the broker and its minter, which keep a store each.
func storeUnderBroker(f *fixture, h store.Store) {
	f.b.Store = h
	f.b.Minter = token.NewMinter(h, f.b.Log, rand.Reader, token.TagKey([]byte("k")), f.b.Now, 8)
}

func refusedByTheStore(it api.MintItem) bool {
	return it.Login == "" && it.Verdict == decision.VerdictDeny && it.Reason == string(decision.StoreUnavailable)
}

// One device refused in a request of two: the other keeps its login, and the retry under the same key replays that login (the
// same token, not a second one) and mints the refused device.
func TestARetryOfAMixedRequestKeepsTheLoginItHas(t *testing.T) {
	f := newFixture(t, 8)
	// The hook sees the store call, not the device: the request's devices mint at once, so fail whichever token write comes
	// second, once, and read from the answer which device it was.
	var calls atomic.Int32
	storeUnderBroker(f, hookStore{Store: f.st, before: map[string]func() error{
		"PutToken": func() error {
			if calls.Add(1) == 2 {
				return store.ErrUnavailable
			}
			return nil
		}}})
	body := `{"devices":["leaf1","nx1"]}`
	first := decodeMint(t, f.post(context.Background(), f.state(f.alice), body, "k2"))
	var kept, refused *api.MintItem
	for i := range first.Results {
		it := &first.Results[i]
		switch {
		case it.Login != "":
			kept = it
		case refusedByTheStore(*it):
			refused = it
		}
	}
	if len(first.Results) != 2 || kept == nil || refused == nil {
		t.Fatalf("want one login and one store refusal: %+v", first.Results)
	}
	again := decodeMint(t, f.post(context.Background(), f.state(f.alice), body, "k2"))
	if len(again.Results) != 2 {
		t.Fatalf("the retry answered %d items", len(again.Results))
	}
	for _, it := range again.Results {
		if it.Login == "" || it.Verdict != decision.VerdictPermit {
			t.Fatalf("the retry left %s without a login: %+v", it.Device, it)
		}
		if it.Device == kept.Device && it.Login != kept.Login {
			t.Errorf("%s was minted again: the retry should replay the login it already had", it.Device)
		}
	}
}

// If the broker cannot give the reservation back (the store is down at that moment), the retry under the same key is told a mint
// is in progress, 409 idempotency_in_progress with Retry-After 1, until the reservation lapses (a minute): the answer a client
// that retries under the same key must be ready for.
func TestARetryBeforeTheReservationWasGivenBackIsToldInProgress(t *testing.T) {
	f := newFixture(t, 8)
	var down atomic.Bool
	down.Store(true)
	storeUnderBroker(f, releaseHook{failRelease: &down, hookStore: hookStore{Store: f.st, before: map[string]func() error{
		"PutToken": func() error {
			if down.Load() {
				return store.ErrUnavailable
			}
			return nil
		}}}})
	body := `{"devices":["leaf1"]}`
	first := decodeMint(t, f.post(context.Background(), f.state(f.alice), body, "k3"))
	if len(first.Results) != 1 || !refusedByTheStore(first.Results[0]) {
		t.Fatalf("the first try was not refused store_unavailable: %+v", first.Results)
	}
	down.Store(false) // the store is back, but the reservation is still held
	w := f.post(context.Background(), f.state(f.alice), body, "k3")
	if w.Code != http.StatusConflict || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("the retry: %d, Retry-After %q: %s", w.Code, w.Header().Get("Retry-After"), w.Body)
	}
	f.advance(token.ReservationTTL + time.Second) // the reservation lapses
	again := decodeMint(t, f.post(context.Background(), f.state(f.alice), body, "k3"))
	if len(again.Results) != 1 || again.Results[0].Login == "" {
		t.Fatalf("after the reservation lapsed the retry gave no login: %+v", again.Results)
	}
}
