package broker

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/session"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	"github.com/blanketfish/port49/internal/token"
)

// twoPeoplePolicy grants alice and bob every device, each under their own
// user name.
const twoPeoplePolicy = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
roles:
  - {name: network_admin, privilege: admin, permit: ["**"]}
subjects:
  - {name: netops, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}
  - {name: oncall, principal: ["user:bob@example.com"], username: bob, token_ttl: 60s}
grants:
  - {subject: netops, scope: all_devices, roles: [network_admin], max_privilege: admin}
  - {subject: oncall, scope: all_devices, roles: [network_admin], max_privilege: admin}
`

// movedAnswer: alice mints under an idempotency key; a writer of the store
// without the encryption key copies her kept answer to bob's key; bob's
// request must mint for bob, never hand him alice's user name or token.
func movedAnswer(t *testing.T, f *fixture, raw store.Store) {
	t.Helper()
	ctx := context.Background()
	body := `{"devices":["leaf1"]}`
	alice := decodeMint(t, f.post(ctx, f.state(f.alice), body, "ka"))
	if len(alice.Results) != 1 || alice.Results[0].Login == "" {
		t.Fatalf("alice's mint: %v", alice.Results)
	}
	scope := func(key string) string { return key + "\x00leaf1" }
	exp := f.now.Add(time.Minute)
	rec, _, err := raw.ReserveIdempotency(ctx, alicePrincipal, scope("ka"),
		store.Idempotency{BodyHash: "x", Holder: "x", Pending: true, ExpiresAt: exp})
	if err != nil || len(rec.Sealed) == 0 {
		t.Fatalf("alice's kept answer: %d sealed bytes, %v", len(rec.Sealed), err)
	}
	const bob = "user:bob@example.com"
	rec.Holder = "h"
	if _, ok, err := raw.ReserveIdempotency(ctx, bob, scope("kb"),
		store.Idempotency{BodyHash: rec.BodyHash, Holder: "h", Pending: true, ExpiresAt: exp}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := raw.CompleteIdempotency(ctx, bob, scope("kb"), "h", rec); err != nil {
		t.Fatal(err)
	}
	c := f.client(t, "bob@example.com", f.now.Add(time.Hour))
	got := decodeMint(t, f.post(ctx, f.state(c), body, "kb"))
	if len(got.Results) != 1 || got.Results[0].Verdict != "permit" {
		t.Fatalf("bob's mint: %v", got.Results)
	}
	if it := got.Results[0]; it.Username != "bob" || it.Login == alice.Results[0].Login || it.Login == "" {
		t.Fatalf("bob was handed user name %q, and alice's login: %v", it.Username, it.Login == alice.Results[0].Login)
	}
}

func TestAMovedAnswerIsNotHandedToAnotherPerson(t *testing.T) {
	f := newFixtureWithPolicy(t, 8, twoPeoplePolicy)
	k := crypt.NewKey("v1", [32]byte([]byte("broker-test-context-key-32-bytes")))
	sealed := crypt.Wrap(f.st, crypt.Keys{Current: k}, nil)
	f.b.Store = sealed
	f.b.Sessions = session.New(sealed, f.b.Now, time.Hour)
	f.b.Minter = rewrapMinter(f, sealed)
	movedAnswer(t, f, f.st)
}

func TestAMovedAnswerIsNotHandedToAnotherPersonOnEtcd(t *testing.T) {
	f := newFixtureWithPolicy(t, 8, twoPeoplePolicy)
	es, sealed, _, _ := onEtcd(t, f)
	f.b.Minter = rewrapMinter(f, sealed)
	movedAnswer(t, f, es)
}

// rewrapMinter is f's minter over st, so what it keeps goes where the
// test looks.
func rewrapMinter(f *fixture, st store.Store) *token.Minter {
	return token.NewMinter(st, f.b.Log, rand.Reader, token.TagKey([]byte("k")), f.b.Now, 8)
}
