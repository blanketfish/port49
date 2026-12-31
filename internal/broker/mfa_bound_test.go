package broker

import (
	"crypto"

	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/blanketfish/port49/internal/pivattest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
)

// challengeTap remembers the binding of the challenges the broker issues,
// which the once-only record holds in the clear, so a test can name the keys
// a store writer would have to write.
type challengeTap struct {
	store.Store
	// raw is the store a writer of the backend reaches: no sealing layer.
	raw  store.Store
	mu   sync.Mutex
	last challengeRecord
}

func (s *challengeTap) PutOnce(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if strings.HasPrefix(key, "plm-challenge/") {
		s.mu.Lock()
		_ = json.Unmarshal(value, &s.last)
		s.mu.Unlock()
	}
	return s.Store.PutOnce(ctx, key, value, ttl)
}

// sealedMFA puts f's broker on the sealing layer over its memory store,
// as port49d runs it, and returns the layer's unopenable-record counter. f.st
// stays the raw store a writer of the backend reaches.
func sealedMFA(t *testing.T, f *mfaFixture, etcd bool) (*challengeTap, *prometheus.CounterVec) {
	t.Helper()
	failures := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "t"}, []string{"record"})
	k := crypt.NewKey("v1", [32]byte([]byte("broker-test-context-key-32-bytes")))
	var raw store.Store = f.st
	if etcd {
		es, _, _, _ := onEtcd(t, f.fixture)
		raw = es
		f.b.Store = f.store // onEtcd put its own layer in; the tap is the one the test reads
	}
	tap := &challengeTap{raw: raw, Store: crypt.Wrap(raw.(store.RevStore), crypt.Keys{Current: k}, failures)}
	f.store.Store = tap
	return tap, failures
}

// binding is the challenge record of the last challenge issued.
func (s *challengeTap) binding() challengeRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func (f *mfaFixture) mustAsk(t *testing.T, who *mfaActor, tap *challengeTap) (string, []byte, challengeRecord) {
	t.Helper()
	ch := f.ask(t, who, "core-sw01")
	raw, err := base64.RawURLEncoding.DecodeString(ch)
	if err != nil {
		t.Fatal(err)
	}
	return ch, raw, tap.binding()
}

// A proof kept for reuse that a store writer made up is no proof: the person
// is asked again, and it is counted.
func TestAForgedKeptProofCoversNothing(t *testing.T) {
	eachBackend(t, func(t *testing.T, etcd bool) {
		f := newMFAFixture(t)
		tap, failures := sealedMFA(t, f, etcd)
		ch, _, bind := f.mustAsk(t, f.alice, tap)
		if code := f.proveTouch(t, f.alice, ch); code != 200 {
			t.Fatalf("POST /v1/mfa = %d", code)
		}
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Verdict != "permit" {
			t.Fatalf("a real proof through the sealing layer: %+v", it)
		}
		if it := f.mint(t, f.alice, "core-sw01", "").Results[0]; it.Verdict != "permit" {
			t.Fatalf("a real kept proof reused: %+v", it)
		}
		// Past reuse_for: asked again. A writer then makes up a fresh touch.
		f.clock.Advance(16 * time.Minute)
		forged := store.MFAProof{Key: proofKey(alicePrincipal, bind.Fingerprint, bind.AgentSHA256, policy.HardwareKeyTouch),
			Method: string(policy.HardwareKeyTouch), At: f.b.Now()}
		if err := tap.raw.PutMFAProof(context.Background(), forged, time.Hour); err != nil {
			t.Fatal(err)
		}
		if it := f.mint(t, f.alice, "core-sw01", "").Results[0]; it.Reason != "per_login_mfa_required" {
			t.Fatalf("a made-up proof covered a mint: %+v", it)
		}
		if n := testutil.ToFloat64(failures.WithLabelValues("mfa proof")); n < 1 {
			t.Fatalf("the unopenable proof was not counted (%v)", n)
		}
	})
}

// A proved challenge a store writer made up covers no mint.
func TestAForgedProvedChallengeCoversNothing(t *testing.T) {
	eachBackend(t, func(t *testing.T, etcd bool) {
		f := newMFAFixture(t)
		tap, failures := sealedMFA(t, f, etcd)
		ch, raw, bind := f.mustAsk(t, f.alice, tap)
		body, _ := json.Marshal(provedRecord{Method: string(policy.HardwareKeyTouch), At: f.b.Now()})
		if ok, err := tap.raw.PutOnce(context.Background(), provedKey(raw, alicePrincipal, bind.Fingerprint, bind.AgentSHA256),
			body, mfaChallengeTTL); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Reason != "per_login_mfa_required" {
			t.Fatalf("a made-up proved challenge covered a mint: %+v", it)
		}
		if n := testutil.ToFloat64(failures.WithLabelValues("once-only record")); n != 1 {
			t.Fatalf("the unopenable record was counted %v times", n)
		}
	})
}

// A real proved challenge, saved and written back after it was used, covers
// a mint again only while the challenge it belongs to could still live.
func TestAPutBackProvedChallengeLapsesWithTheChallenge(t *testing.T) {
	eachBackend(t, func(t *testing.T, etcd bool) {
		f := newMFAFixture(t, withReuseFor(0))
		tap, _ := sealedMFA(t, f, etcd)
		ch, raw, bind := f.mustAsk(t, f.alice, tap)
		if code := f.proveTouch(t, f.alice, ch); code != 200 {
			t.Fatalf("POST /v1/mfa = %d", code)
		}
		ctx := context.Background()
		key := provedKey(raw, alicePrincipal, bind.Fingerprint, bind.AgentSHA256)
		saved, err := tap.raw.TakeOnce(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		putBack := func() {
			if ok, err := tap.raw.PutOnce(ctx, key, saved, time.Hour); !ok || err != nil {
				t.Fatal(ok, err)
			}
		}
		putBack()
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Verdict != "permit" {
			t.Fatalf("the real proof: %+v", it)
		}
		f.clock.Advance(mfaChallengeTTL + time.Minute)
		putBack()
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Reason != "per_login_mfa_required" {
			t.Fatalf("a proved challenge written back after its challenge lapsed covered a mint: %+v", it)
		}
	})
}

// idpProof proves the challenge ch for alice by her identity provider, and
// returns the status.
func (f *mfaFixture) idpProof(t *testing.T, ch string) int {
	t.Helper()
	tok := f.idToken(t, idTokenOpts{principal: "alice@example.com", nonceFor: ch, amr: []string{"mfa"}, authTime: f.clock.Now()})
	return f.proveIdP(t, tok, ch)
}

// A real challenge record, saved and written back after it was used, proves
// nothing again: not at once (the broker has spent it), and not after its
// lifetime (its issue time is sealed inside it).
func TestAPutBackChallengeProvesNoMore(t *testing.T) {
	eachBackend(t, func(t *testing.T, etcd bool) {
		f := newMFAFixture(t, withReuseFor(0))
		tap, _ := sealedMFA(t, f, etcd)
		ch, raw, _ := f.mustAsk(t, f.alice, tap)
		ctx := context.Background()
		key := challengeKey(raw, alicePrincipal)
		saved, err := tap.raw.TakeOnce(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		putBack := func() {
			if ok, err := tap.raw.PutOnce(ctx, key, saved, time.Hour); !ok || err != nil {
				t.Fatal(ok, err)
			}
		}
		putBack()
		if code := f.idpProof(t, ch); code != 200 {
			t.Fatalf("the real proof = %d", code)
		}
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Verdict != "permit" {
			t.Fatalf("the real mint: %+v", it)
		}
		putBack()
		if code := f.idpProof(t, ch); code == 200 {
			t.Fatal("a challenge written back at once proved again")
		}
		f.clock.Advance(mfaChallengeTTL + time.Minute)
		putBack()
		if code := f.idpProof(t, ch); code == 200 {
			t.Fatal("a challenge written back after its lifetime proved again")
		}
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Reason != "per_login_mfa_required" {
			t.Fatalf("a mint after the put-backs: %+v", it)
		}
	})
}

// A challenge record a writer made up, naming another certificate and agent,
// or holding nothing, takes no proof: the person's proof goes nowhere.
func TestAMadeUpChallengeTakesNoProof(t *testing.T) {
	eachBackend(t, func(t *testing.T, etcd bool) {
		for name, forge := range map[string]func(mine challengeRecord) []byte{
			"another certificate and agent": func(mine challengeRecord) []byte { b, _ := json.Marshal(mine); return b },
			"nothing":                       func(challengeRecord) []byte { return nil },
		} {
			t.Run(name, func(t *testing.T) {
				f := newMFAFixture(t)
				tap, failures := sealedMFA(t, f, etcd)
				f.mustAsk(t, f.aliceOtherCert, tap)
				mine := tap.binding()
				ch, raw, _ := f.mustAsk(t, f.alice, tap)
				ctx := context.Background()
				key := challengeKey(raw, alicePrincipal)
				if _, err := tap.raw.TakeOnce(ctx, key); err != nil {
					t.Fatal(err)
				}
				if ok, err := tap.raw.PutOnce(ctx, key, forge(mine), mfaChallengeTTL); !ok || err != nil {
					t.Fatal(ok, err)
				}
				if code := f.idpProof(t, ch); code == 200 {
					t.Fatal("a proof was taken for a challenge made up by a writer")
				}
				if it := f.mint(t, f.aliceOtherCert, "core-sw01", "").Results[0]; it.Reason != "per_login_mfa_required" {
					t.Fatalf("the other certificate was covered: %+v", it)
				}
				if name != "nothing" && testutil.ToFloat64(failures.WithLabelValues("once-only record")) < 1 {
					t.Fatal("the unopenable challenge was not counted")
				}
			})
		}
	})
}

// A proved challenge holding nothing covers no mint.
func TestAnEmptyProvedChallengeCoversNothing(t *testing.T) {
	eachBackend(t, func(t *testing.T, etcd bool) {
		f := newMFAFixture(t)
		tap, _ := sealedMFA(t, f, etcd)
		ch, raw, bind := f.mustAsk(t, f.alice, tap)
		if ok, err := tap.raw.PutOnce(context.Background(), provedKey(raw, alicePrincipal, bind.Fingerprint, bind.AgentSHA256),
			nil, mfaChallengeTTL); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Reason != "per_login_mfa_required" {
			t.Fatalf("an empty proved record covered a mint: %+v", it)
		}
	})
}

// The time from a challenge's issue to the last mint it covers is at most
// the challenge's lifetime: a proof made late in it, saved and written back
// after the lifetime, covers nothing.
func TestAProvedChallengeLapsesFromTheChallengesIssue(t *testing.T) {
	eachBackend(t, func(t *testing.T, etcd bool) {
		f := newMFAFixture(t, withReuseFor(0))
		tap, _ := sealedMFA(t, f, etcd)
		ch, raw, bind := f.mustAsk(t, f.alice, tap)
		f.clock.Advance(4 * time.Minute)
		if code := f.idpProof(t, ch); code != 200 {
			t.Fatalf("the proof = %d", code)
		}
		ctx := context.Background()
		key := provedKey(raw, alicePrincipal, bind.Fingerprint, bind.AgentSHA256)
		saved, err := tap.raw.TakeOnce(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := tap.raw.PutOnce(ctx, key, saved, time.Hour); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Verdict != "permit" {
			t.Fatalf("the real mint: %+v", it)
		}
		f.clock.Advance(2 * time.Minute)
		f.b.spent = spentSet{} // as if another broker, or a restart, took it
		if ok, err := tap.raw.PutOnce(ctx, key, saved, time.Hour); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Reason != "per_login_mfa_required" {
			t.Fatalf("a proved challenge written back 6 minutes after the challenge covered a mint: %+v", it)
		}
	})
}

// A proved challenge written back inside its life is taken once on this
// broker: the memory of spent keys, not the sealed time, refuses the second.
func TestAPutBackProvedChallengeIsTakenOnce(t *testing.T) {
	eachBackend(t, func(t *testing.T, etcd bool) {
		f := newMFAFixture(t, withReuseFor(0))
		tap, _ := sealedMFA(t, f, etcd)
		ch, raw, bind := f.mustAsk(t, f.alice, tap)
		if code := f.idpProof(t, ch); code != 200 {
			t.Fatalf("the proof = %d", code)
		}
		ctx := context.Background()
		key := provedKey(raw, alicePrincipal, bind.Fingerprint, bind.AgentSHA256)
		saved, err := tap.raw.TakeOnce(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		putBack := func() {
			if ok, err := tap.raw.PutOnce(ctx, key, saved, time.Hour); !ok || err != nil {
				t.Fatal(ok, err)
			}
		}
		putBack()
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Verdict != "permit" {
			t.Fatalf("the real mint: %+v", it)
		}
		putBack()
		if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Reason != "per_login_mfa_required" {
			t.Fatalf("a proved challenge written back inside its life covered a mint again: %+v", it)
		}
	})
}

// Only a proof that verified marks its challenge spent: invalid signatures
// leave the memory empty.
func TestAnInvalidProofMarksNothingSpent(t *testing.T) {
	f := newMFAFixture(t)
	tap, _ := sealedMFA(t, f, false)
	ch, _, _ := f.mustAsk(t, f.alice, tap)
	other, _ := f.newToken(t, f.alice.cert.PrivateKey.(crypto.Signer).Public(), pivattest.TouchAlways)
	if code := f.proveTouchWith(t, f.alice, ch, other, f.alice.atts); code == 200 {
		t.Fatal("a touch signed by another key proved")
	}
	f.b.spent.mu.Lock()
	n := len(f.b.spent.seen)
	f.b.spent.mu.Unlock()
	if n != 0 {
		t.Fatalf("an invalid proof marked %d keys spent", n)
	}
	ch2 := f.ask(t, f.alice, "core-sw01")
	if code := f.proveTouch(t, f.alice, ch2); code != 200 {
		t.Fatalf("a valid proof = %d", code)
	}
	f.b.spent.mu.Lock()
	n = len(f.b.spent.seen)
	f.b.spent.mu.Unlock()
	if n != 1 {
		t.Fatalf("a valid proof marked %d keys spent", n)
	}
}

// A challenge or a proved record issued in the future, by more than the
// allowed skew, covers nothing. They are written through the sealing layer, as
// a broker whose clock was set back would have.
func TestAChallengeFromTheFutureIsRefused(t *testing.T) {
	f := newMFAFixture(t, withReuseFor(0))
	tap, _ := sealedMFA(t, f, false)
	ch, raw, bind := f.mustAsk(t, f.alice, tap)
	ctx := context.Background()
	future := f.b.Now().Add(time.Hour)
	if _, err := tap.TakeOnce(ctx, challengeKey(raw, alicePrincipal)); err != nil {
		t.Fatal(err)
	}
	bind.IssuedAt = future
	body, _ := json.Marshal(bind)
	if ok, err := tap.PutOnce(ctx, challengeKey(raw, alicePrincipal), body, mfaChallengeTTL); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if code := f.idpProof(t, ch); code == 200 {
		t.Fatal("a challenge from the future took a proof")
	}
	// A proved record from the future.
	prov, _ := json.Marshal(provedRecord{Method: string(policy.HardwareKeyTouch), At: future})
	if ok, err := tap.PutOnce(ctx, provedKey(raw, alicePrincipal, bind.Fingerprint, bind.AgentSHA256), prov, mfaChallengeTTL); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Reason != "per_login_mfa_required" {
		t.Fatalf("a proved record from the future covered a mint: %+v", it)
	}
}

// A broker that knows people by certificate or directory password alone has no oidc.Set, and a touch there proves and covers a mint all the same.
func TestATouchProvesAtABrokerWithNoIdentityProvider(t *testing.T) {
	f := newMFAFixture(t, withReuseFor(0))
	f.b.Identity = nil
	ch := f.ask(t, f.alice, "core-sw01")
	sig := f.signWith(t, f.alice.touchKey, ch, f.alice.conn.exporter(t))
	if c, _ := f.postTouchAs(t, f.alice.conn, f.alice.agent, ch, sig, f.alice.atts); c != 200 {
		t.Fatalf("the touch: status %d, want 200", c)
	}
	if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Verdict != "permit" {
		t.Fatalf("the mint after the touch: %s %s, want permit", it.Verdict, it.Reason)
	}
}
