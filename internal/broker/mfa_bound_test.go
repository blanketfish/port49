package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
func sealedMFA(f *mfaFixture) (*challengeTap, *prometheus.CounterVec) {
	failures := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "t"}, []string{"record"})
	k := crypt.NewKey("v1", [32]byte([]byte("broker-test-context-key-32-bytes")))
	tap := &challengeTap{Store: crypt.Wrap(f.st, crypt.Keys{Current: k}, failures)}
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
	f := newMFAFixture(t)
	tap, failures := sealedMFA(f)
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
	if err := f.st.PutMFAProof(context.Background(), forged, time.Hour); err != nil {
		t.Fatal(err)
	}
	if it := f.mint(t, f.alice, "core-sw01", "").Results[0]; it.Reason != "per_login_mfa_required" {
		t.Fatalf("a made-up proof covered a mint: %+v", it)
	}
	if n := testutil.ToFloat64(failures.WithLabelValues("mfa proof")); n < 1 {
		t.Fatalf("the unopenable proof was not counted (%v)", n)
	}
}

// A proved challenge a store writer made up covers no mint.
func TestAForgedProvedChallengeCoversNothing(t *testing.T) {
	f := newMFAFixture(t)
	tap, failures := sealedMFA(f)
	ch, raw, bind := f.mustAsk(t, f.alice, tap)
	body, _ := json.Marshal(provedRecord{Method: string(policy.HardwareKeyTouch), At: f.b.Now()})
	if ok, err := f.st.PutOnce(context.Background(), provedKey(raw, alicePrincipal, bind.Fingerprint, bind.AgentSHA256),
		body, mfaChallengeTTL); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if it := f.mint(t, f.alice, "core-sw01", ch).Results[0]; it.Reason != "per_login_mfa_required" {
		t.Fatalf("a made-up proved challenge covered a mint: %+v", it)
	}
	if n := testutil.ToFloat64(failures.WithLabelValues("proved challenge")); n != 1 {
		t.Fatalf("the unopenable record was counted %v times", n)
	}
}

// A real proved challenge, saved and written back after it was used, covers
// a mint again only while the challenge it belongs to could still live.
func TestAPutBackProvedChallengeLapsesWithTheChallenge(t *testing.T) {
	f := newMFAFixture(t, withReuseFor(0))
	tap, _ := sealedMFA(f)
	ch, raw, bind := f.mustAsk(t, f.alice, tap)
	if code := f.proveTouch(t, f.alice, ch); code != 200 {
		t.Fatalf("POST /v1/mfa = %d", code)
	}
	ctx := context.Background()
	key := provedKey(raw, alicePrincipal, bind.Fingerprint, bind.AgentSHA256)
	saved, err := f.st.TakeOnce(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	putBack := func() {
		if ok, err := f.st.PutOnce(ctx, key, saved, time.Hour); !ok || err != nil {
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
}
