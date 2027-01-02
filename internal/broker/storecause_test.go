package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/oidc/oidctest"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/token"
)

// causeStore fails the named store methods from their nth call on, as the guard would: with an error that carries the
// outcome it counted, and whose text holds a sentinel and an address nobody may read in the log.
type causeStore struct {
	store.Store
	mu       sync.Mutex
	failFrom map[string]int // method -> the call number it starts failing at (1 is the first)
	calls    map[string]int
	err      error
}

func (s *causeStore) down(method string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[method]++
	if n := s.failFrom[method]; n > 0 && s.calls[method] >= n {
		return s.err
	}
	return nil
}

func (s *causeStore) count(method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[method]
}

func (s *causeStore) ReserveIdempotency(ctx context.Context, p, k string, r store.Idempotency) (store.Idempotency, bool, error) {
	if err := s.down("ReserveIdempotency"); err != nil {
		return store.Idempotency{}, false, err
	}
	return s.Store.ReserveIdempotency(ctx, p, k, r)
}

func (s *causeStore) CompleteIdempotency(ctx context.Context, p, k, expect string, r store.Idempotency) error {
	if r.Pending {
		if err := s.down("CompleteIdempotency"); err != nil {
			return err
		}
	}
	return s.Store.CompleteIdempotency(ctx, p, k, expect, r)
}

func (s *causeStore) Candidates(ctx context.Context, k store.TokenKey) ([]store.Token, error) {
	if err := s.down("Candidates"); err != nil {
		return nil, err
	}
	return s.Store.Candidates(ctx, k)
}

func (s *causeStore) PutToken(ctx context.Context, k store.TokenKey, t store.Token) (int, error) {
	if err := s.down("PutToken"); err != nil {
		return 0, err
	}
	return s.Store.PutToken(ctx, k, t)
}

func (s *causeStore) PutBlob(ctx context.Context, h string, b []byte, ttl time.Duration) error {
	if err := s.down("PutBlob"); err != nil {
		return err
	}
	return s.Store.PutBlob(ctx, h, b, ttl)
}

func (s *causeStore) SupersededAt(ctx context.Context, k store.TokenKey) (time.Time, error) {
	if err := s.down("SupersededAt"); err != nil {
		return time.Time{}, err
	}
	return s.Store.SupersededAt(ctx, k)
}

func (s *causeStore) GetRevocation(ctx context.Context, kind, key string) (store.Revocation, error) {
	if err := s.down("GetRevocation"); err != nil {
		return store.Revocation{}, err
	}
	return s.Store.GetRevocation(ctx, kind, key)
}

func (s *causeStore) GetLogout(ctx context.Context, key string) (store.Logout, error) {
	if err := s.down("GetLogout"); err != nil {
		return store.Logout{}, err
	}
	return s.Store.GetLogout(ctx, key)
}

func (s *causeStore) PutOIDCOwner(ctx context.Context, key, principal string, ttl time.Duration) error {
	if err := s.down("PutOIDCOwner"); err != nil {
		return err
	}
	return s.Store.PutOIDCOwner(ctx, key, principal, ttl)
}

func (s *causeStore) PutOnce(ctx context.Context, key string, v []byte, ttl time.Duration) (bool, error) {
	if err := s.down("PutOnce"); err != nil {
		return false, err
	}
	return s.Store.PutOnce(ctx, key, v, ttl)
}

func (s *causeStore) GetMFAProof(ctx context.Context, key string) (store.MFAProof, error) {
	if err := s.down("GetMFAProof"); err != nil {
		return store.MFAProof{}, err
	}
	return s.Store.GetMFAProof(ctx, key)
}

// newCauseStore is a causeStore over inner whose failures say outcome and carry a sentinel made now, which is returned.
func newCauseStore(inner store.Store, outcome string, from map[string]int) (*causeStore, string) {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	sentinel := "SENTINEL" + hex.EncodeToString(b)
	raw := errors.New("etcd 10.9.8.7:2379 key /port49/tokens/" + sentinel + ": " + outcome)
	return &causeStore{Store: inner, failFrom: from, err: &store.CallFailure{Outcome: outcome, Err: raw}}, sentinel
}

func useStore(f *fixture, s store.Store) {
	f.b.Store = s
	f.b.Minter = token.NewMinter(s, f.b.Log, rand.Reader, token.TagKey([]byte("k")), f.b.Now, 8)
}

// refusedRecords are the log's records refused store_unavailable, as the log has them.
func refusedRecords(t testing.TB, f *fixture) (recs []map[string]any, raw []string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(f.log.String()), "\n") {
		var m map[string]any
		if line == "" || json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if m["reason"] == string(decision.StoreUnavailable) {
			recs = append(recs, m)
			raw = append(raw, line)
		}
	}
	return recs, raw
}

type causeCase struct {
	call   string // the store_call the mint's record must carry
	method string // the store method that fails
	from   int    // the call of it the failure starts at; 0 is "the last one a good mint makes"
	key    string // an Idempotency-Key, for the calls that need one
	bearer bool   // the request carries an OIDC token, not a certificate
	certs  bool   // the failing call is the write of the certificate's record, not a call of the store
}

var causeCases = []causeCase{
	{call: "reserve_idempotency_key", method: "ReserveIdempotency", from: 1, key: "k1"},
	{call: "read_revocations", method: "GetRevocation", from: 1},
	{call: "confirm_no_revocation", method: "GetRevocation", from: 0},
	{call: "read_supersede_mark", method: "SupersededAt", from: 1, key: "k1"},
	{call: "write_policy_blob", method: "PutBlob", from: 1},
	{call: "hold_idempotency_key", method: "CompleteIdempotency", from: 1, key: "k1"},
	{call: "count_unused_tokens", method: "Candidates", from: 1},
	{call: "write_token", method: "PutToken", from: 1},
	{call: "record_oidc_owner", method: "PutOIDCOwner", from: 1, bearer: true},
	{call: "read_logouts", method: "GetLogout", from: 1, bearer: true},
	{call: "record_certificate", method: "PutCertRecord", from: 1, certs: true},
}

// certsDown is the certificate records failing as a guarded store fails.
type certsDown struct {
	store.CertRecords
	err error
}

func (c certsDown) PutCertRecord(context.Context, store.CertRecord) error { return c.err }

// A mint refused because a store call failed says in its record which call, and how that call ended, and nothing of
// the store's own error: the test fails each store call the mint makes in turn, with an error whose text holds a
// sentinel and an address, and reads the record that was written.
func TestAMintRefusedForAStoreCallSaysWhichCallAndHowItEnded(t *testing.T) {
	ctx := context.Background()
	for _, outcome := range []string{store.OutcomeTimeout, store.OutcomeCircuitOpen} {
		for _, tc := range causeCases {
			t.Run(outcome+"/"+tc.call, func(t *testing.T) {
				f := newFixture(t, 8)
				from := tc.from
				var iss *oidctest.Issuer
				if tc.bearer {
					iss = f.withOIDC(t)
				}
				run := func() *httptest.ResponseRecorder {
					if tc.bearer {
						return f.bearer(ctx, "POST", "/v1/tokens", mintLeaf1, f.idToken(t, iss, nil))
					}
					return f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, tc.key)
				}
				if from == 0 { // what a good mint does: count its calls with a store that never fails
					cs, _ := newCauseStore(f.st, outcome, nil)
					useStore(f, cs)
					if w := run(); w.Code != 200 {
						t.Fatalf("the good mint: %d %s", w.Code, w.Body)
					}
					from = cs.count(tc.method)
					f.log.Reset()
					f.b.Store = f.st
				}
				cs, sentinel := newCauseStore(f.st, outcome, map[string]int{tc.method: from})
				if tc.certs {
					withOCSP(t, f, "refuse", nil)
					f.b.CertRecs = certsDown{f.b.CertRecs, cs.err}
				} else {
					useStore(f, cs)
				}
				run()
				recs, raw := refusedRecords(t, f)
				var minted []map[string]any
				for _, r := range recs {
					if r["event"] == decision.EventMint {
						minted = append(minted, r)
					}
				}
				if len(minted) != 1 {
					t.Fatalf("%d mint records refused store_unavailable, want 1: %v", len(minted), minted)
				}
				if minted[0]["store_call"] != tc.call || minted[0]["store_outcome"] != outcome {
					t.Fatalf("store_call %v store_outcome %v, want %s %s", minted[0]["store_call"], minted[0]["store_outcome"], tc.call, outcome)
				}
				for _, line := range raw {
					if strings.Contains(line, sentinel) || strings.Contains(line, "10.9.8.7") || strings.Contains(line, "etcd") {
						t.Fatalf("the store's own error is in a refusal record: %s", line)
					}
				}
			})
		}
	}
}

// An outcome the store package does not name is left out, and so is an error that did not come through the guard: the
// call is still said. One rule: a missing store_outcome means port49 does not know how the call ended.
func TestAnUnknownOutcomeIsLeftOutOfTheRecord(t *testing.T) {
	odd := &store.CallFailure{Outcome: "weird\n", Err: errors.New("x")}
	if c, o := storeCause("write_token", odd); c != "write_token" || o != "" {
		t.Fatalf("got %q %q", c, o)
	}
	if c, o := storeCause("write_token", errors.New("plain")); c != "write_token" || o != "" {
		t.Fatalf("got %q %q", c, o)
	}
}

// After Mint, no step means neither field: a mint refused for a reason that is no store call (a reserved username, no
// principal) must not name a call that was never made.
func TestAMintRefusedForNoStoreCallNamesNoCall(t *testing.T) {
	if c, o := mintStoreCause(token.ErrUsernameReserved); c != "" || o != "" {
		t.Fatalf("got %q %q", c, o)
	}
	step := &token.StepError{Step: token.StepWriteToken, Err: &store.CallFailure{Outcome: store.OutcomeTimeout, Err: errors.New("x")}}
	if c, o := mintStoreCause(step); c != "write_token" || o != "timeout" {
		t.Fatalf("got %q %q", c, o)
	}
}

// The fields are a closed set: every store_call the broker writes is one the docs name.
func TestEveryStoreCallTheBrokerWritesIsNamed(t *testing.T) {
	named := map[string]bool{}
	for _, c := range decision.StoreCalls {
		named[c] = true
	}
	for _, tc := range causeCases {
		if !named[tc.call] {
			t.Errorf("%s is not in decision.StoreCalls", tc.call)
		}
	}
	for _, c := range decision.StoreCalls {
		found := false
		for _, tc := range causeCases {
			found = found || tc.call == c
		}
		if !found && c != "check_second_factor" {
			t.Errorf("%s has no case", c)
		}
	}
}

// A requirement that cannot be judged because the store failed says check_second_factor, with how the call ended.
func TestAnItemRefusedWhileItsSecondFactorIsCheckedSaysSo(t *testing.T) {
	f := newMFAFixture(t)
	cs, sentinel := newCauseStore(f.store.Store, store.OutcomeUnavailable, map[string]int{"PutOnce": 1, "GetMFAProof": 1})
	f.store.Store = cs
	if it := f.mint(t, f.alice, "core-sw01", "").Results[0]; it.Reason != string(decision.StoreUnavailable) {
		t.Fatalf("mint with the store failing = %+v", it)
	}
	rec := f.find(t, decision.EventMint, decision.VerdictDeny, string(decision.StoreUnavailable))
	if rec == nil || rec["store_call"] != decision.StoreCallCheckSecondFactor || rec["store_outcome"] != store.OutcomeUnavailable {
		t.Fatalf("record %v", rec)
	}
	if strings.Contains(f.logs.String(), sentinel) || strings.Contains(f.logs.String(), "10.9.8.7") {
		t.Fatalf("the store's own error is in the log: %s", f.logs.String())
	}
}

// The person's answer does not carry the two fields: the item and the error say what they said before.
func TestTheAnswerToTheCallerCarriesNoStoreCause(t *testing.T) {
	f := newFixture(t, 8)
	cs, _ := newCauseStore(f.st, store.OutcomeTimeout, map[string]int{"PutToken": 1})
	useStore(f, cs)
	w := f.post(context.Background(), f.state(f.alice), `{"devices":["leaf1"]}`, "")
	if strings.Contains(w.Body.String(), "store_call") || strings.Contains(w.Body.String(), "store_outcome") ||
		strings.Contains(w.Body.String(), "write_token") || !strings.Contains(w.Body.String(), "store_unavailable") {
		t.Fatalf("answer: %s", w.Body)
	}
}
