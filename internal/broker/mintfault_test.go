package broker

import (
	"errors"
	"log"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/token"
)

// A directory member whose stored user name is one a token cannot carry (a platform's system user, here) is
// identity_unmapped on a device their grant selects: the case spec §5.7 gives for "a username that is reserved", found
// at the mint. On a device they have no grant on, and on one that does not exist, they get no_grants_matched, as always.
// Nothing here is store_unavailable, and the broker's standard error names the person, the device and the user name.
func TestAReservedStoredNameIsIdentityUnmappedNotStoreUnavailable(t *testing.T) {
	a := answerFor(corpAlice, "remote")
	a.GroupNames, a.GroupDNs = []string{"oncall-group"}, nil // oncall's grant selects arista_eos alone
	f, _ := groupFixture(t, map[string]directory.Answer{corpAlice: a}, nil)
	logs := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(prev) })

	granted := decodeMint(t, f.mintOnPinned(a, `["leaf1"]`)).Results[0]
	if granted.Verdict != "deny" || granted.Reason != string(decision.IdentityUnmapped) || granted.Error != "" {
		t.Fatalf("a device their grant selects: %+v", granted)
	}
	for _, name := range []string{"nx1", "nosuch"} {
		it := decodeMint(t, f.mintOnPinned(a, `["`+name+`"]`)).Results[0]
		if it.Reason != string(decision.NoGrantsMatched) {
			t.Errorf("%s: %+v, want no_grants_matched", name, it)
		}
	}
	for _, rec := range eventsOf(f.records(t), "mint") {
		if rec["reason"] == string(decision.StoreUnavailable) || rec["store_call"] != nil {
			t.Errorf("a refused name is not the store: %v", rec)
		}
	}
	said := logs.String()
	for _, want := range []string{corpAlice, "leaf1", `"remote"`} {
		if !strings.Contains(said, want) {
			t.Errorf("the broker's standard error does not name %s: %s", want, said)
		}
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("entropy source is gone") }

// A mint that fails for a reason that is neither the store nor the person (here, the random source) is the broker's
// fault: an item error broker_error that tells the person to tell the operator, a line on standard error with the cause,
// and no store_unavailable, so `port49 token` does not try again.
func TestAMintThatFailsInTheBrokerIsBrokerErrorNotStoreUnavailable(t *testing.T) {
	f := newFixture(t, 8)
	f.b.Minter = token.NewMinter(f.st, f.b.Log, failingReader{}, token.TagKey([]byte("k")), f.b.Now, 8)
	logs := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(prev) })
	it := decodeMint(t, f.post(t.Context(), f.state(f.alice), `{"devices":["leaf1"]}`, "")).Results[0]
	if it.Error != "broker_error" || it.Verdict == decision.VerdictDeny || it.Login != "" || !strings.Contains(it.Detail, "tell the operator") {
		t.Fatalf("%+v", it)
	}
	if !strings.Contains(logs.String(), "entropy source is gone") || !strings.Contains(logs.String(), "leaf1") {
		t.Fatalf("standard error: %s", logs.String())
	}
	for _, rec := range eventsOf(f.records(t), "mint") {
		if rec["reason"] == string(decision.StoreUnavailable) {
			t.Fatalf("a broker fault is logged as the store: %v", rec)
		}
	}
}

// A real store failure stays store_unavailable, with both fields.
func TestAStoreFailureStaysStoreUnavailableWithItsCause(t *testing.T) {
	f := newFixture(t, 8)
	cs, _ := newCauseStore(f.st, store.OutcomeTimeout, map[string]int{"PutToken": 1})
	useStore(f, cs)
	it := decodeMint(t, f.post(t.Context(), f.state(f.alice), `{"devices":["leaf1"]}`, "")).Results[0]
	if it.Reason != string(decision.StoreUnavailable) {
		t.Fatalf("%+v", it)
	}
	var found bool
	for _, rec := range eventsOf(f.records(t), "mint") {
		found = found || (rec["store_call"] == decision.StoreCallWriteToken && rec["store_outcome"] == store.OutcomeTimeout)
	}
	if !found {
		t.Fatalf("no record with both fields: %s", f.log.String())
	}
}

// What mintOne does with an error from Minter.Mint, by kind: the three names a token cannot carry are identity_unmapped,
// a step of the store is store_unavailable, and anything else is the broker's.
func TestHowAMintErrorIsClassed(t *testing.T) {
	step := &token.StepError{Step: token.StepWriteToken, Err: errors.New("x")}
	for _, tc := range []struct {
		err  error
		want mintFailureKind
	}{
		{token.ErrUsernameNotCanonical, mintFailsOnName},
		{token.ErrUsernameReserved, mintFailsOnName},
		{token.ErrNoPrincipal, mintFailsOnName},
		{step, mintFailsOnStore},
		{errors.New("random read failed"), mintFailsInBroker},
		{errors.New("token: an idempotent mint without a reservation (Minter.Reserve)"), mintFailsInBroker},
	} {
		if got := classMintFailure(tc.err); got != tc.want {
			t.Errorf("%v: %v, want %v", tc.err, got, tc.want)
		}
	}
}
