package decision

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The two fields are written under their names, and left out of a record that has neither.
func TestTheStoreCauseIsWrittenUnderItsNames(t *testing.T) {
	with, err := json.Marshal(Record{TS: time.Unix(0, 0).UTC(), Event: EventMint, Verdict: VerdictDeny, Reason: StoreUnavailable,
		StoreCall: StoreCallWriteToken, StoreOutcome: "timeout"})
	if err != nil || !strings.Contains(string(with), `"store_call":"write_token","store_outcome":"timeout"`) {
		t.Fatalf("%s %v", with, err)
	}
	without, _ := json.Marshal(Record{TS: time.Unix(0, 0).UTC(), Event: EventMint, Verdict: VerdictDeny, Reason: StoreUnavailable})
	if strings.Contains(string(without), "store_call") || strings.Contains(string(without), "store_outcome") {
		t.Fatalf("a record with no cause carries a store field: %s", without)
	}
}

// A record with the two fields reads back whole, and a reader that does not know them reads past them: a line with a key
// this version has never heard of still parses, so an older tool can read a newer log.
func TestAReaderToleratesKeysItDoesNotKnow(t *testing.T) {
	line := `{"ts":"1970-01-01T00:00:00.000Z","event":"mint","verdict":"deny","reason":"store_unavailable",` +
		`"store_call":"write_token","store_outcome":"timeout","a_key_from_the_future":{"x":1}}`
	var r Record
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatal(err)
	}
	if r.StoreCall != StoreCallWriteToken || r.StoreOutcome != "timeout" {
		t.Fatalf("%+v", r)
	}
}

// Every store call named is in the set once, and is a snake_case word.
func TestTheStoreCallsAreAClosedSet(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range StoreCalls {
		if seen[c] || c != strings.ToLower(c) || strings.ContainsAny(c, " -") {
			t.Errorf("%q repeated or not snake_case", c)
		}
		seen[c] = true
	}
	if len(StoreCalls) != 11 {
		t.Errorf("%d store calls", len(StoreCalls))
	}
}
