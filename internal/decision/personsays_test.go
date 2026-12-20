package decision

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/plainwords"
)

// Each refusal a person can get from `port49 token` and `port49 ssh` has one plain sentence that says what happened and what
// to do. A code the table does not hold has none, so the CLI prints the bare line it always printed.
func TestPersonSaysHoldsPlainSentencesForKnownCodes(t *testing.T) {
	if len(PersonSaysTable()) < 9 {
		t.Fatalf("the table holds %d codes, want at least the nine a person gets", len(PersonSaysTable()))
	}
	for _, e := range PersonSaysTable() {
		if !Known(e.Reason) {
			t.Errorf("%s is not in the vocabulary of spec §5.7", e.Reason)
		}
		if s, ok := PersonSays(e.Reason); !ok || s != e.Says {
			t.Errorf("%s: PersonSays = %q, %v", e.Reason, s, ok)
		}
		if !strings.HasSuffix(e.Says, ".") || strings.Contains(e.Says, string(e.Reason)) {
			t.Errorf("%s: %q should be a sentence that ends in a full stop and leaves the code to the caller", e.Reason, e.Says)
		}
		if bad := plainwords.Find(e.Says); len(bad) > 0 {
			t.Errorf("%s: %q uses words a person is not meant to read: %v", e.Reason, e.Says, bad)
		}
	}
	if s, ok := PersonSays("a_code_from_a_newer_broker"); ok || s != "" {
		t.Errorf("an unknown code has a sentence: %q", s)
	}
}

// What a sentence may not give away: whether a device exists, or which grant is missing.
func TestPersonSaysGivesNothingAwayAboutDevicesOrGrants(t *testing.T) {
	a, _ := PersonSays(NoGrantsMatched)
	if !strings.Contains(a, "no access to this device") {
		t.Errorf("no_grants_matched: %q", a)
	}
	for _, e := range PersonSaysTable() {
		for _, w := range []string{"inventory", "exist", "scope", "role", "grant"} {
			if strings.Contains(strings.ToLower(e.Says), w) {
				t.Errorf("%s: %q says %q", e.Reason, e.Says, w)
			}
		}
	}
}
