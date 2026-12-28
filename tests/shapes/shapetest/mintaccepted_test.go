package shapetest

import "testing"

func TestAMintAnswerIsAcceptedOnlyWithALoginOrAtTheLimit(t *testing.T) {
	for _, c := range []struct {
		a    MintAnswer
		want bool
	}{
		{MintAnswer{Status: 200, Login: true}, true},
		{MintAnswer{Status: 200, Verdict: "deny", Reason: "candidate_cap_reached"}, true},
		{MintAnswer{Status: 200, Verdict: "deny", Reason: "trust_domain_unresolved"}, false},
		{MintAnswer{Status: 200, Verdict: "deny", Reason: "no_grants_matched"}, false},
		{MintAnswer{Status: 200}, false},
		{MintAnswer{Status: 401, Error: "trust_domain_unresolved"}, false},
		{MintAnswer{}, false},
	} {
		if got := c.a.Accepted(); got != c.want {
			t.Errorf("%+v: accepted %t, want %t", c.a, got, c.want)
		}
	}
}
