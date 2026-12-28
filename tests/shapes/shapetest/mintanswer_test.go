package shapetest

import (
	"strings"
	"testing"
)

// A failure message says which code came back, and never a login.
func TestAMintAnswerSaysItsCodeAndNeverALogin(t *testing.T) {
	for name, c := range map[string]struct {
		a    MintAnswer
		want string
	}{
		"a refusal":         {MintAnswer{Status: 200, Verdict: "deny", Reason: "no_grants_matched"}, "deny no_grants_matched"},
		"a fault":           {MintAnswer{Status: 200, Error: "store_unavailable", Detail: "try again"}, "error store_unavailable (try again)"},
		"no connection":     {MintAnswer{}, "the connection failed"},
		"an empty answer":   {MintAnswer{Status: 200}, "status 200 and no result"},
		"a login that came": {MintAnswer{Status: 200, Login: true}, "a login came"},
	} {
		if got := c.a.Why(); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
