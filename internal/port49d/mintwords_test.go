package port49d

import (
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
)

// A mint that gave no login says why in its own words, so the next flake names its cause: the item's verdict, reason, error
// and detail. Never a login or an enable token, and never the raw answer.
func TestNoLoginWordsNameTheItemsReasonAndNeverACredential(t *testing.T) {
	const login, enable = "L0GIN-SECRET-VALUE", "3NABLE-SECRET-VALUE"
	for _, c := range []struct {
		name   string
		status int
		e      api.Error
		out    api.MintResponse
		want   []string
	}{
		{"a refusal by reason", 200, api.Error{}, api.MintResponse{Results: []api.MintItem{
			{Device: "leaf1", Verdict: "deny", Reason: "store_unavailable"}}},
			[]string{"1 result(s)", "status 200", "last request took 213 ms", "leaf1", "deny", "store_unavailable"}},
		{"a fault with detail", 200, api.Error{}, api.MintResponse{Results: []api.MintItem{
			{Device: "leaf1", Error: "broker_error", Detail: "the broker could not compile this device's policy"}}},
			[]string{"broker_error", "could not compile"}},
		{"two items, one with a login", 200, api.Error{}, api.MintResponse{Results: []api.MintItem{
			{Device: "a", Verdict: "permit", Login: login, Enable: enable},
			{Device: "b", Verdict: "deny", Reason: "no_grants_matched"}}},
			[]string{"2 result(s)", "no_grants_matched"}},
		{"no result and a top-level error", 503, api.Error{Error: "store_unavailable", Detail: "the store is down"}, api.MintResponse{},
			[]string{"0 result(s)", "status 503", "store_unavailable", "the store is down"}},
	} {
		got := noLoginWords(c.status, c.e, c.out, 213*time.Millisecond+400*time.Microsecond)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q does not say %q", c.name, got, w)
			}
		}
		for _, w := range []string{login, enable, "{", "\""} {
			if strings.Contains(got, w) {
				t.Errorf("%s: %q says %q", c.name, got, w)
			}
		}
	}
}
