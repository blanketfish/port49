package policy

import (
	"testing"
	"time"
)

func TestGrantScopesAreTheScopesALiveGrantUses(t *testing.T) {
	p := mustParse(t, `
scopes:
  - {name: dc1, match: {site: dc1}}
  - {name: old, match: {site: campus}}
  - {name: attach_only, match: {}, attached_roles: {humans: [r]}}
roles: [{name: r, privilege: readonly, permit: [show **]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants:
  - {subject: s, scope: dc1, roles: [r]}
  - {subject: s, scope: old, roles: [r], expires: "2026-01-01T00:00:00Z"}
`)
	got := p.GrantScopes(noon)
	if !got["dc1"] || got["old"] || got["attach_only"] || len(got) != 1 {
		t.Fatalf("%v", got)
	}
	if before := p.GrantScopes(time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)); !before["old"] {
		t.Fatalf("a grant before its expiry: %v", before)
	}
}
