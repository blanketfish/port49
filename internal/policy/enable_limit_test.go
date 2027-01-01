package policy

import (
	"slices"
	"testing"
)

// EnableWithoutLimit names, per subject, one device where enable is on and no
// grant that reaches it sets a max_privilege: the same result the session
// line of `policy test` prints as `max_privilege none`, on a platform that has
// enable, for a grant that has not expired.
func TestEnableWithoutLimitNamesTheDeviceWithNoCeiling(t *testing.T) {
	p, err := parseSet([]byte(`
scopes:
  - {name: all_devices, match: {}}
  - {name: junos_only, match: {site: edge}, on_missing: exclude}
roles: [{name: r, privilege: readonly, permit: [show **]}, {name: r2, permit: [ping **]}]
subjects:
  - {name: auto_open, principal: "user:a@example.com", username: a, token_ttl: 60s, enable: auto}
  - {name: auto_capped, principal: "user:b@example.com", username: b, token_ttl: 60s, enable: auto}
  - {name: token_open, principal: "user:c@example.com", username: c, token_ttl: 60s, enable: token}
  - {name: off_open, principal: "user:d@example.com", username: d, token_ttl: 60s, enable: none}
  - {name: default_open, principal: "user:e@example.com", username: e, token_ttl: 60s}
  - {name: half_capped, principal: "user:f@example.com", username: f, token_ttl: 60s, enable: auto}
  - {name: junos_user, principal: "user:g@example.com", username: g, token_ttl: 60s, enable: auto}
  - {name: lapsed, principal: "user:h@example.com", username: h, token_ttl: 60s, enable: auto}
grants:
  - {subject: auto_open, scope: all_devices, roles: [r]}
  - {subject: auto_capped, scope: all_devices, roles: [r], max_privilege: readonly}
  - {subject: token_open, scope: all_devices, roles: [r]}
  - {subject: off_open, scope: all_devices, roles: [r]}
  - {subject: default_open, scope: all_devices, roles: [r]}
  - {subject: half_capped, scope: all_devices, roles: [r], max_privilege: readonly}
  - {subject: half_capped, scope: all_devices, roles: [r2]}
  - {subject: junos_user, scope: junos_only, roles: [r]}
  - {subject: lapsed, scope: all_devices, roles: [r], expires: 2026-01-01}
`), env())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, g := range p.EnableWithoutLimit(noon) {
		got = append(got, g.Subject+":"+g.Enable+":"+g.Device)
	}
	if want := []string{"auto_open:auto:leaf-01", "token_open:token:leaf-01"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
