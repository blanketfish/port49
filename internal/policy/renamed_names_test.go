package policy

import (
	"strings"
	"testing"
)

const renamedBase = `
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: readonly, permit: [show **]}]
subjects:
  - {name: ops, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s, api: [undo_revocations, forget_principal]}
grants: [{subject: ops, scope: all_devices, roles: [r]}]
tests:
  - {principal: "user:alice@example.com", device: leaf-01, privilege: readonly}
`

// The new names load.
func TestTheNewPolicyNamesLoad(t *testing.T) {
	if _, err := parseSet([]byte(renamedBase), Env{Now: noon}); err != nil {
		// leaf-01 is not in the set here; only the names matter, so a missing device is not what this test is about
		if !strings.Contains(err.Error(), "leaf-01") {
			t.Fatalf("the new names did not load: %v", err)
		}
	}
}

// An old name is refused with the new one, and with its line.
func TestAnOldPolicyNameSaysTheNewOne(t *testing.T) {
	for _, c := range []struct{ old, new, want string }{
		{"principal: [", "identity: [", "line 5: `identity` is now called `principal`"},
		{"privilege: readonly}\n", "level: readonly}\n", "`level` is now called `privilege`"},
		{"undo_revocations", "lift_revocations", "`lift_revocations` is now called `undo_revocations`"},
		{"forget_principal]", "forget_principals]", "`forget_principals` is now called `forget_principal`"},
	} {
		body := strings.Replace(renamedBase, c.old, c.new, 1)
		_, err := parseSet([]byte(body), Env{Now: noon})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.new, err, c.want)
		}
	}
}
