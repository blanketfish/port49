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

const renamedWorkloads = `
scopes:
  - {name: all_devices, match: {}, attached_roles: {humans: [r], workloads: [r]}}
roles:
  - {name: r, privilege: readonly, permit: [show **], per_login_mfa: {accept: [hardware_key_touch], applies_to_workloads: true}}
subjects:
  - {name: robots, workload_group: "cn=robots,dc=example,dc=com", token_ttl: 60s}
grants: [{subject: robots, scope: all_devices, roles: [r]}]
`

// The old names of a workload say the new ones, each with its line (the MFA key, which is read before the strict decode, says it without one).
func TestAnOldWorkloadNameSaysTheNewOne(t *testing.T) {
	for _, c := range []struct{ old, new, want string }{
		{"workloads: [r]}", "machines: [r]}", "`machines` is now called `workloads`"},
		{"workload_group:", "machine_group:", "`machine_group` is now called `workload_group`"},
		{"applies_to_workloads", "applies_to_machines", "`applies_to_machines` is now called `applies_to_workloads`"},
	} {
		body := strings.Replace(renamedWorkloads, c.old, c.new, 1)
		_, err := parseSet([]byte(body), Env{Now: noon})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.new, err, c.want)
		}
	}
	// The new names get no hint at all: whatever else refuses this policy, it is not a name.
	if _, err := parseSet([]byte(renamedWorkloads), Env{Now: noon}); err != nil && strings.Contains(err.Error(), "is now called") {
		t.Errorf("the new names: %v", err)
	}
}
