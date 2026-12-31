package policy

import (
	"strings"
	"testing"
)

// adminsPolicy is a policy whose subjects are subjectLines, one per line.
func adminsPolicy(subjectLines string) string {
	return `
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: readonly, permit: [show **]}]
subjects:
` + subjectLines + `
grants: [{subject: ops, scope: all_devices, roles: [r]}]`
}

const (
	opsPerson   = `  - {name: ops, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}`
	adminPerson = `  - {name: ops, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s, api: [revoke_others]}`
	adminGroup  = `  - {name: admins, group: "CN=admins,OU=Groups,DC=example,DC=com", token_ttl: 60s, api: [revoke_others]}`
	robotAdmin  = `  - {name: robot, principal: ["spiffe://example.org/robot"], username: robot, token_ttl: 60s, api: [revoke_others]}`
	robotGroup  = `  - {name: robots, workload_group: "CN=robots,OU=Groups,DC=example,DC=com", token_ttl: 60s, api: [revoke_others]}`
	otherRights = `  - {name: ops2, principal: ["user:bob@example.com"], username: bob, token_ttl: 60s, api: [explain_others, undo_revocations, sync_inventory]}`
)

func adminFindings(t *testing.T, subjects ...string) (noAdmin, oneAdmin string) {
	t.Helper()
	for _, f := range mustParse(t, adminsPolicy(strings.Join(subjects, "\n"))).Lint(noon) {
		switch f.Kind {
		case FindingNoAdmin:
			noAdmin = f.Message
		case FindingOneAdminPerson:
			oneAdmin = f.Message
		}
	}
	return
}

// A policy where nobody can end another person's access says so, with the lines to add (spec §12; decision 86).
func TestAPolicyWithNoAdminIsReported(t *testing.T) {
	for name, subjects := range map[string][]string{
		"no api at all":                   {opsPerson},
		"other rights, not revoke_others": {opsPerson, otherRights},
		"a workload holds the right":      {opsPerson, robotAdmin},
		"a workload group holds it":       {opsPerson, robotGroup},
	} {
		t.Run(name, func(t *testing.T) {
			no, one := adminFindings(t, subjects...)
			for _, want := range []string{"nobody can end another person's access", "api: [revoke_others]", "principal:"} {
				if !strings.Contains(no, want) {
					t.Errorf("no_admin %q lacks %q", no, want)
				}
			}
			if one != "" {
				t.Errorf("one_admin_person with no admin at all: %s", one)
			}
		})
	}
}

func TestOnePersonNamedAloneIsAWarningAndAGroupIsEnough(t *testing.T) {
	no, one := adminFindings(t, adminPerson)
	if no != "" || !strings.Contains(one, "user:alice@example.com") || !strings.Contains(one, "group") {
		t.Errorf("one person: no_admin %q, one_admin_person %q", no, one)
	}
	for name, subjects := range map[string][]string{
		"a group":                     {opsPerson, adminGroup},
		"a group and a person":        {adminPerson, adminGroup},
		"two people":                  {adminPerson, strings.Replace(strings.Replace(adminPerson, "ops", "ops2", 1), "alice", "bob", 2)},
		"a person and a workload too": {adminPerson, robotAdmin, adminGroup},
	} {
		no, one := adminFindings(t, subjects...)
		if no != "" || one != "" {
			t.Errorf("%s: no_admin %q, one_admin_person %q", name, no, one)
		}
	}
	// Two named people are not "only one".
	if _, one := adminFindings(t, adminPerson, robotAdmin); one == "" {
		t.Error("a person and a workload: the workload counts for nothing, so one person is still the only admin")
	}
}

func TestTheAdminCountIsWhatTheDaemonsAsk(t *testing.T) {
	for subjects, want := range map[string]AdminState{
		opsPerson:                       NoAdmin,
		adminPerson:                     OneAdminPerson,
		adminPerson + "\n" + adminGroup: EnoughAdmins,
		opsPerson + "\n" + robotAdmin:   NoAdmin,
	} {
		if got := mustParse(t, adminsPolicy(subjects)).Admins(); got != want {
			t.Errorf("%q: %v, want %v", subjects, got, want)
		}
	}
}
