package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

const droppedYAML = `
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: network_admin, privilege: admin, permit: ["**"]}
  - {name: no_reload, deny: ["reload **"]}
  - {name: permit_only, permit: ["show **"]}
  - {name: read_and_deny, privilege: readonly, permit: ["show **"], deny: ["reload **"]}
subjects:
  - {name: ops, group: secret-group, token_ttl: 60s}
  - {name: contractors, group: contractors, token_ttl: 60s}
grants:
  - {subject: ops, scope: all_devices, roles: [network_admin]}
  - {subject: contractors, scope: all_devices, roles: [no_reload]}
`

// droppedMember is in secret-group, and in a group called contractors whose
// name the broker left out because two groups share it.
func droppedMember() Member {
	return Member{Principal: "user:alice@corp.example.com", Directory: true, Username: "alice",
		GroupNames: []string{"secret-group"}, DroppedNames: []string{"contractors"}}
}

func droppedSubjects(t *testing.T, body string, m Member) ([]string, error) {
	t.Helper()
	p, err := loadText(t, body, DirectoryOn)
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.ResolveMember(m, device(t, p, "leaf-01"), now)
	return res.Subjects, err
}

// A dropped name gives nothing, but a subject that only takes away still
// applies through it, on top of what the person's other subjects give.
func TestADroppedGroupNameKeepsASubjectThatOnlyTakesAway(t *testing.T) {
	got, err := droppedSubjects(t, droppedYAML, droppedMember())
	if err != nil || !slices.Equal(got, []string{"contractors", "ops"}) {
		t.Fatalf("subjects %v, err %v; want contractors and ops", got, err)
	}
}

// A subject that gives anything, or that lifts the level, does not apply
// through a dropped name.
func TestADroppedGroupNameGivesNothing(t *testing.T) {
	for name, body := range map[string]string{
		"a role that permits":    strings.Replace(droppedYAML, "roles: [no_reload]", "roles: [read_and_deny]", 1),
		"a permit alone":         strings.Replace(droppedYAML, "roles: [no_reload]", "roles: [permit_only]", 1),
		"a ceiling":              strings.Replace(droppedYAML, "roles: [no_reload]}", "roles: [no_reload], max_privilege: readonly}", 1),
		"an escalation":          strings.Replace(droppedYAML, "name: contractors, group: contractors,", "name: contractors, group: contractors, enable: token,", 1),
		"an api right":           strings.Replace(droppedYAML, "name: contractors, group: contractors,", "name: contractors, group: contractors, api: [explain_others],", 1),
		"the group and the lift": strings.Replace(droppedYAML, "roles: [no_reload]}", "roles: [no_reload, network_admin]}", 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := droppedSubjects(t, body, droppedMember())
			if err != nil || len(got) != 0 {
				t.Errorf("subjects %v, err %v; want ops alone", got, err)
			}
		})
	}
}

// Someone whose only group is a dropped name gets no grant: a deny that
// survives must not become a way in.
func TestADroppedGroupNameAloneLetsNoOneIn(t *testing.T) {
	m := Member{Principal: "user:mallory@corp.example.com", Directory: true, Username: "mallory",
		DroppedNames: []string{"contractors", "secret-group"}}
	if _, err := droppedSubjects(t, droppedYAML, m); !errors.Is(err, ErrNoGrants) {
		t.Errorf("err %v, want ErrNoGrants", err)
	}
}

// A name that is kept, not dropped, applies as it always did, once.
func TestAKeptGroupNameIsNotAppliedTwice(t *testing.T) {
	m := droppedMember()
	m.GroupNames, m.DroppedNames = []string{"secret-group", "contractors"}, []string{"contractors"}
	got, err := droppedSubjects(t, droppedYAML, m)
	if err != nil || !slices.Equal(got, []string{"contractors", "ops"}) {
		t.Errorf("subjects %v, err %v", got, err)
	}
}

// A restriction does not make a grant: where the person's other subjects give
// nothing on the device, a dropped name does not let them in.
func TestADroppedGroupNameGivesNoGrantWhereNoneSelectsTheDevice(t *testing.T) {
	body := strings.Replace(droppedYAML, "scope: all_devices, roles: [network_admin]",
		"scope: leaf_only, roles: [network_admin]", 1)
	body = strings.Replace(body, "scopes: [{name: all_devices, match: {}}]",
		"scopes: [{name: all_devices, match: {}}, {name: leaf_only, match: {role: leaf}}]", 1)
	p, err := loadText(t, body, DirectoryOn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ResolveMember(droppedMember(), device(t, p, "spine-01"), now); !errors.Is(err, ErrNoGrants) {
		t.Errorf("err %v, want ErrNoGrants", err)
	}
}

// A restriction that can't be combined with what the person's other subjects
// ask for, two different second factors, is left out for a dropped name: it
// never closes the device. Someone in the real group is still refused.
func TestADroppedGroupNameNeverRefusesTheDevice(t *testing.T) {
	body := strings.NewReplacer(`{name: network_admin, privilege: admin, permit: ["**"]}`,
		`{name: network_admin, privilege: admin, permit: ["**"], per_login_mfa: {accept: [idp_mfa]}}`,
		`{name: no_reload, deny: ["reload **"]}`,
		`{name: no_reload, deny: ["reload **"], per_login_mfa: {accept: [hardware_key_touch]}}`).Replace(droppedYAML)
	p, err := loadText(t, body, DirectoryOn)
	if err != nil {
		t.Fatal(err)
	}
	d := device(t, p, "leaf-01")
	if res, err := p.ResolveMember(droppedMember(), d, now); err != nil || res.Subject != "ops" || !slices.Equal(res.LeftOut, []string{"contractors"}) {
		t.Errorf("dropped name: subject %q, left out %v, err %v; want ops, contractors left out and no refusal", res.Subject, res.LeftOut, err)
	}
	both := droppedMember()
	both.GroupNames, both.DroppedNames = []string{"secret-group", "contractors"}, nil
	if _, err := p.ResolveMember(both, d, now); !errors.Is(err, ErrCompositionRefused) {
		t.Errorf("the real group: err %v, want ErrCompositionRefused", err)
	}
}
