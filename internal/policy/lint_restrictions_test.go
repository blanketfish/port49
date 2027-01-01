package policy

import (
	"strings"
	"testing"
)

func lintKinds(t *testing.T, body string) map[string]string {
	t.Helper()
	p, err := loadText(t, body, DirectoryOn)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range p.Lint(now) {
		out[f.Kind] += f.Message + "\n"
	}
	return out
}

// A group subject that takes something away and names its group by its name
// is a warning that says what to write; a full DN, or a subject that only
// gives, is none.
func TestLintWarnsOfARestrictionNamedByAGroupName(t *testing.T) {
	got := lintKinds(t, droppedYAML)["group_name_restriction"]
	if !strings.Contains(got, `subject "contractors"`) || !strings.Contains(got, "full DN") ||
		strings.Contains(got, `subject "ops"`) {
		t.Errorf("%q", got)
	}
	if !strings.Contains(got, "still applies") {
		t.Errorf("a subject that only takes away: %q", got)
	}
	mixed := strings.Replace(droppedYAML, "roles: [no_reload]", "roles: [read_and_deny]", 1)
	if got := lintKinds(t, mixed)["group_name_restriction"]; !strings.Contains(got, "people lose what it gives") ||
		strings.Contains(got, "still applies") {
		t.Errorf("a subject that gives and takes away: %q", got)
	}
	byDN := strings.Replace(droppedYAML, "group: contractors", `group: "cn=contractors,ou=groups,dc=corp"`, 1)
	if got := lintKinds(t, byDN)["group_name_restriction"]; got != "" {
		t.Errorf("a DN is a finding: %q", got)
	}
}

// attached is a policy whose scope dc1_only is written with decl and attaches role.
func attached(decl, role string) string {
	return `
scopes:
  - {name: all_devices, match: {}}
  - {name: dc1_only, match: {site: dc1}` + decl + `, attached_roles: {humans: [` + role + `]}}
roles:
  - {name: ro, privilege: readonly, permit: ["show **"]}
  - {name: short, max_session_age: 1h}
  - {name: mfa, per_login_mfa: {accept: [hardware_key_touch]}}
subjects:
  - {name: ops, principal: ["user:alice@example.com"], token_ttl: 60s}
grants:
  - {subject: ops, scope: all_devices, roles: [ro]}
`
}

// A role that asks for a second factor or shortens sessions, attached to a
// scope chosen by an attribute that is left out where the attribute is
// missing, is a warning and never a refusal.
func TestLintWarnsOfAnAttachedRestrictionAnAttributeLifts(t *testing.T) {
	for _, role := range []string{"short", "mfa"} {
		for _, decl := range []string{"", ", on_missing: exclude"} {
			m := lintKinds(t, attached(decl, role))["attached_restriction_on_missing_exclude"]
			if !strings.Contains(m, `role "`+role+`"`) || !strings.Contains(m, "on_missing: include") {
				t.Errorf("%s%s: %q", role, decl, m)
			}
		}
	}
	if m := lintKinds(t, attached(", on_missing: include", "short"))["attached_restriction_on_missing_exclude"]; m != "" {
		t.Errorf("include: %q", m)
	}
	// No warning where nothing lifts: the only grant is on the scope itself, or the scope
	// matches on the platform alone.
	onScope := strings.Replace(attached("", "short"), "{subject: ops, scope: all_devices,", "{subject: ops, scope: dc1_only,", 1)
	if m := lintKinds(t, onScope)["attached_restriction_on_missing_exclude"]; m != "" {
		t.Errorf("the grant is on the scope: %q", m)
	}
	platform := strings.Replace(attached("", "short"), "match: {site: dc1}", "match: {platform: arista_eos}", 1)
	if m := lintKinds(t, platform)["attached_restriction_on_missing_exclude"]; m != "" {
		t.Errorf("platform alone: %q", m)
	}
	pinned := strings.Replace(attached("", "short"), "match: {site: dc1}", "match: {name: leaf-01}", 1)
	if m := lintKinds(t, pinned)["attached_restriction_on_missing_exclude"]; m != "" {
		t.Errorf("a name pin: %q", m)
	}
}
