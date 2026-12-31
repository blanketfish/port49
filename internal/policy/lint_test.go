package policy

import (
	"slices"
	"strings"
	"testing"
)

// A policy test on a quarantined device is a deny, device_quarantined: the
// mint refuses it and the daemon closes the connection (spec §10). The other
// devices answer as ever.
func TestATestOnAQuarantinedDeviceIsADeny(t *testing.T) {
	p := mustParse(t, unmappedLevel+`
scopes: [{name: all_devices, match: {}}]
roles: [{name: op, privilege: unmapped, permit: [show **]}]
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [op]}]
tests:
  - {subject: s, device: leaf-01, command: "show version", expect: deny, reason: device_quarantined}
  - {subject: s, device: srx-fw-04, command: "show version", expect: permit}
`)
	results := p.RunTests(noon)
	if len(results) != 2 {
		t.Fatalf("%d results, want 2", len(results))
	}
	for _, r := range results {
		if !r.Pass {
			t.Errorf("%s on %s: permit=%v %s %v", r.Test.Subject, r.Test.Device, r.Permit, r.Reason, r.Err)
		}
	}
}

// Every kind of finding, once: what CI reports about a policy that loads
// (spec §5.5, §6, §12; §14, "Attached roles").
func TestLintReportsWhatAReviewerMustSee(t *testing.T) {
	p := mustParse(t, `
scopes:
  - {name: all_devices, match: {}}
  - {name: baseline, match: {}, attached_roles: {humans: [look], workloads: [deny_only]}, on_missing: include}
roles:
  - {name: look, permit: [show version]}
  - {name: deny_only, deny: [reload **]}
  - {name: ro, privilege: readonly, permit: [show **], attributes: {arista_eos: ["priv-lvl*2"], all: ["idletime=30"]}}
subjects:
  - {name: s, principal: "user:s@example.com", username: s, token_ttl: 60s, api: [revoke_others]}
  - {name: gone, principal: "user:gone@example.com", username: gone, token_ttl: 60s}
grants:
  - {subject: s, scope: all_devices, roles: [ro]}
`)
	got := map[string][]string{}
	for _, f := range p.Lint(noon) {
		got[f.Kind] = append(got[f.Kind], f.Message)
	}
	for kind, want := range map[string]string{
		FindingAttachedPermit:     `scope "baseline" attaches role "look"`,
		FindingGrantlessSubject:   `subject "gone" has no grant`,
		FindingAPIRights:          `subject "s" holds api: [revoke_others]`,
		FindingMandatoryAttribute: `role "ro" sends idletime=30 mandatory`,
		FindingAttributeShadowed:  `priv-lvl*2 (role ro) shadows priv-lvl=1 (platform arista_eos, level readonly)`,
	} {
		if len(got[kind]) != 1 || !strings.Contains(got[kind][0], want) {
			t.Errorf("%s: %q, want one finding containing %q", kind, got[kind], want)
		}
	}
	// A subject that holds api: and no grant is not told to go.
	api := mustParse(t, `
roles:
  - {name: ro, privilege: readonly, permit: [show **]}
subjects:
  - {name: bot, principal: "user:bot@example.com", username: bot, token_ttl: 60s, api: [revoke_others]}
  - {name: gone, principal: "user:gone@example.com", username: gone, token_ttl: 60s}
`)
	msgs := map[string]string{}
	for _, f := range api.Lint(noon) {
		if f.Kind == FindingGrantlessSubject {
			msgs[strings.SplitN(f.Message, " has", 2)[0]] = f.Message
		}
	}
	if m := msgs[`subject "bot"`]; strings.Contains(m, "remove the block") || !strings.Contains(m, "API-only") {
		t.Errorf("api-only subject: %q", m)
	}
	if m := msgs[`subject "gone"`]; !strings.Contains(m, "remove the block") {
		t.Errorf("plain grantless subject: %q", m)
	}
	if _, ok := got[FindingGroupSubject]; ok {
		t.Error("no group subject here")
	}
	// A deny-only attached role is routine and is not reported.
	for _, m := range got[FindingAttachedPermit] {
		if strings.Contains(m, "deny_only") {
			t.Errorf("a deny-only attached role was reported: %s", m)
		}
	}
}

// Lint reads the compositions reachable from now, as the shadowed-deny
// report does: a grant that has already lapsed shadows nothing, and one that
// is live, or lapses later, does.
func TestLintReadsOnlyLiveGrants(t *testing.T) {
	const body = `
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: ro, privilege: readonly, permit: [show **]}
  - {name: ir, permit: [show version]}
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants:
  - {subject: s, scope: all_devices, roles: [ro]}
  - {subject: s, scope: all_devices, roles: [ir], attributes: {arista_eos: ["priv-lvl*0"]}, expires: EXPIRES}
`
	shadowed := func(expires string) int {
		n := 0
		for _, f := range mustParse(t, strings.Replace(body, "EXPIRES", expires, 1)).Lint(noon) {
			if f.Kind == FindingAttributeShadowed {
				n++
			}
		}
		return n
	}
	if n := shadowed("2026-01-01"); n != 0 {
		t.Errorf("a lapsed grant shadows %d", n)
	}
	if n := shadowed("2027-01-01"); n == 0 {
		t.Error("a live grant shadows nothing")
	}
}

// A policy with no tests loads and is reported, no_tests: nothing in it can
// acknowledge a shadow or an expansion (owner's ruling 2026-09-24; spec §12).
func TestLintReportsAPolicyWithNoTests(t *testing.T) {
	has := func(p *Policy) bool {
		for _, f := range p.Lint(noon) {
			if f.Kind == FindingNoTests {
				return true
			}
		}
		return false
	}
	bare := scopeOK + roleOK + subjOK + grantOK
	if !has(mustParse(t, bare)) {
		t.Fatal("a policy with no tests is reported")
	}
	if has(mustParse(t, bare+"tests:\n  - {subject: s, device: leaf-01, privilege: admin}\n")) {
		t.Fatal("a policy with a test is not")
	}
}

// A ceiling that numbers the same as a higher level on a platform in the
// inventory does not limit device privilege there, and is reported (review
// I2; spec §7).
func TestLintReportsACeilingThatDoesNotLimitDevicePrivilege(t *testing.T) {
	p := mustParseOlder(t, `
scopes: [{name: all_devices, match: {}}]
roles: [{name: ro, privilege: readonly, permit: [show **]}]
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [ro], max_privilege: operator}]`)
	var got []string
	for _, f := range p.Lint(noon) {
		if f.Kind == FindingMaxPrivilegeIndistinct {
			got = append(got, f.Message)
		}
	}
	want := []string{
		"max_privilege: operator does not limit device privilege on arista_eos: it numbers 15, as admin does; port49's command rules are the only fence",
		"max_privilege: operator does not limit device privilege on cisco_nxos: it numbers 15, as admin does; port49's command rules are the only fence",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %q", got)
	}
	if slices.ContainsFunc(mustParseOlder(t, scopeOK+roleOK+subjOK+grantOK).Lint(noon), func(f Finding) bool {
		return f.Kind == FindingMaxPrivilegeIndistinct
	}) {
		t.Fatal("no ceiling, nothing to report")
	}
}

// A rule written with a value redaction hides — a deny on a known-bad SNMP
// community, say — is legitimate and loads, but the value will read
// «redacted» wherever the rule is echoed, and the operator is told so
// without the report itself printing it (spec §5.8).
func TestARuleSecretLiteralIsReportedRedacted(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: no_public, deny: ["snmp-server community public **"]}
  - {name: admin, permit: ["username * secret **", "show **"]}
  - {name: piped, permit: ["show **"], pipe: {permit: ["include key Pipe5ecret"]}}
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [admin, no_public, piped]}]
`)
	var got []string
	for _, f := range p.Lint(noon) {
		if f.Kind == FindingRuleSecretLiteral {
			got = append(got, f.Message)
		}
	}
	if len(got) != 2 || !strings.Contains(got[0], `role "no_public": deny "snmp-server community «redacted» **"`) ||
		strings.Contains(got[0], "public ") || !strings.Contains(got[1], `role "piped": pipe permit "include key «redacted»"`) {
		t.Fatalf("%q", got)
	}
	if !slices.ContainsFunc(p.RuleSecretLiterals(), func(f Finding) bool { return f.Message == got[0] }) {
		t.Fatal("port49d says what policy test says")
	}
}

// A device_config line a `platforms:` block writes with a value redaction
// hides is reported, and named redacted (spec §5.8): the value is in the
// policy file, and `platform show` and `devices check-config` print it
// «redacted». A line a set ships never trips it, though abbreviation matching
// reads NX-OS's `aaa authentication login` as `authentication-key`.
func TestADeviceConfigSecretLiteralIsReportedRedacted(t *testing.T) {
	p := mustParse(t, "platforms:\n  arista_eos:\n    device_config: [\"aaa authorization exec default group port49 local\", "+
		"\"snmp-server community Hunter2 ro\"]\n"+
		"  cisco_nxos:\n    device_config: [\"aaa authentication login default group port49 local\"]\n"+good)
	var got []string
	for _, f := range p.Lint(noon) {
		if f.Kind == FindingDeviceConfigSecretLiteral {
			got = append(got, f.Message)
		}
	}
	if len(got) != 1 || !strings.Contains(got[0], `platforms.arista_eos.device_config[1] "snmp-server community «redacted» «redacted»"`) ||
		strings.Contains(got[0], "Hunter2") {
		t.Fatalf("%q", got)
	}
	for _, f := range mustParse(t, good).Lint(noon) {
		if f.Kind == FindingDeviceConfigSecretLiteral {
			t.Errorf("a set's line: %s", f.Message)
		}
	}
}

// A block's config check whose match carries a value redaction hides is
// reported as a device_config line is, named by its key; its says is prose,
// redacted where printed and never reported, and a check a set ships never is
// (spec §5.8).
func TestAConfigCheckSecretLiteralIsReportedRedacted(t *testing.T) {
	p := mustParse(t, "platforms:\n  arista_eos:\n    config_checks:\n"+
		"      - {match: '^snmp-server community Hunter2', says: 'falls back to a local secret: x'}\n"+
		"      - {match: '^aaa authentication enable default\\s+(?:.*\\s)?(?:enable|line|local|local-case|none)(?:\\s|$)', says: \"enable falls back to a local "+
		"secret: a session that reaches enable through it holds the port49 context's level unchecked (spec §5.6)\"}\n"+
		"      - {match: '^logging host', says: 'the secret word in prose'}\n"+
		// A regex's escapes are not words: none of these carries a secret
		// (task 15 re-review 2, R1).
		"      - {match: '^aaa authorization exec default\\s+group \\S+ none$', says: x}\n"+
		"      - {match: '^aaa authorization commands \\S+ default .*\\b(none|if-authenticated)\\s*$', says: x}\n"+
		"      - {match: '^aaa authentication enable default\\s+(?:.*\\s)?(?:enable|line|local|local-case|none)(?:\\s|$)', says: x}\n"+
		"      - {match: 'authentication-order .*\\bpassword\\b', says: x}\n"+
		"      - {match: '^username\\s+\\S+\\s+privilege\\s+\\d+$', says: x}\n"+good)
	var got []string
	for _, f := range p.Lint(noon) {
		if f.Kind == FindingDeviceConfigSecretLiteral {
			got = append(got, f.Message)
		}
	}
	if len(got) != 1 || !strings.Contains(got[0], `platforms.arista_eos.config_checks[0].match "^snmp-server community «redacted»"`) ||
		strings.Contains(got[0], "Hunter2") {
		t.Fatalf("%q", got)
	}
}

// A group subject's finding names its key and the config it mints under
// (decision 41 ruling 5; pre-flight I-5): group: through broker.directory,
// workload_group: through a workload verifier's directory mapping. Neither
// says "plan 7".
func TestLintSaysWhenAGroupSubjectMints(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles: [{name: ro, privilege: readonly, permit: [show **]}]
subjects:
  - {name: people, group: netops, token_ttl: 60s}
  - {name: hosts, workload_group: backup-hosts, token_ttl: 60s}
grants:
  - {subject: people, scope: all_devices, roles: [ro]}
  - {subject: hosts, scope: all_devices, roles: [ro]}
`)
	var got []string
	for _, f := range p.Lint(noon) {
		if f.Kind == FindingGroupSubject {
			got = append(got, f.Message)
		}
	}
	slices.Sort(got)
	want := []string{
		`subject "hosts" is a workload_group: subject: it mints only with broker.identity.workloads[].directory ` +
			`configured (a workload certificate's directory mapping), through which the broker matches a workload ` +
			`to the group; explain and policy tests evaluate it by name`,
		`subject "people" is a group: subject: it mints only with broker.directory configured, through which ` +
			`the broker matches a person to the group; explain and policy tests evaluate it by name`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}
