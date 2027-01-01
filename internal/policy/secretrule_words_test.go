package policy

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
)

// A word the log table gained after v0.1.0 never makes a Junos rule a secret:
// the rule is sent as it was, `policy test` and `policy diff` are as they were
// (spec §8). Only the log hides the value.
func TestANewLogWordLeavesAJunosRuleAlone(t *testing.T) {
	for _, rule := range []string{
		"set snmp trap-group * targets *",
		"set interfaces * unit * ppp-options chap local-name *",
		"set interfaces * unit * ppp-options pap local-password *",
		"set interfaces * unit * ppp-options chap default-chap-secret *",
		"set snmp v3 snmp-community * community-name *",
		"set snmp v3 usm local-engine user * privacy-aes128 privacy-key *",
		"set security macsec connectivity-association * cak *",
		"set community * authorization read-only",
		"edit community *",
		"crypto pki export * pem terminal *",
	} {
		p := secretRulePolicy(t, `"show **", "`+rule+`"`, "")
		for _, f := range p.Projections(noon) {
			if strings.Contains(f.Message, "secret_rule") {
				t.Errorf("%s: %s", rule, f.Message)
			}
		}
		if n := ProjectionRefusals(p.Projections(noon)); n != 0 {
			t.Errorf("%s: %d refusals", rule, n)
		}
		res, err := p.ResolveSubject("s", admission.Device{Name: "mx1", Platform: "juniper_junos"}, noon)
		if err != nil {
			t.Fatal(err)
		}
		if res.Projection.FailClosed != "" {
			t.Errorf("%s: the reply is withheld: %v", rule, res.Projection.FailClosed)
		}
	}
}

// The lint that names a rule holding a hidden value reads the v0.1.0 list too:
// a trap group's name is a log-only secret, not a finding.
func TestALogOnlyValueInARuleIsNoFinding(t *testing.T) {
	p := secretRulePolicy(t, `"show **", "set snmp trap-group g1 targets 10.0.0.1", "set interfaces ge-0/0/0 unit 0 ppp-options chap default-chap-secret x"`, "")
	if found := p.RuleSecretLiterals(); len(found) != 0 {
		t.Errorf("%d findings: %v", len(found), found)
	}
}

// Two rules of one role that differ only in a value the log hides print alike,
// so the message for each adds its place in the role.
func TestTwoUnsentAllowsThatPrintAlikeSayWhereTheyStand(t *testing.T) {
	p := secretRulePolicy(t, `"show **", "set snmp trap-group red targets 10.0.0.1", "set snmp trap-group blue targets 10.0.0.1"`, "")
	var got []string
	for _, f := range p.Projections(noon) {
		if f.Kind == FindingProjectionArgumentAllow {
			got = append(got, f.Message)
		}
	}
	joined := strings.Join(got, "\n")
	if len(got) != 2 || !strings.Contains(joined, `(role "r", permit 2)`) || !strings.Contains(joined, `(role "r", permit 3)`) ||
		strings.Contains(joined, "red") && strings.Contains(joined, "trap-group red") {
		t.Errorf("got %d:\n%s", len(got), joined)
	}
}

func siteRedactPolicy(t *testing.T, redact string) *Policy {
	t.Helper()
	p, err := parseSet([]byte(`
platform_set: 1.4.0
platforms:
  srx_variant: {based_on: juniper_junos, redact: [`+redact+`]}
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: readonly, permit: ["show **", "set snmp trap-group g1 targets *"]}]
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
`), Env{Devices: []admission.Device{{Name: "mx1", Platform: "srx_variant", Addresses: []netip.Addr{netip.MustParseAddr("10.0.5.50")}}}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A site's own `*` word decided nothing in v0.1.0, so a Junos rule that holds
// such a word is still sent; a plain site word decides, as it always did.
func TestASitesEndingWordDoesNotWithholdARule(t *testing.T) {
	for redact, withheld := range map[string]bool{
		`{match: ["**"], after: "*trap-group"}`: false,
		`{match: ["**"], after: "*"}`:           false,
		`{match: ["**"], after: "a*"}`:          false,
		`{match: ["**"], after: "trap-group"}`:  true,
	} {
		p := siteRedactPolicy(t, redact)
		got := ProjectionRefusals(p.Projections(noon)) > 0
		if got != withheld {
			t.Errorf("%s: withheld %v, want %v", redact, got, withheld)
		}
	}
}

// A site's `*` word that loads and hides nothing is said once, at start and in
// check-config, by its place in the file.
func TestASitesOddStarIsSaidOnce(t *testing.T) {
	p := siteRedactPolicy(t, `{match: ["**"], after: "*"}, {match: ["**"], after: "*-group"}, {match: ["**"], after: "a*"}`)
	var got []string
	for _, n := range p.Notices() {
		if strings.Contains(n, "hides nothing") {
			got = append(got, n)
		}
	}
	if len(got) != 2 || !strings.Contains(got[0], "platforms.srx_variant.redact[0]") || !strings.Contains(got[1], "platforms.srx_variant.redact[2]") {
		t.Errorf("got %q", got)
	}
}
