package policy

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/plainwords"
	"github.com/blanketfish/port49/internal/platform"
)

func secretRulePolicy(t *testing.T, permits, denies string) *Policy {
	t.Helper()
	p, err := parseSet([]byte(`
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: readonly, permit: [`+permits+`], deny: [`+denies+`]}]
subjects: [{name: s, identity: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
`), Env{Devices: []admission.Device{{Name: "mx1", Platform: "juniper_junos"}}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// What the message says to do with a deny works: the shorter deny is sent, and
// the command is still denied.
func TestAShorterDenyIsTheWayOutOfASecretRule(t *testing.T) {
	p := secretRulePolicy(t, `"show **"`, `"show snmp **"`)
	if n := ProjectionRefusals(p.Projections(noon)); n != 0 {
		t.Fatalf("%d refusals", n)
	}
	e, err := p.Explain("s", "", "mx1", "show snmp community x", noon)
	if err != nil {
		t.Fatal(err)
	}
	if e.Outcome.Permit || e.Outcome.Deny == nil {
		t.Errorf("the command is permitted")
	}
}

// A rule port49 takes for one with a secret isn't sent to Junos. The message
// names the keyword of port49's own list, says what the person can still run,
// and never prints the rule (issue 205).
func TestARuleTakenForASecretIsExplained(t *testing.T) {
	const marker = "MARKER9"
	for _, c := range []struct{ name, permits, denies, want string }{
		{"a short form that is no secret", `"show **", "set cli idle-timeout 5"`, "",
			`subject "s" on juniper_junos can run only show ** there (secret_rule): port49 takes a rule of role "r" for one ` +
				`with a secret, because a word in it is "client-secret" or can be short for it. juniper_junos gets its rules in the ` +
				`login reply, and port49 logs that reply, so it doesn't send the rule. Remove the rule, or write it without the ` +
				`secret. Every other subject on those devices keeps its reply; on 1 device: mx1`},
		{"a secret", `"show **", "set system tacplus-server 192.0.2.9 secret ` + marker + `"`, "",
			`because a word in it is "secret" or can be short for it. `},
		{"a password in a URL has no keyword", `"show **", "request system software add http://u:` + marker + `@h.example/x"`, "",
			`for one with a secret. juniper_junos gets`},
		{"nothing is left to run", `"set cli idle-timeout 5"`, "", `subject "s" on juniper_junos can run nothing there (secret_rule): `},
		{"a deny", `"show **"`, `"show snmp community ` + marker + `"`,
			`because a word in it is "community" or can be short for it. juniper_junos gets its rules in the login reply, and ` +
				`port49 logs that reply, so it doesn't send the rule. This rule is a deny: if you remove it, the person may be able ` +
				`to run the command. End it before that word and add **, which denies more. Every other subject`},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := secretRulePolicy(t, c.permits, c.denies)
			var got []string
			for _, f := range p.Projections(noon) {
				if strings.Contains(f.Message, marker) {
					t.Errorf("prints the secret: %s", f.Message)
				}
				if f.Kind == FindingProjectionRefused {
					got = append(got, f.Message)
				}
			}
			if len(got) != 1 || !strings.Contains(got[0], c.want) {
				t.Fatalf("got %q\nwant %s", got, c.want)
			}
			if words := plainwords.Find(got[0]); len(words) > 0 {
				t.Errorf("says %q; use the plain words in docs/site/contributing/docs-style.md", words)
			}
		})
	}
}

// Decision 72: the three Junos commands port49 reads whole are no secret, so
// a rule with one is refused for what the lab has recorded, in those words,
// and with the rule in full.
func TestAKeptCommandIsNotTakenForASecret(t *testing.T) {
	for _, rule := range []string{"set cli screen-length 0", "set cli screen-width 0", "show cli authorization"} {
		p := secretRulePolicy(t, `"show version", "`+rule+`"`, "")
		for _, f := range p.Projections(noon) {
			t.Logf("%s: %s", rule, f.Message)
			if strings.Contains(f.Message, "secret") || strings.Contains(f.Message, platform.Redacted) {
				t.Errorf("%s: %s", rule, f.Message)
			}
		}
	}
	// The same rule with a word that is not the command's is still one.
	p := secretRulePolicy(t, `"show version", "set cli screen-length MARKER9"`, "")
	n := 0
	for _, f := range p.Projections(noon) {
		if strings.Contains(f.Message, "MARKER9") {
			t.Errorf("prints the word: %s", f.Message)
		}
		if strings.Contains(f.Message, "(secret_rule)") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d secret_rule findings, want 1", n)
	}
}
