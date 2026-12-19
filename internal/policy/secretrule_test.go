package policy

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/plainwords"
)

// A rule port49 takes for one with a secret isn't sent to Junos. The message
// names the keyword of port49's own list, says what the person can still run,
// and never prints the rule (issue 205).
func TestARuleTakenForASecretIsExplained(t *testing.T) {
	const marker = "MARKER9"
	for _, c := range []struct{ name, permits, want string }{
		{"a short form that is no secret", `"show **", "set cli screen-length 0"`,
			`subject "s" on juniper_junos can run only show ** there (secret_rule): port49 takes a rule of role "r" for one ` +
				`with a secret, because a word in it is "client-secret" or can be short for it. juniper_junos gets its rules in the ` +
				`login reply, and port49 logs that reply, so it doesn't send the rule. Remove the rule, or write it without the ` +
				`secret. Every other subject on those devices keeps its reply; on 1 device: mx1`},
		{"a secret", `"show **", "set system tacplus-server 192.0.2.9 secret ` + marker + `"`,
			`because a word in it is "secret" or can be short for it. `},
		{"a password in a URL has no keyword", `"show **", "request system software add http://u:` + marker + `@h.example/x"`,
			`for one with a secret. juniper_junos gets`},
		{"nothing is left to run", `"set cli screen-length 0"`, `subject "s" on juniper_junos can run nothing there (secret_rule): `},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := Parse([]byte(`
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: readonly, permit: [`+c.permits+`]}]
subjects: [{name: s, identity: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
`), Env{Devices: []admission.Device{{Name: "mx1", Platform: "juniper_junos"}}})
			if err != nil {
				t.Fatal(err)
			}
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
