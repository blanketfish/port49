package policy

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/plainwords"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
)

// junosLogins is JunosLoginsRefused for a policy on set with this platforms:
// block, role and grant attributes, and an inventory with two devices of junos_old.
func junosLogins(t *testing.T, set, platforms, role, grant string) []Finding {
	t.Helper()
	p, err := parseSet([]byte(`
platform_set: `+set+`
platforms:
`+platforms+`
scopes:
  - {name: all_devices, match: {}}
roles:
  - {name: look, privilege: readonly, permit: [show **], attributes: {`+role+`}}
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [look], attributes: {`+grant+`}}]
`), Env{Devices: []admission.Device{{Name: "mx1", Platform: "junos_old"}, {Name: "mx2", Platform: "junos_old"}}})
	if err != nil {
		t.Fatal(err)
	}
	found := p.JunosLoginsRefused()
	for _, f := range found {
		if f.Kind != FindingJunosLoginsRefused {
			t.Errorf("kind %s", f.Kind)
		}
		if words := plainwords.Find(f.Message); len(words) > 0 {
			t.Errorf("%s\nsays %q; use the plain words in docs/docs-style.md", f.Message, words)
		}
	}
	return found
}

// A platform that copies Junos's keys refuses every Junos login, and the
// policy says nothing else about it (TestAPlatformOfItsOwnRefusesJunos in
// internal/daemon/author is the refusal).
func TestAJunosPlatformDefinedFromNothingIsReported(t *testing.T) {
	const says = `platform "junos_old" (2 devices) accepts only logins that ask for the service shell. Junos asks for ` +
		`junos-exec, so port49 refuses every login there, unless you changed service-name on the devices to shell. To ` +
		`accept Junos's own service, add based_on: juniper_junos to the platform.`
	const keys = "  junos_old: {supports: [session], privilege_attributes: [local-user-name, user-permissions]}"
	for _, c := range []struct{ name, set, platforms, role, grant, want string }{
		{"the block lists the attribute", platformtest.Version, keys, "", "", says},
		{"a grant sends it", platformtest.Version, "  junos_old: {supports: [session]}", "", `junos_old: ["local-user-name=netops"]`, says},
		{"a role sends it", platformtest.Version, "  junos_old: {supports: [session]}", `junos_old: ["allow-commands=^show"]`, "", says},
		{"a set that sends Junos its rules", platform.DefaultSet, keys, "", "",
			says + " The devices then get other replies, so load the login classes first: " + JunosClassesPage},
		{"a variant is served as Junos", platformtest.Version, "  junos_old: {based_on: juniper_junos}", "", "", ""},
		{"nothing says it is Junos", platformtest.Version, "  junos_old: {supports: [session]}", "", "", ""},
		{"no device has it", platformtest.Version, strings.Replace(keys, "junos_old", "junos_spare", 1) + "\n  junos_old: {based_on: juniper_junos}", "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			found := junosLogins(t, c.set, c.platforms, c.role, c.grant)
			if c.want == "" {
				if len(found) != 0 {
					t.Fatalf("reported: %v", found)
				}
				return
			}
			if len(found) != 1 || found[0].Message != c.want {
				t.Fatalf("got %v\nwant %s", found, c.want)
			}
		})
	}
}
