package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/platform"
)

func deniesNotSent(t *testing.T, body string, devs []admission.Device, now time.Time) []string {
	t.Helper()
	e := env()
	e.Devices = devs
	p, err := parseSet([]byte(body), e)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, f := range p.DeniesNotSent(now) {
		if f.Kind != FindingDenyNotSent {
			t.Errorf("kind %q", f.Kind)
		}
		said = append(said, f.Message)
		for _, d := range devs {
			if strings.Contains(f.Message, d.Name) {
				t.Errorf("it names the device %s: %s", d.Name, f.Message)
			}
		}
	}
	return said
}

// A role's deny that the platform set does not send to Junos is said once for the role, with a count of devices.
func TestARolesDenyThatIsNotSentIsSaid(t *testing.T) {
	const (
		roles = "roles:\n  - {name: r, privilege: admin, permit: [\"show **\"], deny: [\"show snmp **\"]}\n" +
			"  - {name: plain, permit: [\"show version\"]}\n"
		edge   = "  - {name: edge, match: {site: edge}, on_missing: exclude}\n"
		leaf   = "  - {name: leaf, match: {role: leaf}, on_missing: exclude}\n"
		subj2  = "  - {name: s2, identity: [\"user:b@example.com\"], username: b, token_ttl: 60s}\n"
		base   = scopeOK + roles + subjOK
		attach = "scopes:\n  - {name: all_devices, match: {}}\n  - {name: at_edge, match: {site: edge}, on_missing: exclude, " +
			"attached_roles: {%s: [r]}}\n" + roles + subjOK + "grants:\n  - {subject: s, scope: all_devices, roles: [plain]}\n"
	)
	says := func(role, on string) []string {
		return []string{fmt.Sprintf("the deny rules of role %q do nothing on %s, because platform set 1.0.0 does not send them. "+
			"Unless attributes: in this policy already block those commands, block them with deny-commands in the login class on "+
			"the device until you move to set %s, and check there that they are refused: it applies to everyone in that class, and it does not stop statements typed in configuration "+
			"mode. Do not just change platform_set: the login classes have to change first, or people can be locked out or get "+
			"more rights than before. The steps are here: %s", role, on, platform.DefaultSet, JunosSetPage)}
	}
	variant := append(inventory(), admission.Device{Name: "own-srx", Platform: "srx_variant"})
	for _, c := range []struct {
		name, body string
		devs       []admission.Device
		now        time.Time
		want       []string
	}{
		{"no set named", base + grantOK, inventory(), noon, says("r", "4 juniper_junos devices")},
		{"set 1.0.0 named", "platform_set: 1.0.0\n" + base + grantOK, inventory(), noon, says("r", "4 juniper_junos devices")},
		{"the newest set", "platform_set: " + platform.DefaultSet + "\n" + base + grantOK, inventory(), noon, nil},
		{"one device", base + grantOK, inventory()[4:5], noon, says("r", "1 juniper_junos device")},
		{"many people", base + subj2 + grantOK + "  - {subject: s2, scope: all_devices, roles: [r]}\n", inventory(), noon,
			says("r", "4 juniper_junos devices")},
		{"two scopes over the same devices", scopeOK + edge + roles + subjOK + grantOK + "  - {subject: s, scope: edge, roles: [r]}\n",
			inventory(), noon, says("r", "4 juniper_junos devices")},
		{"a scope with some of the devices", scopeOK + edge + roles + subjOK + "grants:\n  - {subject: s, scope: edge, roles: [r]}\n",
			inventory(), noon, says("r", "3 juniper_junos devices")},
		{"a platform based on Junos", "platforms:\n  srx_variant: {based_on: juniper_junos}\n" + base + grantOK, variant, noon,
			says("r", "4 juniper_junos devices and 1 srx_variant device")},
		{"a role with no deny", base + "grants:\n  - {subject: s, scope: all_devices, roles: [plain]}\n", inventory(), noon, nil},
		{"no Junos device", base + grantOK, inventory()[:4], noon, nil},
		{"a role that reaches no Junos device", scopeOK + leaf + roles + subjOK + "grants:\n  - {subject: s, scope: leaf, roles: [r]}\n" +
			"  - {subject: s, scope: all_devices, roles: [plain]}\n", inventory(), noon, nil},
		{"a grant in force", base + "grants:\n  - {subject: s, scope: all_devices, roles: [r], expires: 2026-12-01}\n", inventory(), noon,
			says("r", "4 juniper_junos devices")},
		{"a grant that has expired", base + "grants:\n  - {subject: s, scope: all_devices, roles: [r], expires: 2026-12-01}\n", inventory(),
			time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), nil},
		{"a role attached to people by a scope", fmt.Sprintf(attach, "humans"), inventory(), noon, says("r", "3 juniper_junos devices")},
		{"a role attached to machines, with no machine granted", fmt.Sprintf(attach, "machines"), inventory(), noon, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := deniesNotSent(t, c.body, c.devs, c.now); !slices.Equal(got, c.want) {
				t.Errorf("says\n%q\nnot\n%q", got, c.want)
			}
		})
	}
}

// A platform defined from nothing that asks about no command is not Junos: no newer set sends it the rules, so the
// advice to move would be wrong.
func TestADenyOnAPlatformNoSetSendsRulesToIsNotSaid(t *testing.T) {
	devs := []admission.Device{{Name: "box", Platform: "nokia_srlinux"}}
	body := scopeOK + "roles:\n  - {name: r, permit: [\"show **\"], deny: [\"show snmp **\"]}\n" + subjOK + grantOK
	if got := deniesNotSent(t, body, devs, noon); got != nil {
		t.Errorf("%q", got)
	}
}

// Policy test reports it as well, and it fails nothing.
func TestPolicyTestReportsADenyThatIsNotSent(t *testing.T) {
	p := mustParse(t, scopeOK+"roles:\n  - {name: r, permit: [\"show **\"], deny: [\"show snmp **\"]}\n"+subjOK+grantOK)
	findings := p.Lint(noon)
	if n := len(slices.DeleteFunc(slices.Clone(findings), func(f Finding) bool { return f.Kind != FindingDenyNotSent })); n != 1 {
		t.Errorf("%d findings", n)
	}
	if n := ProjectionRefusals(findings); n != 0 {
		t.Errorf("%d of them fail the test", n)
	}
}
