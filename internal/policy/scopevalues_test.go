package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/plainwords"
)

// scopeValues is the messages of AbsentScopeValues for a policy with these
// scopes. The role no_reload holds a deny, look a permit, and touch asks for a
// second factor.
func scopeValues(t *testing.T, e Env, denies bool, scopes string) []string {
	t.Helper()
	p, err := Parse([]byte(`
scopes:
  - {name: all_devices, match: {}}
`+scopes+`
roles:
  - {name: look, privilege: readonly, permit: [show **]}
  - {name: no_reload, deny: [reload **]}
  - {name: touch, per_login_mfa: {accept: [hardware_key_touch]}}
subjects: [{name: s, identity: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [look]}]
`), e)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range p.AbsentScopeValues(denies) {
		if pin := strings.Contains(f.Message, " the device name "); pin != (f.Kind == FindingPinAbsent) ||
			!pin && f.Kind != FindingScopeValueAbsent {
			t.Errorf("kind %s", f.Kind)
		}
		if words := plainwords.Find(f.Message); len(words) > 0 {
			t.Errorf("%s\nsays %q; use the plain words in docs/site/contributing/docs-style.md", f.Message, words)
		}
		out = append(out, f.Message)
	}
	return out
}

const (
	denied = "on_missing: exclude, attached_roles: {humans: [no_reload]}"
	factor = "on_missing: exclude, security_log: true, per_login_mfa: {accept: [hardware_key_touch]}"
)

func TestAScopeValueNoDeviceHasIsReported(t *testing.T) {
	for _, tc := range []struct{ name, scope, want string }{
		{"a misspelled site of a deny", `{name: d, match: {site: campsu}, ` + denied + `}`,
			`scope "d" matches site "campsu", and no device in this inventory has it. The scope delivers a deny, which ` +
				`doesn't apply there. Check the spelling. Values that devices have: campus, lab, dc1, dc2, edge.`},
		{"one value of a list", `{name: d, match: {site: [dc1, camps]}, ` + denied + `}`,
			`scope "d" matches site "camps", and no device in this inventory has it. The scope delivers a deny, which ` +
				`doesn't apply there. Check the spelling. Values that devices have: campus, lab, dc1, dc2, edge.`},
		{"two values, one of them twice", `{name: d, match: {site: [dc9, "new york", dc9]}, ` + denied + `}`,
			`scope "d" matches site "dc9", "new york", and no device in this inventory has any of these. The scope ` +
				`delivers a deny, which doesn't apply there. Check the spelling. Values that devices have: dc1, dc2, edge, ` +
				`lab, campus.`},
		{"a pattern", `{name: d, match: {site: {re: "^cd"}}, ` + denied + `}`,
			`scope "d" matches site re: "^cd", and no device in this inventory has a site that fits. The scope delivers ` +
				`a deny, which doesn't apply there. Check the spelling. Values that devices have: campus, dc1, dc2, edge, lab.`},
		{"a platform, and no deny", `{name: d, match: {platform: arista_eso}}`,
			`scope "d" matches platform "arista_eso", and no device in this inventory has it. Check the spelling. Values ` +
				`that devices have: arista_eos, cisco_nxos, cisco_iosxe, juniper_junos.`},
		{"an attribute no device has", `{name: d, match: {sitee: dc1}, ` + denied + `}`,
			`scope "d" matches sitee "dc1", and no device in this inventory has a sitee. The scope delivers a deny, which ` +
				`doesn't apply to any device. Check the spelling of sitee, and whether the inventory sets it.`},
		{"an attribute no device has, included", `{name: d, match: {sitee: {re: dc1}}, on_missing: include, ` +
			`attached_roles: {humans: [no_reload]}}`,
			`scope "d" matches sitee re: "dc1", and no device in this inventory has a sitee. The scope is on_missing: ` +
				`include, so this doesn't stop the deny: it applies to every device that the rest of the match selects. ` +
				`Check the spelling of sitee, and whether the inventory sets it.`},
		{"a second factor", `{name: d, match: {site: campsu}, ` + factor + `}`,
			`scope "d" matches site "campsu", and no device in this inventory has it. The scope asks for a second factor ` +
				`at each login (per_login_mfa), which doesn't apply there. Check the spelling. Values that devices have: ` +
				`campus, lab, dc1, dc2, edge.`},
		{"a second factor from an attached role", `{name: d, match: {site: campsu}, on_missing: exclude, ` +
			`attached_roles: {humans: [touch]}}`,
			`scope "d" matches site "campsu", and no device in this inventory has it. The scope asks for a second factor ` +
				`at each login (per_login_mfa), which doesn't apply there. Check the spelling. Values that devices have: ` +
				`campus, lab, dc1, dc2, edge.`},
		{"a deny and a second factor", `{name: d, match: {site: campsu}, ` + factor + `, attached_roles: {humans: [no_reload]}}`,
			`scope "d" matches site "campsu", and no device in this inventory has it. The scope delivers a deny and asks ` +
				`for a second factor at each login (per_login_mfa), and these don't apply there. Check the spelling. Values ` +
				`that devices have: campus, lab, dc1, dc2, edge.`},
		{"a second factor, and an attribute no device has, included", `{name: d, match: {sitee: dc1}, ` +
			strings.Replace(factor, "exclude", "include", 1) + `}`,
			`scope "d" matches sitee "dc1", and no device in this inventory has a sitee. The scope is on_missing: include, ` +
				`so this doesn't stop the second factor at each login (per_login_mfa): it applies to every device that the ` +
				`rest of the match selects. Check the spelling of sitee, and whether the inventory sets it.`},
		{"both, and an attribute no device has, included", `{name: d, match: {sitee: dc1}, ` +
			strings.Replace(factor, "exclude", "include", 1) + `, attached_roles: {humans: [no_reload]}}`,
			`scope "d" matches sitee "dc1", and no device in this inventory has a sitee. The scope is on_missing: include, ` +
				`so this doesn't stop the deny or the second factor at each login (per_login_mfa): they apply to every ` +
				`device that the rest of the match selects. Check the spelling of sitee, and whether the inventory sets it.`},
		{"a device's name", `{name: d, match: {name: [leaf-01, leaf-0l]}, ` + denied + `}`,
			`scope "d" matches the device name "leaf-0l", and no device in this inventory has it. The scope delivers a deny, which ` +
				`doesn't apply there. Check the spelling. The nearest names: leaf-01, xe-01, nx-01.`},
		{"two names and a second factor", `{name: d, match: {name: [xe-02, nx-02]}, per_login_mfa: {accept: [hardware_key_touch]}}`,
			`scope "d" matches the device name "xe-02", "nx-02", and no device in this inventory has any of these. The scope asks for ` +
				`a second factor at each login (per_login_mfa), which doesn't apply there. Check the spelling. The nearest ` +
				`names: nx-01, xe-01, leaf-01.`},
		{"values that devices have", `{name: d, match: {site: [dc1, lab], platform: {re: junos}}, ` + denied + `}`, ""},
		{"a version no device is below", `{name: d, match: {os_version: {lt: "1.0"}}, ` + denied + `}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(scopeValues(t, env(), false, "  - "+tc.scope), "\n")
			if got != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// A line for each scope and attribute, and Lint carries them all.
func TestScopeValuesAreReportedByScopeAndAttribute(t *testing.T) {
	scopes := `  - {name: b, match: {site: dc9, name: leaf-09}}
  - {name: a, match: {site: dc8, role: [laef, spnie]}, ` + denied + `}`
	var got []string
	for _, m := range scopeValues(t, env(), false, scopes) {
		got = append(got, m[:strings.Index(m, ", and no device")])
	}
	if want := []string{`scope "a" matches role "laef", "spnie"`, `scope "a" matches site "dc8"`,
		`scope "b" matches the device name "leaf-09"`, `scope "b" matches site "dc9"`}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := scopeValues(t, env(), true, scopes); len(got) != 2 || strings.Contains(strings.Join(got, "\n"), `"b"`) {
		t.Errorf("asked for the scopes that restrict: %q", got)
	}
	p := mustParse(t, strings.Replace(good, "  - {name: all_devices, match: {}}\n",
		"  - {name: all_devices, match: {}}\n"+scopes[:strings.Index(scopes, "\n")+1], 1))
	n := 0
	for _, f := range p.Lint(noon) {
		if f.Kind == FindingScopeValueAbsent || f.Kind == FindingPinAbsent {
			n++
		}
	}
	if n != 2 {
		t.Errorf("Lint reports %d, want 2", n)
	}
}

// An inventory with no devices says nothing about a spelling.
func TestScopeValuesAreNotComparedWithAnEmptyInventory(t *testing.T) {
	if got := scopeValues(t, Env{Now: noon}, false, "  - {name: d, match: {site: dc9}}"); len(got) != 0 {
		t.Errorf("%q", got)
	}
}

// A fleet has more sites than a line can hold: ten are named, the nearest
// spelling first, and a value that is no plain word is quoted.
func TestTheValuesDevicesHaveAreCapped(t *testing.T) {
	e := env()
	for i := range 30 {
		d := e.Devices[0]
		d.Name, d.Addresses = fmt.Sprintf("sw-%02d", i), nil
		d.Attributes = map[string]string{"site": fmt.Sprintf("branch-%02d", i)}
		if i == 29 {
			d.Attributes["site"] = "Amster dam"
		}
		e.Devices = append(e.Devices, d)
	}
	got := scopeValues(t, e, false, "  - {name: d, match: {site: amsterdm}}")
	if len(got) != 1 || !strings.Contains(got[0], `Values that devices have: "Amster dam", `) ||
		!strings.HasSuffix(got[0], " and 25 more.") || strings.Count(got[0], "branch-") > 9 {
		t.Errorf("%q", got)
	}
}
