//go:build linux

package port49d

import (
	"strings"
	"testing"
)

// A deny or a second factor whose scope names a site or device that isn't there is said by the check alone: a start would
// repeat it for as long as a prepared site is empty. A scope that only gives access is port49 policy test's to report.
func TestAMisspelledScopeThatRestrictsIsCheckConfigsWarning(t *testing.T) {
	lines := []string{`port49d check-config: warning: policy: scope_value_absent: scope "no_reload" matches platform ` +
		`"arista_eso", and no device in this inventory has it. The scope delivers a deny, which doesn't apply there. ` +
		`Check the spelling. Values that devices have: arista_eos.` + "\n",
		`port49d check-config: warning: policy: scope_name_absent: scope "pinned" matches the device name "leaf2", and no device in this inventory ` +
			`has it. The scope delivers a deny, which doesn't apply there. Check the spelling. The nearest names: ` +
			`leaf1.` + "\n",
		`port49d check-config: warning: policy: scope_value_absent: scope "touch" matches platform "arista_oes", and no ` +
			`device in this inventory has it. The scope asks for a second factor at each login (per_login_mfa), which ` +
			`doesn't apply there. Check the spelling. Values that devices have: arista_eos.` + "\n"}
	d := newDriftTree(t)
	d.setPolicy(t, func(s string) string {
		s = strings.Replace(s, "scopes: [{name: all_devices, match: {}}]", `scopes:
  - {name: all_devices, match: {}}
  - {name: later, match: {platform: cisco_nxos}}
  - name: no_reload
    match: {platform: arista_eso}
    on_missing: exclude
    attached_roles: {humans: [no_reload]}
  - {name: pinned, match: {name: leaf2}, on_missing: exclude, attached_roles: {humans: [no_reload]}}
  - name: touch
    match: {platform: arista_oes}
    on_missing: exclude
    security_log: true
    per_login_mfa: {accept: [hardware_key_touch]}`, 1)
		return strings.Replace(s, `roles: [{name: r, privilege: admin, permit: ["**"]}]`, `roles:
  - {name: r, privilege: admin, permit: ["**"]}
  - {name: no_reload, deny: ["reload **"]}`, 1)
	})
	start, check := warned(t, d)
	for _, line := range lines {
		if strings.Count(check, line) != 1 || !strings.Contains(check, "0 refusals, 4 warnings, ") {
			t.Errorf("the check does not say once, and with two others,\n%s\nbut\n%s", line, check)
		}
	}
	if strings.Contains(start, "_absent") {
		t.Errorf("a start says it too:\n%s", start)
	}
}
