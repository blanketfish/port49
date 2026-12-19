//go:build linux

package port49d

import (
	"strings"
	"testing"
)

// A deny whose scope names a platform or site no device has is said by the check alone: a start would repeat it for
// as long as a prepared site is empty. A scope that only gives access is port49 policy test's to report.
func TestADenysMisspelledScopeIsCheckConfigsWarning(t *testing.T) {
	const line = `port49d check-config: warning: policy: scope_value_absent: scope "no_reload" matches platform ` +
		`"arista_eso", and no device in this inventory has it. The scope delivers a deny, which doesn't apply there. ` +
		`Check the spelling. Values that devices have: arista_eos.` + "\n"
	d := newDriftTree(t)
	d.setPolicy(t, func(s string) string {
		s = strings.Replace(s, "scopes: [{name: all_devices, match: {}}]", `scopes:
  - {name: all_devices, match: {}}
  - {name: later, match: {platform: cisco_nxos}}
  - name: no_reload
    match: {platform: arista_eso}
    on_missing: exclude
    attached_roles: {humans: [no_reload]}`, 1)
		return strings.Replace(s, `roles: [{name: r, privilege: admin, permit: ["**"]}]`, `roles:
  - {name: r, privilege: admin, permit: ["**"]}
  - {name: no_reload, deny: ["reload **"]}`, 1)
	})
	start, check := warned(t, d)
	if strings.Count(check, line) != 1 || !strings.Contains(check, "0 refusals, 1 warning, ") {
		t.Errorf("the check does not say once, and alone,\n%s\nbut\n%s", line, check)
	}
	if strings.Contains(start, "scope_value_absent") {
		t.Errorf("a start says it too:\n%s", start)
	}
}
