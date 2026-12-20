//go:build linux

package port49d

import (
	"strings"
	"testing"
)

// A platform of the policy's own that refuses every Junos login is said by the check alone: where the devices ask for
// shell the policy is right, and a start would repeat it for good. It names no device.
func TestAJunosPlatformOfThePolicysOwnIsCheckConfigsWarning(t *testing.T) {
	const line = `port49d check-config: warning: policy: junos_logins_refused: platform "junos_old" (1 device) accepts only ` +
		`logins that ask for the service shell. Junos asks for junos-exec, so port49 refuses every login there, unless you ` +
		`changed service-name on the devices to shell. To accept Junos's own service, add based_on: juniper_junos to the platform.`
	d := newDriftTree(t)
	d.setInventory(t, `
devices:
  - {name: leaf1, platform: junos_old, addresses: [127.0.0.1]}
key_groups:
  - {match: {cidr: 127.0.0.0/8}, key_ref: k}
`)
	d.setPolicy(t, func(s string) string {
		return s + "\nplatforms:\n  junos_old: {supports: [session], privilege_attributes: [local-user-name]}\n"
	})
	start, check := warned(t, d)
	if strings.Count(check, line) != 1 || strings.Contains(check, "leaf1") {
		t.Errorf("the check does not say once\n%s\nbut\n%s", line, check)
	}
	if strings.Contains(start, "junos_logins_refused") {
		t.Errorf("a start says it too:\n%s", start)
	}
}
