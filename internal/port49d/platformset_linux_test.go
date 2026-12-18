package port49d

import (
	"strings"
	"testing"
)

const noSetLine = "policy: the policy names no platform_set, so port49 uses set 1.0.0"

// A start and check-config say that the policy names no platform set, as a notice: nothing is refused.
func TestAStartAndCheckConfigSayAPolicyNamesNoPlatformSet(t *testing.T) {
	d := newDriftTree(t)
	d.setInventory(t, "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}\n"+
		"  - {name: srx1, platform: juniper_junos, addresses: [127.0.0.2]}\n"+
		"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n")
	start, check := warned(t, d)
	sameLines(t, "port49d", start, check)
	if n := strings.Count(check, "check-config: notice: "+noSetLine); n != 1 ||
		!strings.Contains(check, "1 device on juniper_junos is not sent") || strings.Contains(check, "«") ||
		!strings.Contains(check, "the offline checks pass") {
		t.Errorf("%d notices:\n%s", n, check)
	}
	d.setPolicy(t, func(s string) string { return "platform_set: 1.3.0\n" + s })
	if start, check = warned(t, d); strings.Contains(start+check, "names no platform_set") {
		t.Errorf("said of a policy that names one:\n%s\n%s", start, check)
	}
}

// A reload says it too, and stops once the policy names a set.
func TestAReloadSaysAPolicyNamesNoPlatformSet(t *testing.T) {
	rig := newReloadRig(t, "platform_set: 1.3.0\n"+minimalPolicy)
	swapTo(t, rig, showOnly)
	if n := strings.Count(rig.out.String(), "port49d: "+noSetLine); n != 1 {
		t.Fatalf("%d lines:\n%s", n, rig.out.String())
	}
	swapTo(t, rig, "platform_set: 1.3.0\n"+showOnly)
	if n := strings.Count(rig.out.String(), noSetLine); n != 1 {
		t.Fatalf("%d lines:\n%s", n, rig.out.String())
	}
}
