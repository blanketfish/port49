package port49d

import (
	"strings"
	"testing"
)

const denyNotSentLine = `policy: the deny rules of role "r" do nothing on 2 juniper_junos devices, because platform set 1.0.0 does not send them.`

// denying gives the test policy's one role a deny.
func denying(s string) string {
	return strings.Replace(s, `permit: ["**"]`, `permit: ["**"], deny: ["show snmp **"]`, 1)
}

// A start and check-config warn of a deny that the platform set does not send to Junos, whether the policy names the set
// or not. The start goes on (warned fails the test otherwise), and the line names no device.
func TestAStartAndCheckConfigSayADenyIsNotSent(t *testing.T) {
	for _, c := range []struct {
		name, set string
		want      int
	}{{"no set", "", 1}, {"set 1.0.0", "platform_set: 1.0.0\n", 1}, {"set 1.4.0", "platform_set: 1.4.0\n", 0}} {
		t.Run(c.name, func(t *testing.T) {
			d := newDriftTree(t)
			d.setInventory(t, "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}\n"+
				"  - {name: srx1, platform: juniper_junos, addresses: [127.0.0.2]}\n"+
				"  - {name: srx2, platform: juniper_junos, addresses: [127.0.0.3]}\n"+
				"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n")
			d.setPolicy(t, func(s string) string { return c.set + denying(s) })
			start, check := warned(t, d)
			sameLines(t, "port49d", start, check)
			if n := strings.Count(check, "check-config: warning: "+denyNotSentLine); n != c.want {
				t.Errorf("%d warnings in the check, want %d:\n%s", n, c.want, check)
			}
			if n := strings.Count(start, "port49d: "+denyNotSentLine); n != c.want {
				t.Errorf("%d lines at the start, want %d:\n%s", n, c.want, start)
			}
			for _, l := range strings.Split(start+check, "\n") {
				if strings.Contains(l, "the deny rules of role") && (strings.Contains(l, "srx1") || strings.Contains(l, "«")) {
					t.Errorf("it names a device or hides a word: %s", l)
				}
			}
		})
	}
}

// A reload says it too, and stops once nothing is wrong.
func TestAReloadSaysADenyIsNotSent(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	rig.writeInventory(t, mfaInventory("edge", "edge", "  - {name: srx1, platform: juniper_junos, addresses: [10.0.0.4]}\n"+
		"  - {name: srx2, platform: juniper_junos, addresses: [10.0.0.5]}\n"+
		"key_groups:\n  - {match: {cidr: 10.0.0.0/8}, key_ref: k}\n"))
	rig.pollTwice()
	if _, ok := rig.b.Policy.Load().Device("srx2"); !ok {
		t.Fatalf("the inventory is not in force:\n%s", rig.out.String())
	}
	swapTo(t, rig, denying(minimalPolicy))
	if n := strings.Count(rig.out.String(), "port49d: "+denyNotSentLine); n != 1 {
		t.Fatalf("%d lines:\n%s", n, rig.out.String())
	}
	swapTo(t, rig, "platform_set: 1.4.0\n"+denying(minimalPolicy))
	if n := strings.Count(rig.out.String(), denyNotSentLine); n != 1 {
		t.Fatalf("%d lines:\n%s", n, rig.out.String())
	}
}
