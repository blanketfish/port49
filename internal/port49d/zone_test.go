package port49d

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/config"
)

const zonedInventory = "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [\"fe80::1%x;id\", 10.0.0.1], key_ref: lab_key}\n"

// An inventory file with a zone that is no interface name loads, at a reload
// as at a start, and the line names where it is, never the zone.
func TestAnInventoryZoneThatIsNoInterfaceNameLoadsAndIsSaid(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	rig.writeInventory(t, zonedInventory)
	rig.pollTwice()
	out := rig.out.String()
	if !strings.Contains(out, "devices[0]: addresses[0] has a zone that is not an interface name") ||
		strings.Contains(out, "x;id") || strings.Contains(out, "inventory file refused") {
		t.Fatalf("stderr: %s", out)
	}
	if _, ok := rig.b.Policy.Load().Device("leaf1"); !ok {
		t.Fatal("the device is not served")
	}
}

// check-config warns and does not refuse; a start would go on.
func TestCheckConfigWarnsOfAZoneThatIsNoInterfaceName(t *testing.T) {
	b := brokerConfig(t, minimalPolicy).Broker
	cfgPath := writeRunConfigWith(t, b, "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [\"fe80::1%x;id\"], key_ref: lab_key}\n", "")
	var out bytes.Buffer
	n := checkConfig(cfgPath, config.RoleDaemon, &out)
	s := out.String()
	if n != 0 || !strings.Contains(s, "check-config: warning: inventory_file ") ||
		!strings.Contains(s, "devices[0]: addresses[0] has a zone that is not an interface name") || strings.Contains(s, "x;id") {
		t.Fatalf("%d refusals:\n%s", n, s)
	}
}

// At a reload the line is said once for the file, with a count, and again only
// when it changes: a reload that changes nothing about the zones is silent.
func TestTheZoneLineIsSaidOncePerChange(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	many := "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [10.0.0.1], key_ref: lab_key}\n"
	for i := 0; i < 30; i++ {
		many += fmt.Sprintf("  - {name: d%d, platform: arista_eos, addresses: [\"fe80::%x%%x;id\"], key_ref: lab_key}\n", i, i+1)
	}
	rig.writeInventory(t, many)
	rig.pollTwice()
	say := "addresses[0] and 29 more addresses have a zone that is not an interface name"
	if n := strings.Count(rig.out.String(), say); n != 1 || strings.Count(rig.out.String(), "have a zone") != 1 {
		t.Fatalf("said %d times:\n%s", n, rig.out.String())
	}
	rig.writeInventory(t, many+"  - {name: extra, platform: arista_eos, addresses: [10.9.9.9], key_ref: lab_key}\n")
	rig.pollTwice()
	if n := strings.Count(rig.out.String(), "have a zone"); n != 1 {
		t.Fatalf("a reload that changed nothing about the zones said it again (%d):\n%s", n, rig.out.String())
	}
}
