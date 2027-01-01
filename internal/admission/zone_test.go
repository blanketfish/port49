package admission

import (
	"strings"
	"testing"
)

func fileWith(addr string) []byte {
	return []byte("devices:\n  - name: leaf1\n    platform: arista_eos\n    addresses: [\"" + addr + "\"]\n")
}

// A zone that is no interface name (letters, digits, '.', '_' and '-') loads,
// and is reported by ZoneLine without the zone.
func TestInventoryFileLoadsAZoneThatIsNoInterfaceNameAndSaysWhere(t *testing.T) {
	for _, zone := range []string{"x'$(touch /tmp/ran)'", "x y", "x;id", "x`id`", "x$HOME", "x|y", "x\\ny", "é"} {
		inv, err := ParseFile(fileWith("fe80::1%"+zone), "inventory.yaml")
		if err != nil {
			t.Errorf("zone %q: %v", zone, err)
			continue
		}
		line := ZoneLine(inv.Devices)
		if !strings.HasPrefix(line, "devices[0]: addresses[0] has a zone ") || strings.Contains(line, zone) {
			t.Errorf("zone %q: line %q", zone, line)
		}
	}
}

func TestInventoryFileKeepsInterfaceNameZones(t *testing.T) {
	for _, addr := range []string{"fe80::1%lo", "fe80::1%eth0.100", "fe80::1%br_0-a", "10.0.0.1", "2001:db8::1", "::ffff:10.0.0.1"} {
		if _, err := ParseFile(fileWith(addr), "inventory.yaml"); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

func TestPlainZone(t *testing.T) {
	for zone, want := range map[string]bool{"": true, "lo": true, "eth0.100": true, "a_b-c": true, "x y": false, "x'": false,
		"x\n": false, "x$": false, "é": false} {
		if got := PlainZone(zone); got != want {
			t.Errorf("PlainZone(%q) = %v, want %v", zone, got, want)
		}
	}
}
