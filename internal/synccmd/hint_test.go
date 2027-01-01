package synccmd

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/inventory"
)

// "Run the dry run again" is said only after a dry run; after a sync that was
// not one, the line gives the command.
func TestTheNoIDLineSaysHowToGetOne(t *testing.T) {
	for _, dry := range []bool{true, false} {
		res := heldResult("x")
		res.DryRun = dry
		line := ""
		for _, l := range strings.Split(printed(res), "\n") {
			if strings.HasPrefix(l, "Right?") {
				line = l
			}
		}
		if dry != strings.Contains(line, "Run the dry run again") || (!dry && !strings.Contains(line, "--dry-run")) {
			t.Errorf("dry run %v: %q", dry, line)
		}
	}
}

// The "Only one?" line names a device only when it is a name that port49 hands
// to ssh and shells; a device list takes more than that.
func TestTheOnlyOneLineNamesOnlyASafeDevice(t *testing.T) {
	for name, want := range map[string]bool{"leaf1": true, "leaf-01.example": true, "leaf1;id": false, "$(id)": false,
		"`id`": false, "x|sh": false, "-oProxyCommand=id": false} {
		if !bundle.DeviceNameOK(name) {
			t.Fatalf("%q is not a device name", name)
		}
		res := heldResult("0123456789abcdef")
		res.Held = []inventory.HeldChange{bundle.ConnectionChange{Device: name, From: "key a", To: "key a",
			FromAddress: "10.0.0.11", ToAddress: "10.0.0.12"}}
		got := false
		for _, l := range strings.Split(printed(res), "\n") {
			if strings.HasPrefix(l, "Only one?") {
				got = true
				if !strings.Contains(l, "--device "+name+".") {
					t.Errorf("%q: %q", name, l)
				}
			}
			if !want && strings.Contains(l, "--device") {
				t.Errorf("%q: a command with the name: %q", name, l)
			}
		}
		if got != want {
			t.Errorf("%q: Only one? line shown %v, want %v", name, got, want)
		}
	}
}
