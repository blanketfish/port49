package port49d

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// siteGrantPolicy is minimalPolicy with its one grant on the devices of site dc1.
var siteGrantPolicy = strings.NewReplacer(
	"scopes: [{name: all_devices, match: {}}]", "scopes: [{name: dc1, match: {site: dc1}, on_missing: exclude}]",
	"scope: all_devices", "scope: dc1").Replace(minimalPolicy)

// siteInventory is n devices in site dc1, the first moved of them in site lab.
func siteInventory(n, moved int) string {
	var b strings.Builder
	b.WriteString("devices:\n")
	for i := 1; i <= n; i++ {
		site := "dc1"
		if i <= moved {
			site = "lab"
		}
		fmt.Fprintf(&b, "  - {name: leaf%02d, platform: arista_eos, addresses: [10.0.0.%d], key_ref: lab_key, attributes: {site: %s}}\n",
			i, i, site)
	}
	return b.String()
}

// procs are the two processes that run the reloader: port49d, and the broker, which has no devices of its own to serve but
// bounds and says the same.
var procs = []string{"port49d", "port49-broker"}

func TestAnInventoryReloadSaysWhenNobodyCanLogInToADeviceAnyMore(t *testing.T) {
	for _, proc := range procs {
		t.Run(proc, func(t *testing.T) {
			rig := newReloadRig(t, siteGrantPolicy)
			rig.r.proc = proc
			rig.r.cfg.MaxRemovedPercent = 100 // the first inventory replaces the rig's own device
			rig.writeInventory(t, siteInventory(20, 0))
			rig.pollTwice()
			rig.r.cfg.MaxRemovedPercent = 10
			if strings.Contains(rig.out.String(), "nobody can log in") {
				t.Fatalf("a first inventory said it: %s", rig.out)
			}
			rig.writeInventory(t, siteInventory(20, 1))
			rig.pollTwice()
			if want := proc + ": inventory: ! nobody can log in to leaf01 any more"; !strings.Contains(rig.out.String(), want) {
				t.Fatalf("missing %q in %s", want, rig.out)
			}
		})
	}
}

// Over the bound the reload is refused, names the devices, and keeps the bundle in force.
func TestAnInventoryReloadThatLeavesManyDevicesNobodyCanLogInToIsRefused(t *testing.T) {
	for _, proc := range procs {
		t.Run(proc, func(t *testing.T) {
			rig := newReloadRig(t, siteGrantPolicy)
			rig.r.proc = proc
			rig.r.cfg.MaxRemovedPercent = 100 // the first inventory replaces the rig's own device
			rig.writeInventory(t, siteInventory(20, 0))
			rig.pollTwice()
			rig.r.cfg.MaxRemovedPercent = 10
			inForce := rig.b.Policy.Load().Bundle
			rig.writeInventory(t, siteInventory(20, 3))
			rig.pollTwice()
			out := rig.out.String()
			for _, want := range []string{proc + ": inventory reload", "refused; still serving bundle " + inForce,
				"and nobody could log in to 3 more (15%)", "nobody could log in to: leaf01, leaf02, leaf03, because no scope with a grant selects them now"} {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in %s", want, out)
				}
			}
			if now := rig.b.Policy.Load().Bundle; now != inForce {
				t.Errorf("the bundle in force changed: %s", now)
			}
		})
	}
}

func TestAStartSaysWhenNobodyCanLogInToADeviceAnyMore(t *testing.T) {
	path := filepath.Join(safeDir(t), "baseline.json")
	a, _ := baselineRigWith(t, siteGrantPolicy, path)
	a.r.cfg.MaxRemovedPercent = 100 // the first inventory replaces the rig's own device
	a.writeInventory(t, siteInventory(20, 0))
	a.pollTwice()
	b, _ := baselineRigWith(t, siteGrantPolicy, "")
	b.r.cfg.MaxRemovedPercent = 100
	b.writeInventory(t, siteInventory(20, 1))
	b.pollTwice()
	b.r.baseline = path
	b.diffAtStart()
	if want := "port49d: inventory: ! nobody can log in to leaf01 any more"; !strings.Contains(b.out.String(), want) {
		t.Fatalf("missing %q in %s", want, b.out)
	}
}
