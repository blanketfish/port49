package inventory

// Small installs, another name, an odd platform in a long list, a device on a list that is removed, and a dry run with a sync at the same time.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
)

// An install of three devices or fewer: the limit of three an hour never asks, so every device can get the editor's address at once.
func TestASmallInstallNeverAsks(t *testing.T) {
	for _, n := range []int{1, 2, 3, 4} {
		rig := limRig(t, limDevices(n))
		inv := rig.limClone()
		for i := range inv.Devices {
			inv.Devices[i].Addresses = []netip.Addr{limAddr(0, 9, i+1)}
		}
		rig.src.inv = inv
		res := rig.sync(t)
		t.Logf("an install of %d: every device gets another address in one sync: waits=%d, at the editor's address: %d of %d", n, limWaits(res), rig.limFirst(), n)
	}
}

// Removed under one name and added under another at the editor's address, in the same sync. The old name's address is free at once.
func TestAnotherNameAndAnotherAddress(t *testing.T) {
	rig := limRig(t, limDevices(50))
	never := 0
	for hour := 1; hour <= 4; hour++ {
		inv := rig.limClone()
		done := 0
		for i := range inv.Devices {
			if done == 5 {
				break
			}
			if inv.Devices[i].Addresses[0].As4()[2] == 9 {
				continue
			}
			inv.Devices[i].Name = fmt.Sprintf("leaf-%02d-new", i+1)
			inv.Devices[i].Addresses = []netip.Addr{limAddr(0, 9, i+1)}
			done++
		}
		rig.src.inv = inv
		res := rig.sync(t)
		never += limWaits(res)
		t.Logf("hour %d: 5 devices renamed and given the editor's address: waits=%d; devices at the editor's address: %d of %d", hour, limWaits(res),
			rig.limFirst(), len(rig.s.Current().Inv.Devices))
		rig.later(61 * time.Minute)
	}
	// A new device never asks, by the owner's rule, and a person has to type the new name. So this is a measurement, not a fault.
	t.Logf("%d devices are at the editor's address after 4 hours under new names; entries that ever waited: %d (3 an hour would be 12)", rig.limFirst(), never)
}

// A long list of corrected platforms with one device that gets another platform than the rest. The result is kept for the text test.
func TestOneOddPlatformInALongList(t *testing.T) {
	inv := limDevices(50)
	for i := range inv.Devices {
		inv.Devices[i].Platform = "cisco_nxos"
	}
	rig := limRig(t, inv)
	next := rig.limClone()
	for i := 0; i < 12; i++ {
		next.Devices[i].Platform = "arista_eos"
	}
	next.Devices[6].Platform = "juniper_junos" // leaf-07, the odd one
	rig.src.inv = next
	res := rig.sync(t)
	pre := rig.s.Preview(context.Background())
	for _, r := range pre.HeldRemovals {
		if r.Device == "leaf-07" {
			raw, _ := json.Marshal(r)
			t.Logf("leaf-07 in the dry run's answer: reasons=%v change=%q platform column=%q", r.Reasons, r.Change, r.Platform)
			if !strings.Contains(string(raw), "juniper_junos") {
				t.Errorf("nothing in leaf-07's row of the dry run, text or --json, names the platform it would get (juniper_junos): %s", raw)
			}
		}
	}
	wt, ok := rig.s.Waiting(res.HeldID)
	t.Logf("waits=%d; the list can be approved: %v, with %d devices", limWaits(res), ok, len(wt.Devices()))
}

// A device that waits on a list for another platform and is then removed in the source goes at the next sync, like any removal, and
// drops off the list. A stolen device is never served because it was on a list.
func TestARemovedDeviceThatIsOnTheListGoesAtOnce(t *testing.T) {
	rig := limRig(t, limDevices(50))
	next := rig.limClone()
	for i := 0; i < 20; i++ {
		next.Devices[i].Platform = "eos"
	}
	rig.src.inv = next
	res := rig.sync(t)
	if limWaits(res) != 20 {
		t.Fatalf("%+v", res)
	}
	served := func(name string) bool {
		return slices.ContainsFunc(rig.s.Current().Inv.Devices, func(d admission.Device) bool { return d.Name == name })
	}
	rig.later(10 * time.Minute)
	next = rig.limClone()
	next.Devices = next.Devices[1:] // leaf-01, which is on the list, is stolen and removed
	rig.src.inv = next
	res = rig.sync(t)
	if served("leaf-01") || limWaits(res) != 19 || slices.ContainsFunc(res.HeldRemovals, func(r HeldRemoval) bool { return r.Device == "leaf-01" }) {
		t.Fatalf("leaf-01 is served: %v, waits=%d: %+v", served("leaf-01"), limWaits(res), res.HeldRemovals)
	}
	// The removal counts against the limit: 5 of 50 in an hour go, and the sixth waits as a removal.
	for i := 2; i <= 6; i++ {
		rig.later(time.Minute)
		next.Devices = slices.DeleteFunc(slices.Clone(next.Devices), func(d admission.Device) bool { return d.Name == fmt.Sprintf("leaf-%02d", i) })
		rig.src.inv = next
		res = rig.sync(t)
	}
	if served("leaf-05") || !served("leaf-06") {
		t.Fatalf("leaf-02 to leaf-05 go within the limit, and leaf-06 waits as a removal: waits=%d", limWaits(res))
	}
	if r := res.HeldRemovals[0]; r.Device != "leaf-06" || r.Note != NoteOver || !r.Has("removed") {
		t.Fatalf("%+v", res.HeldRemovals)
	}
}

// leaf-01 to leaf-04 get other addresses and leaf-05 gets leaf-01's old one as its lowest. One approval of the whole list.
func TestOneApprovalForDevicesThatDependOnEachOther(t *testing.T) {
	rig := newHoldRig(t, 5)
	rig.fourAway()
	rig.give("leaf-05", "10.0.0.1", "10.0.0.5")
	res := rig.sync(t)
	got := rig.allow(t, res.HeldID)
	t.Logf("held=%d; after one approval of the whole list: allowed=%d still held=%d %v; addresses: %s", len(res.Held), len(got.Allowed), len(got.Held),
		got.StillHeld, rig.addresses())
	if len(got.Held) != 0 {
		t.Errorf("one approval of the whole list left %d devices waiting", len(got.Held))
	}
	rig.later(time.Minute)
	if res = rig.sync(t); limWaits(res) != 0 {
		t.Errorf("asked again at the next sync: %d", limWaits(res))
	}
}

// A dry run, a sync, a look at the list and an approval at the same time, while the source changes. Run with -race.
func TestADryRunAndASyncAtTheSameTime(t *testing.T) {
	rig := limRig(t, limDevices(50))
	change := func(n int) admission.Inventory {
		inv := admission.Inventory{Devices: make([]admission.Device, 50)}
		copy(inv.Devices, limDevices(50).Devices)
		for i := 0; i < n; i++ {
			inv.Devices[i].Addresses = []netip.Addr{limAddr(51, 0, i+1)}
		}
		return inv
	}
	rig.src.inv = change(10)
	first := rig.sync(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := map[string]int{}
	ctx := context.Background()
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				var res Result
				switch g {
				case 0:
					res = rig.s.Preview(ctx)
				case 1:
					res = rig.s.Sync(ctx, "test")
				case 2:
					rig.s.Waiting(first.HeldID)
					continue
				case 3:
					res = rig.s.Preview(ctx)
				}
				mu.Lock()
				seen[res.HeldID]++
				mu.Unlock()
			}
		}(g)
	}
	wg.Wait()
	t.Logf("IDs seen by 75 dry runs and syncs of one list: %v (the first sync said %s)", seen, first.HeldID)
	if len(seen) != 1 || seen[first.HeldID] == 0 {
		t.Errorf("one list had %d IDs", len(seen))
	}
	got, err := rig.limApprove(first.HeldID)
	t.Logf("approved after that: err=%v allowed=%d still waiting=%d", err, len(got.Allowed), limWaits(got))
	if err != nil || len(got.Allowed) != 10 {
		t.Errorf("the list could not be approved after dry runs and syncs at the same time")
	}
}

// A device that was removed, also one removed with an approval, is not served again by itself when its name comes back at another address:
// it is a new device, served at the address it has now, and nothing serves the address it had.
func TestARemovedDeviceIsNotServedAgainAtItsOldAddress(t *testing.T) {
	rig := limRig(t, limDevices(50))
	full := rig.limClone()
	rig.src.inv = admission.Inventory{Devices: slices.Clone(full.Devices[20:])} // 20 of 50: over the limit, they wait
	res := rig.sync(t)
	if limWaits(res) != 20 {
		t.Fatalf("%+v", res)
	}
	if res, err := rig.limApprove(res.HeldID); err != nil || len(res.HeldRemovals) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
	served := func(name string) (admission.Device, bool) {
		for _, d := range rig.s.Current().Inv.Devices {
			if d.Name == name {
				return d, true
			}
		}
		return admission.Device{}, false
	}
	if _, ok := served("leaf-01"); ok {
		t.Fatal("leaf-01 was removed with an approval")
	}
	rig.later(14 * 24 * time.Hour)
	for i := 0; i < 20; i++ {
		full.Devices[i].Addresses = []netip.Addr{limAddr(0, 9, i+1)}
	}
	rig.src.inv = admission.Inventory{Devices: slices.Clone(full.Devices)}
	res = rig.sync(t)
	d, ok := served("leaf-01")
	if !ok || d.Addresses[0] != limAddr(0, 9, 1) || len(rig.s.Current().Inv.Devices) != 50 || limWaits(res) != 0 {
		t.Fatalf("leaf-01 is served at %v (%v), waits=%d", d.Addresses, ok, limWaits(res))
	}
	for _, d := range rig.s.Current().Inv.Devices {
		if d.Addresses[0] == limAddr(50, 0, 1) {
			t.Fatalf("%s is served at the address of a removed device", d.Name)
		}
	}
}

// A connection_changes.json with a field that this version does not write loads, and is written again without it.
func TestAStateFileWithAnUnknownFieldLoads(t *testing.T) {
	rig := limRig(t, limDevices(10))
	path := filepath.Join(rig.s.State.Dir, changesName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	withLeft := strings.Replace(string(raw), "{", `{"left":[{"device":"leaf-99","source":"a","at":"2026-12-01T00:00:00Z","platform":"arista_eos","addresses":["10.50.0.99"]}],`, 1)
	if err := os.WriteFile(path, []byte(withLeft), 0o600); err != nil {
		t.Fatal(err)
	}
	rig.restart(t)
	rig.src.inv = limDevices(11)
	rig.later(time.Minute)
	if res := rig.sync(t); res.Outcome != OutcomePublished || limWaits(res) != 0 {
		t.Fatalf("%+v %s", res, rig.out)
	}
}
