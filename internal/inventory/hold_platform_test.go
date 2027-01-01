package inventory

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
)

// platforms gives the devices leaf-from..leaf-to the platform name in the source.
func (r *holdRig) platforms(from, to int, name string) {
	inv := admission.Inventory{Devices: slices.Clone(r.src.inv.Devices)}
	for i := from; i <= to; i++ {
		inv.Devices[i-1].Platform = name
	}
	r.src.inv = inv
}

func (r *holdRig) platformOf(t *testing.T, i int) string {
	t.Helper()
	return r.device(t, fmt.Sprintf("leaf-%02d", i)).Platform
}

// More than a tenth of a source's devices that go from a platform port49 knows to another one wait, known or not.
func TestMoreThanATenthChangingPlatformWaits(t *testing.T) {
	for _, to := range []string{"arista", "cisco_iosxe"} {
		rig := newHoldRig(t, 20)
		rig.platforms(1, 3, to)
		res := rig.sync(t)
		if len(res.HeldRemovals) != 3 || res.HeldID == "" || rig.platformOf(t, 1) != "arista_eos" || len(res.Held) != 0 {
			t.Fatalf("to %s: %+v", to, res)
		}
		if r := res.HeldRemovals[0]; !r.Has(PlatformChanged) || r.Note != NoteOver || r.PlatformNow != to || !strings.Contains(r.WhyOf(PlatformChanged), "3 of 20 devices of source a would get another platform: 3 to "+to+" (leaf-01, leaf-02, leaf-03)") {
			t.Errorf("%+v", r)
		}
	}
}

// A tenth does not wait, and one of a short list does not either.
func TestATenthChangingPlatformGoesThrough(t *testing.T) {
	rig := newHoldRig(t, 20)
	rig.platforms(1, 2, "arista")
	if res := rig.sync(t); len(res.HeldRemovals) != 0 || rig.platformOf(t, 2) != "arista" {
		t.Fatalf("%+v", res)
	}
	rig = newHoldRig(t, 5)
	rig.platforms(1, 1, "arista")
	if res := rig.sync(t); len(res.HeldRemovals) != 0 || rig.platformOf(t, 1) != "arista" {
		t.Fatalf("%+v", res)
	}
}

// Devices that change within the hour count together, as removals do.
func TestPlatformChangesWithinTheHourCountTogether(t *testing.T) {
	rig := newHoldRig(t, 20)
	rig.platforms(1, 2, "arista")
	if res := rig.sync(t); len(res.HeldRemovals) != 0 {
		t.Fatalf("%+v", res)
	}
	rig.later(10 * time.Minute)
	rig.platforms(3, 3, "arista")
	if res := rig.sync(t); len(res.HeldRemovals) != 1 || res.HeldRemovals[0].Device != "leaf-03" || rig.platformOf(t, 3) != "arista_eos" {
		t.Fatalf("%+v", res)
	}
	rig.later(2 * time.Hour)
}

// An unknown platform that becomes a known one is a correction: it asks nothing, for any number of devices. This is also what the first
// sync after an update sees where the records in force have a name that the service now translates.
func TestAnUnknownPlatformBecomingKnownAsksNothing(t *testing.T) {
	rig := newHoldRig(t, 20)
	rig.s.MaxRemovedPercent = 100 // the names that were in force are set up without the limit
	rig.platforms(1, 20, "arista")
	rig.sync(t)
	rig.s.MaxRemovedPercent = 10
	rig.later(2 * time.Hour)
	rig.platforms(1, 20, "arista_eos")
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || len(res.HeldRemovals)+len(res.Held) != 0 || rig.platformOf(t, 1) != "arista_eos" {
		t.Fatalf("%+v", res)
	}
	rig.restart(t)
	if res = rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.HeldRemovals)+len(res.Held) != 0 {
		t.Fatalf("%+v", res)
	}
}

// Between two unknown platforms nothing is known to be lost.
func TestOneUnknownPlatformForAnotherAsksNothing(t *testing.T) {
	rig := newHoldRig(t, 20)
	rig.s.MaxRemovedPercent = 100 // the names that were in force are set up without the limit
	rig.platforms(1, 20, "arista")
	rig.sync(t)
	rig.s.MaxRemovedPercent = 10
	rig.later(2 * time.Hour)
	rig.platforms(1, 20, "arista-old")
	if res := rig.sync(t); len(res.HeldRemovals) != 0 {
		t.Fatalf("%+v", res)
	}
}

// A new site or role is not held: it is the policy's grants that follow it.
func TestANewSiteOrRoleOnEveryDeviceIsNotHeldForItsPlatform(t *testing.T) {
	rig := newHoldRig(t, 20)
	inv := admission.Inventory{Devices: slices.Clone(rig.src.inv.Devices)}
	for i := range inv.Devices {
		inv.Devices[i].Attributes = map[string]string{"site": "room", "role": "edge"}
	}
	rig.src.inv = inv
	if res := rig.sync(t); res.Outcome != OutcomePublished || len(res.HeldRemovals)+len(res.Held) != 0 {
		t.Fatalf("%+v", res)
	}
}

// New devices need no approval, whatever their platform.
func TestNewDevicesWithAnyPlatformAreNotHeld(t *testing.T) {
	rig := newHoldRig(t, 20)
	more := at("room", 40)
	for i := 20; i < 40; i++ {
		more.Devices[i].Platform = "arista"
	}
	rig.src.inv = more
	if res := rig.sync(t); res.Outcome != OutcomePublished || len(res.HeldRemovals)+len(res.Held) != 0 || !rig.inForce("leaf-40") {
		t.Fatalf("%+v", res)
	}
}

// Both limits passed at once give one list, and one approval lets all of it through. The one that waits still serves what was published.
func TestPlatformAndAddressChangesAreOneListAndOneApproval(t *testing.T) {
	rig := newHoldRig(t, 20)
	rig.platforms(1, 3, "arista")
	for i := 11; i <= 14; i++ {
		rig.give(fmt.Sprintf("leaf-%02d", i), addr("9.0.0", i), addr("10.0.0", i))
	}
	res := rig.sync(t)
	if len(res.HeldRemovals) != 3 || len(res.Held) == 0 || res.HeldID == "" {
		t.Fatalf("%+v", res)
	}
	for _, want := range []string{"give another platform to leaf-01, leaf-02, leaf-03", "change leaf-11", "leaf-11 would get address 10.0.0.11 → 9.0.0.11, 10.0.0.11",
		"One that sends from an address it loses can't log in after you approve, until you change it", "--approve " + res.HeldID} {
		if !strings.Contains(res.HeldSummary, want) {
			t.Errorf("want %q in %q", want, res.HeldSummary)
		}
	}
	if rig.platformOf(t, 1) != "arista_eos" || rig.s.Current() == nil {
		t.Fatal("what was published is not served")
	}
	again := rig.sync(t)
	if again.HeldID != res.HeldID {
		t.Fatalf("one list, one ID: %s %s", res.HeldID, again.HeldID)
	}
	if after := rig.allow(t, res.HeldID); len(after.Held)+len(after.HeldRemovals) != 0 || rig.platformOf(t, 1) != "arista" {
		t.Fatalf("%+v", after)
	}
	rig.later(time.Minute)
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.HeldRemovals)+len(res.Held) != 0 {
		t.Fatalf("asked again: %+v", res)
	}
}

// The words of the list say what changed, on how many devices, with examples, what an approval does, and the command.
func TestThePlatformApprovalTextSaysWhatChanged(t *testing.T) {
	rig := newHoldRig(t, 20)
	rig.platforms(1, 4, "arista")
	res := rig.sync(t)
	why := res.HeldRemovals[0].WhyOf(PlatformChanged)
	for _, want := range []string{"4 of 20 devices of source a would get another platform: 4 to arista"} {
		if !strings.Contains(why, want) {
			t.Errorf("want %q in %q", want, why)
		}
	}
	for _, want := range []string{"give another platform to leaf-01", "After an approval port49 answers each by its new platform", "platform_aliases in port49-inventory.yaml",
		"--approve " + res.HeldID, "--device NAME"} {
		if !strings.Contains(res.HeldSummary, want) {
			t.Errorf("want %q in %q", want, res.HeldSummary)
		}
	}
}
