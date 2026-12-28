package inventory

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
)

// moveAllToB moves every device of the first source to b, with change applied to each, and leaves the first source with none. A second source comes with
// a restart, and after one the service has no answer of the first source to go on with.
func moveAllToB(t *testing.T, rig *unreadRig, restart bool, change func(d *admission.Device)) Result {
	t.Helper()
	moved := slices.Clone(rig.src.inv.Devices)
	for i := range moved {
		change(&moved[i])
	}
	rig.src.inv = admission.Inventory{}
	rig.b.inv = admission.Inventory{Devices: append(slices.Clone(rig.b.inv.Devices), moved...)}
	rig.later(2 * time.Hour)
	if restart {
		sources := rig.s.Sources
		rig.restart(t)
		rig.s.Sources = sources
	}
	return rig.sync(t)
}

// A full move: the devices with the same connection go over without anyone, and the one with another connection, or with a loss, waits as it was.
func TestAMoveOfEveryDeviceAsksAboutTheOneThatChanged(t *testing.T) {
	for _, restart := range []bool{false, true} {
		for name, c := range map[string]struct {
			change func(d *admission.Device)
			reason string
		}{
			"another address":   {func(d *admission.Device) { d.Addresses = []netip.Addr{netip.MustParseAddr("10.88.0.2")} }, ReasonAddress},
			"another transport": {func(d *admission.Device) { d.Transport = admission.TransportTLS }, ReasonTransport},
			"no address":        {func(d *admission.Device) { d.Addresses = nil }, bundle.NoAddress},
			"no site":           {func(d *admission.Device) { d.Attributes = nil }, AttributeLost},
			"nothing else":      {func(*admission.Device) {}, ""},
		} {
			t.Run(name+map[bool]string{true: " after a restart"}[restart], func(t *testing.T) {
				rig := newUnreadRig(t)
				was := devicesByName(rig.s.Current().Inv)["leaf-02"]
				res := moveAllToB(t, rig, restart, func(d *admission.Device) {
					if d.Name == "leaf-02" {
						c.change(d)
					}
				})
				if res.Outcome != OutcomePublished {
					t.Fatalf("%s %s", res.Outcome, res.Reason)
				}
				if c.reason == "" {
					if len(res.HeldRemovals)+len(res.Held) != 0 || rwSource(rig.s.Current(), "leaf-02") != "b" {
						t.Fatalf("a move that changes nothing else waits: %s", rwWaits(res))
					}
					return
				}
				if len(res.HeldRemovals) != 1 || res.HeldRemovals[0].Device != "leaf-02" || !strings.Contains(strings.Join(res.HeldRemovals[0].Reasons, " "), c.reason) {
					t.Fatalf("want leaf-02 alone, for %s: %s", c.reason, rwWaits(res))
				}
				if now := devicesByName(rig.s.Current().Inv)["leaf-02"]; rwSay(now) != rwSay(was) {
					t.Fatalf("leaf-02 waits and isn't as it was: %s, was %s", rwSay(now), rwSay(was))
				}
				if rwSource(rig.s.Current(), "leaf-03") != "b" {
					t.Fatal("leaf-03 changed nothing and didn't go over")
				}
			})
		}
	}
}

// Devices without an address are known by name alone. One that moved is one device, not two records that rule each other out.
func TestAMoveOfDevicesWithoutAnAddressRemovesNone(t *testing.T) {
	for _, restart := range []bool{false, true} {
		rig := newUnreadRig(t)
		for i := range rig.src.inv.Devices {
			if i >= 5 {
				rig.src.inv.Devices[i].Addresses = nil
			}
		}
		if res := rig.sync(t); res.HeldID != "" {
			if done := rig.allow(t, res.HeldID); done.HeldID != "" {
				t.Fatalf("%s", rwWaits(done))
			}
		}
		res := moveAllToB(t, rig, restart, func(*admission.Device) {})
		for _, l := range res.WithoutAddress {
			if strings.HasPrefix(l, "source a:") {
				t.Fatalf("restart %v: the source it left still has it in the list of devices without an address: %s", restart, l)
			}
		}
		if len(res.WithoutAddress) != 5 {
			t.Fatalf("restart %v: %d devices without an address, want 5: %v", restart, len(res.WithoutAddress), res.WithoutAddress)
		}
		if res.Outcome != OutcomePublished || len(res.HeldRemovals)+len(res.Held)+len(res.LeftOut) != 0 {
			t.Fatalf("restart %v: %s, waits %s, left out %v", restart, res.Outcome, rwWaits(res), res.LeftOut)
		}
		for _, name := range []string{"leaf-02", "leaf-08"} {
			if got := rwSource(rig.s.Current(), name); got != "b" {
				t.Fatalf("restart %v: %s is under %q, want b", restart, name, got)
			}
		}
	}
}

// The device of a full move that waits can be approved while the source it left answers with none, also when the service has had no other
// answer from that source since its start. If the source can't be reached, the approval fails and nothing changes.
func TestTheWaitingDeviceOfAFullMoveCanBeApproved(t *testing.T) {
	for _, restart := range []bool{false, true} {
		for _, again := range []bool{false, true} { // a second restart, between the list and the approval
			t.Run(map[bool]string{true: "restart", false: "running"}[restart]+map[bool]string{true: ", then another", false: ""}[again], func(t *testing.T) {
				rig := newUnreadRig(t)
				res := moveAllToB(t, rig, restart, func(d *admission.Device) {
					if d.Name == "leaf-02" {
						d.Addresses = []netip.Addr{netip.MustParseAddr("10.88.0.2")}
					}
				})
				if res.HeldID == "" {
					t.Fatalf("nothing waits: %s %s", res.Outcome, res.Reason)
				}
				// leaf-02 is as it was before, which after a restart comes from the bundle: port49d has to know, for the time after a restore.
				if got := slices.Contains(rig.s.Current().Doc.UnreadSources, "a"); got != restart {
					t.Fatalf("while a device of source a waits, the bundle names a as filled in: %v, want %v", got, restart)
				}
				rig.later(time.Minute)
				if again {
					sources := rig.s.Sources
					rig.restart(t)
					rig.s.Sources = sources
				}
				before := rwSay(devicesByName(rig.s.Current().Inv)["leaf-02"])
				rig.src.err = errors.New("down")
				if down := rig.allow(t, res.HeldID); down.Outcome != OutcomeFailed || rwSay(devicesByName(rig.s.Current().Inv)["leaf-02"]) != before {
					t.Fatalf("source a can't be reached, and the approval went on: %s %s", down.Outcome, down.Reason)
				}
				rig.src.err = nil
				rig.later(time.Minute)
				done := rig.allow(t, res.HeldID)
				if done.Approval != ApprovalDone || len(done.HeldRemovals)+len(done.Held) != 0 {
					t.Fatalf("%s %q, waits %s: %s", done.Outcome, done.Approval, rwWaits(done), done.Reason)
				}
				if got := rwSay(devicesByName(rig.s.Current().Inv)["leaf-02"]); !strings.Contains(got, "10.88.0.2") || rwSource(rig.s.Current(), "leaf-02") != "b" {
					t.Fatalf("approved, and in force is %s under %q", got, rwSource(rig.s.Current(), "leaf-02"))
				}
				// Nothing is under source a any more, so nothing says that its devices are as they were, and the same approval again changes nothing.
				if len(done.Unread) != 0 || len(rig.s.Current().Doc.UnreadSources) != 0 {
					t.Fatalf("every device moved, and source a is still named: %+v, bundle %v", done.Unread, rig.s.Current().Doc.UnreadSources)
				}
				raw := rig.s.Current().Raw
				rig.later(time.Minute)
				if twice := rig.allow(t, res.HeldID); twice.Outcome != OutcomeUnchanged || !bytes.Equal(raw, rig.s.Current().Raw) {
					t.Fatalf("the same approval again: %s %s", twice.Outcome, twice.Reason)
				}
			})
		}
	}
}

// While a device of a full move waits, the service still has the earlier list of the source it left. A device that is removed from its new source,
// such as a stolen one, must not come back from there.
func TestADeviceRemovedFromItsNewSourceDoesNotComeBackFromTheOldOne(t *testing.T) {
	for _, restart := range []bool{false, true} {
		for _, readdressed := range []bool{false, true} { // its address changed in the new source after the move
			t.Run(fmt.Sprintf("restart %v, another address first %v", restart, readdressed), func(t *testing.T) {
				rig := newUnreadRig(t)
				res := moveAllToB(t, rig, restart, func(d *admission.Device) {
					if d.Name == "leaf-02" {
						d.Addresses = []netip.Addr{netip.MustParseAddr("10.88.0.2")}
					}
				})
				if len(res.HeldRemovals) != 1 || rwSource(rig.s.Current(), "leaf-05") != "b" {
					t.Fatalf("want leaf-02 to wait and leaf-05 under b: %s", rwWaits(res))
				}
				if readdressed {
					rig.b.inv.Devices = slices.Clone(rig.b.inv.Devices)
					for i := range rig.b.inv.Devices {
						if rig.b.inv.Devices[i].Name == "leaf-05" {
							rig.b.inv.Devices[i].Addresses = []netip.Addr{netip.MustParseAddr("10.88.0.5")}
						}
					}
					rig.later(2 * time.Hour)
					rig.sync(t)
					if got := rwSay(devicesByName(rig.s.Current().Inv)["leaf-05"]); !strings.Contains(got, "10.88.0.5") {
						t.Fatalf("the new address of leaf-05 is not in force: %s", got)
					}
				}
				rig.b.inv.Devices = slices.DeleteFunc(slices.Clone(rig.b.inv.Devices), func(d admission.Device) bool { return d.Name == "leaf-05" })
				rig.later(2 * time.Hour)
				res = rig.sync(t)
				if rig.inForce("leaf-05") || len(res.HeldRemovals) != 1 || res.HeldRemovals[0].Device != "leaf-02" {
					t.Fatalf("%s: leaf-05 was removed from b and is in force: %v, under %q; waiting: %s", res.Outcome, rig.inForce("leaf-05"),
						rwSource(rig.s.Current(), "leaf-05"), rwWaits(res))
				}
				rig.later(time.Minute)
				if done := rig.allow(t, res.HeldID); done.Approval != ApprovalDone || rig.inForce("leaf-05") {
					t.Fatalf("the approval of leaf-02: %s %q %s, leaf-05 in force: %v", done.Outcome, done.Approval, done.Reason, rig.inForce("leaf-05"))
				}
			})
		}
	}
}
