package inventory

import (
	"errors"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
)

// A source that answers with no device although it gave some is not a removal of all of them: it counts as a source that can't be
// read. Its devices stay and the other sources go on. To retire a source, take it out of port49-inventory.yaml.
func TestASourceThatSuddenlyHasNoDeviceIsNotARemovalOfThemAll(t *testing.T) {
	rig := newUnreadRig(t)
	rig.later(12 * time.Minute)
	rig.b.inv = admission.Inventory{}
	rig.src.inv = at("room", 11) // a gets a device beside it
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || !rig.has("leaf-11") || !rig.has("spine-01") || !rig.has("spine-10") || rig.failing() != 1 {
		t.Fatalf("%+v, failing %v\n%s", res, rig.failing(), rig.out)
	}
	if len(res.Unread) != 1 || res.Unread[0].Source != "b" || res.Unread[0].Devices != 10 {
		t.Fatalf("%+v", res.Unread)
	}
	for _, part := range []string{"it answered with no device, and port49 has 10 devices from it, so nothing of it is removed",
		"If it is gone for good, take it out of port49-inventory.yaml"} {
		if !strings.Contains(rig.out.String()+res.Unread[0].Message, part) {
			t.Errorf("want %q:\n%s%s", part, rig.out, res.Unread[0].Message)
		}
	}
	// After a restart, with the source still empty.
	rig.again(t, 10*time.Minute)
	if res := rig.sync(t); !rig.has("spine-05") || res.Outcome == OutcomeFailed && len(res.Unread) == 0 {
		t.Fatalf("after a restart: %+v\n%s", res, rig.out)
	}
	// It answers again, with fewer devices: that is a removal, judged as any other.
	rig.b.inv = spines(10)
	if res := rig.sync(t); res.Outcome == OutcomeFailed || rig.failing() != 0 {
		t.Fatalf("b answers: %+v failing %v", res, rig.failing())
	}
}

// With no other source there is nothing to publish.
func TestASingleSourceThatSuddenlyHasNoDeviceFailsTheSync(t *testing.T) {
	rig := newHoldRig(t, 10)
	seq := rig.s.Current().Doc.Sequence
	rig.src.inv = admission.Inventory{}
	res := rig.sync(t)
	if res.Outcome != OutcomeFailed || rig.s.Current().Doc.Sequence != seq || len(rig.s.Current().Inv.Devices) != 10 ||
		!strings.Contains(res.Reason, "it answered with no device") {
		t.Fatalf("%+v\n%s", res, rig.out)
	}
}

// A source that never gave a device may stay empty, and one with only withheld devices is not empty.
func TestAnEmptySourceThatNeverGaveADeviceAndOneWithOnlyWithheldDevicesAreFine(t *testing.T) {
	rig := newHoldRig(t, 10)
	c := &memSource{name: "c"}
	rig.s.Sources = append(rig.s.Sources, c)
	rig.src.inv = at("room", 11)
	if res := rig.sync(t); res.Outcome != OutcomePublished || testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 0 {
		t.Fatalf("a new source with no device: %+v\n%s", res, rig.out)
	}
	c.inv = admission.Inventory{Devices: []admission.Device{deviceNamed("c-01", "10.9.0.1")}}
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("c gets a device: %+v\n%s", res, rig.out)
	}
	c.inv = admission.Inventory{Withheld: []admission.Withheld{{Device: deviceNamed("c-01", "10.9.0.1"), Fields: []string{"platform"}}}}
	if res := rig.sync(t); testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 0 || strings.Contains(rig.out.String(), "answered with no device") {
		t.Fatalf("a source with only withheld devices is empty: %+v\n%s", res, rig.out)
	}
}

func deviceNamed(name, addr string) admission.Device {
	d := devices(1).Devices[0]
	d.Name = name
	d.Addresses = nil
	d.Addresses = append(d.Addresses, netip.MustParseAddr(addr))
	return d
}

// Every device of a source moves to another one, and the first is left empty: nothing is lost, and the sync publishes.
func TestAllDevicesMovingToAnotherSourcePublishes(t *testing.T) {
	rig := newUnreadRig(t)
	rig.later(12 * time.Minute)
	rig.b.inv = admission.Inventory{}
	moved := spines(10)
	rig.src.inv = admission.Inventory{Devices: append(slices.Clone(at("room", 10).Devices), moved.Devices...)}
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || !rig.has("spine-01") || !rig.has("spine-10") || len(res.HeldRemovals) != 0 {
		t.Fatalf("%+v\n%s", res, rig.out)
	}
	// And the next sync, with b still empty, goes on the same way.
	rig.later(12 * time.Minute)
	if res := rig.sync(t); res.Outcome == OutcomeFailed || res.Outcome == OutcomeRefused || !rig.has("spine-05") {
		t.Fatalf("the next sync: %+v\n%s", res, rig.out)
	}
}

// Only some of the devices move: those that nobody gives stay as they were, and the moved ones are not there twice.
func TestSomeDevicesMovingFromAnEmptiedSourceLeavesTheOthersAsTheyWere(t *testing.T) {
	rig := newUnreadRig(t)
	rig.later(12 * time.Minute)
	rig.b.inv = admission.Inventory{}
	moved := spines(10)
	rig.src.inv = admission.Inventory{Devices: append(slices.Clone(at("room", 10).Devices), moved.Devices[:4]...)}
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || !rig.has("spine-01") || !rig.has("spine-04") || !rig.has("spine-10") || len(res.HeldRemovals) != 0 {
		t.Fatalf("%+v\n%s", res, rig.out)
	}
	if strings.Contains(res.Reason, "more than one") {
		t.Fatal(res.Reason)
	}
}

// A source that can't be read for another reason still keeps its old answer, and the names that two sources have are refused as before.
func TestADeviceThatBothAFailingSourceAndAnotherHaveIsStillRefused(t *testing.T) {
	rig := newUnreadRig(t)
	rig.later(12 * time.Minute)
	rig.b.err = errors.New("connection refused")
	moved := spines(10)
	rig.src.inv = admission.Inventory{Devices: append(slices.Clone(at("room", 10).Devices), moved.Devices[:2]...)}
	if res := rig.sync(t); res.Outcome != OutcomeRefused {
		t.Fatalf("%+v\n%s", res, rig.out)
	}
}

// A source that answers again is judged as any: the names that two sources give are refused once it gives its devices back.
func TestASourceThatAnswersAgainIsNoLongerTreatedAsMoved(t *testing.T) {
	rig := newUnreadRig(t)
	rig.later(12 * time.Minute)
	rig.b.inv = admission.Inventory{}
	rig.src.inv = admission.Inventory{Devices: append(slices.Clone(at("room", 10).Devices), spines(10).Devices...)}
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("the move: %+v", res)
	}
	rig.later(12 * time.Minute)
	rig.b.inv = spines(10)
	if res := rig.sync(t); res.Outcome != OutcomeRefused {
		t.Fatalf("both sources give spine-01 again, so port49 can't tell them apart: %+v", res)
	}
}

// A device that comes from another source passes only with the same address, transport and key; with another address it waits, whatever the count.
func TestADeviceThatMovesToAnotherSourceWithAnotherAddressWaits(t *testing.T) {
	rig := newUnreadRig(t)
	rig.later(12 * time.Minute)
	rig.b.inv = admission.Inventory{}
	moved := spines(10)
	moved.Devices[0].Addresses = []netip.Addr{netip.MustParseAddr("10.77.0.1")} // spine-01 comes from a with another address
	rig.src.inv = admission.Inventory{Devices: append(slices.Clone(at("room", 10).Devices), moved.Devices...)}
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || heldNames(res) != "spine-01" || res.HeldRemovals[0].How != HowMoved {
		t.Fatalf("%+v\n%s", res, rig.out)
	}
	if !strings.Contains(res.HeldRemovals[0].Why, "spine-01 would come from a instead of b, with another address") {
		t.Fatalf("%s", res.HeldRemovals[0].Why)
	}
	if got := devicesByName(rig.s.Current().Inv)["spine-01"].Addresses[0].String(); got != "10.1.0.1" {
		t.Fatalf("spine-01 has %s in force, the old address was to stay", got)
	}
	if !strings.Contains(rig.out.String(), "now come from another source: spine-02 (from b to a)") {
		t.Fatalf("the log names the others:\n%s", rig.out)
	}
	rig.later(time.Minute)
	if last := rig.allow(t, res.HeldID); last.Approval != ApprovalDone || len(last.HeldRemovals) != 0 {
		t.Fatalf("%+v", last)
	}
	if got := devicesByName(rig.s.Current().Inv)["spine-01"].Addresses[0].String(); got != "10.77.0.1" {
		t.Fatalf("approved, spine-01 has %s", got)
	}
}
