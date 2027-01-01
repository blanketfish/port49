package inventory

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

// moveSpines has a give spine-01..spine-n with edit applied, and b nothing: the devices move from b to a.
func moveSpines(t *testing.T, n int, edit func(i int, d *admission.Device)) (*unreadRig, Result) {
	t.Helper()
	rig := newUnreadRig(t)
	rig.later(12 * time.Minute)
	moved := spines(10)
	for i := 0; i < n; i++ {
		edit(i, &moved.Devices[i])
	}
	rig.b.inv = admission.Inventory{Devices: moved.Devices[n:]}
	rig.src.inv = admission.Inventory{Devices: append(slices.Clone(at("room", 10).Devices), moved.Devices[:n]...)}
	return rig, rig.sync(t)
}

// Rule 4: a device from another source passes only if its address list is the same, none more, none fewer, not empty; it passes with
// new attributes, which is the normal move to NetBox.
func TestADeviceFromAnotherSourcePassesOnlyWithTheSameAddressList(t *testing.T) {
	two := func(d *admission.Device) {
		d.Addresses = []netip.Addr{netip.MustParseAddr("10.1.0.1"), netip.MustParseAddr("10.1.1.1")}
	}
	for _, c := range []struct {
		name  string
		first func(d *admission.Device) // what b gave before
		edit  func(d *admission.Device) // what a gives now
		waits bool
	}{
		{"the same record", func(*admission.Device) {}, func(*admission.Device) {}, false},
		{"new attributes", func(*admission.Device) {}, func(d *admission.Device) {
			d.Attributes = map[string]string{"site": "room", "rack": "r7", "owner": "net"}
		}, false},
		{"the same two addresses in another order", two, func(d *admission.Device) {
			d.Addresses = []netip.Addr{netip.MustParseAddr("10.1.1.1"), netip.MustParseAddr("10.1.0.1")}
		}, false},
		{"one address more", func(*admission.Device) {}, func(d *admission.Device) {
			d.Addresses = append(slices.Clone(d.Addresses), netip.MustParseAddr("10.66.0.1"))
		}, true},
		{"one address fewer", two, func(d *admission.Device) { d.Addresses = d.Addresses[:1] }, true},
		{"another address", func(*admission.Device) {}, func(d *admission.Device) { d.Addresses = []netip.Addr{netip.MustParseAddr("10.77.0.1")} }, true},
		{"no address", func(*admission.Device) {}, func(d *admission.Device) { d.Addresses = nil }, true},
		{"another transport", func(*admission.Device) {}, func(d *admission.Device) { d.Transport = admission.TransportTLS }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			rig := newUnreadRig(t)
			rig.b.inv.Devices[0].Addresses = nil
			c.first(&rig.b.inv.Devices[0])
			if len(rig.b.inv.Devices[0].Addresses) == 0 {
				rig.b.inv.Devices[0].Addresses = spines(1).Devices[0].Addresses
			}
			rig.later(12 * time.Minute)
			if res := rig.sync(t); res.Outcome != OutcomePublished && res.Outcome != OutcomeUnchanged {
				t.Fatalf("%+v", res)
			}
			moved := rig.b.inv.Devices[0]
			moved.Attributes = map[string]string{"site": "room"}
			c.edit(&moved)
			rig.b.inv = admission.Inventory{Devices: rig.b.inv.Devices[1:]}
			rig.src.inv = admission.Inventory{Devices: append(slices.Clone(at("room", 10).Devices), moved)}
			rig.later(12 * time.Minute)
			res := rig.sync(t)
			if got := len(res.HeldRemovals) == 1 && res.HeldRemovals[0].Device == "spine-01"; got != c.waits {
				t.Fatalf("waits %v, want %v: %+v\n%s", got, c.waits, res.HeldRemovals, rig.out)
			}
			if !c.waits && bundle.AddressList(devicesByName(rig.s.Current().Inv)["spine-01"].Addresses) != bundle.AddressList(moved.Addresses) {
				t.Errorf("it passed, so its record is in force: %+v", devicesByName(rig.s.Current().Inv)["spine-01"])
			}
		})
	}
}

// Rule 4: a device that moves and loses an attribute that a scope names waits too, whatever the count.
func TestADeviceThatMovesAndLosesAnAttributeWaits(t *testing.T) {
	rig := newMoveRig(t, guardedPolicy("", true), at("room", 40))
	moved := rig.src.inv.Devices[0]
	moved.Attributes = map[string]string{}
	rig.src.inv = admission.Inventory{Devices: rig.src.inv.Devices[1:]}
	rig.b.inv = admission.Inventory{Devices: []admission.Device{moved}}
	rig.later(time.Minute)
	res := rig.sync(t)
	if len(res.HeldRemovals) != 1 || !slices.Equal(res.HeldRemovals[0].Reasons, []string{"attribute_lost", "moved"}) || res.HeldRemovals[0].Note != NoteMoved {
		t.Fatalf("%+v\n%s", res.HeldRemovals, rig.out)
	}
}

// Rule 5: two steps are accepted. The move with the same record passes; a later change of address is then an ordinary change of the new source.
func TestAMoveAndThenAnotherAddressAreTwoOrdinarySteps(t *testing.T) {
	rig, res := moveSpines(t, 1, func(int, *admission.Device) {})
	if len(res.HeldRemovals) != 0 || !rig.has("spine-01") || !slices.Contains(rig.s.Current().Doc.Sources["a"], "spine-01") {
		t.Fatalf("the move: %+v\n%s", res, rig.out)
	}
	rig.later(12 * time.Minute)
	next := admission.Inventory{Devices: slices.Clone(rig.src.inv.Devices)}
	next.Devices[10].Addresses = []netip.Addr{netip.MustParseAddr("10.77.0.1")}
	rig.src.inv = next
	res = rig.sync(t)
	if len(res.HeldRemovals) != 0 || len(res.Held) != 0 || devicesByName(rig.s.Current().Inv)["spine-01"].Addresses[0].String() != "10.77.0.1" {
		t.Fatalf("the new source's normal limits: %+v\n%s", res, rig.out)
	}
}

// Rule 6: a device that waits counts in no hourly count: not the removals, not the losses, not the changes of address, key or transport.
func TestADeviceThatWaitsCountsInNoHourlyCount(t *testing.T) {
	// Removals: five of 40 wait; one more goes within the limit, as if they were not there.
	rig := newHoldRig(t, 40)
	rig.src.inv = at("room", 35)
	if res := rig.sync(t); len(res.HeldRemovals) != 5 {
		t.Fatalf("%+v", res)
	}
	rig.later(2 * time.Hour)
	rig.src.inv = admission.Inventory{Devices: at("room", 35).Devices[1:]}
	if res := rig.sync(t); len(res.HeldRemovals) != 5 || rig.inForce("leaf-01") {
		t.Fatalf("one more of 40 goes: %d wait, leaf-01 in force %v\n%s", len(res.HeldRemovals), rig.inForce("leaf-01"), rig.out)
	}
	// Losses: eleven of 100 wait; one more, two hours later, is alone and goes.
	lost := lostRig(t, siteSyncPolicy, inSite(100, 0, ""))
	now := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)
	lost.s.Now = func() time.Time { return now }
	lost.src.inv = setAttr(lost.src.inv, "site", "", upto(11)...)
	if res := lost.sync(t); len(res.HeldRemovals) != 11 {
		t.Fatalf("%d wait\n%s", len(res.HeldRemovals), lost.out)
	}
	now = now.Add(2 * time.Hour)
	lost.src.inv = setAttr(lost.src.inv, "site", "", 11)
	res := lost.sync(t)
	if len(res.HeldRemovals) != 11 || devicesByName(lost.s.Current().Inv)["leaf-12"].Attributes["site"] != "" {
		t.Fatalf("one more of 100 loses its site and goes: %d wait\n%s", len(res.HeldRemovals), lost.out)
	}
	// Changes: three moved devices wait with another address; three ordinary changes still pass the limit of three.
	u, first := moveSpines(t, 3, func(i int, d *admission.Device) {
		d.Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 77, 0, byte(i + 1)})}
	})
	if len(first.HeldRemovals) != 3 {
		t.Fatalf("%+v", first)
	}
	next := admission.Inventory{Devices: slices.Clone(u.src.inv.Devices)}
	for i := 0; i < 3; i++ {
		next.Devices[i].Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 55, 0, byte(i + 1)})}
	}
	u.src.inv = next
	u.later(time.Minute)
	if res := u.sync(t); len(res.Held) != 0 || devicesByName(u.s.Current().Inv)["leaf-03"].Addresses[0].String() != "10.55.0.3" {
		t.Fatalf("three changes next to three waiting devices: held %d\n%s", len(res.Held), u.out)
	}
}

// Rule 8: a source that answers in this very sync with no device excuses the approval of the devices that moved from it, and nothing else.
func TestAnEmptiedSourceExcusesOnlyTheApprovalOfDevicesThatMovedFromIt(t *testing.T) {
	// The moved devices are approved while b answers with nothing.
	rig, res := moveSpines(t, 3, func(i int, d *admission.Device) {
		d.Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 77, 0, byte(i + 1)})}
	})
	if len(res.HeldRemovals) != 3 || res.HeldRemovals[0].To != "a" || res.HeldRemovals[0].Source != "b" {
		t.Fatalf("%+v\n%s", res, rig.out)
	}
	rig.b.inv = admission.Inventory{}
	rig.later(time.Minute)
	if done := rig.allow(t, res.HeldID); done.Approval != ApprovalDone || len(done.ApprovedRemovals) != 3 || devicesByName(rig.s.Current().Inv)["spine-01"].Addresses[0].String() != "10.77.0.1" {
		t.Fatalf("approved while b is empty: %+v\n%s", done, rig.out)
	}
	// Removals of b are not: b gives nothing, and that says nothing of them.
	rig = newUnreadRig(t)
	rig.later(12 * time.Minute)
	rig.b.inv = spines(5)
	removed := rig.sync(t)
	if len(removed.HeldRemovals) != 5 {
		t.Fatalf("%+v", removed)
	}
	rig.b.inv = admission.Inventory{}
	rig.later(time.Minute)
	if got := rig.allow(t, removed.HeldID); len(got.ApprovedRemovals) != 0 || got.Outcome != OutcomeFailed || !rig.has("spine-10") {
		t.Fatalf("an emptied source approves no removal of its own: %+v\n%s", got, rig.out)
	}
	// And not if b can't be reached now, whatever it answered before.
	rig, res = moveSpines(t, 3, func(i int, d *admission.Device) {
		d.Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 77, 0, byte(i + 1)})}
	})
	rig.b.inv = admission.Inventory{}
	rig.later(time.Minute)
	if again := rig.sync(t); len(again.HeldRemovals) != 3 {
		t.Fatalf("b answers with nothing: %+v", again)
	}
	rig.b.err = errors.New("connection refused")
	rig.later(time.Minute)
	if got := rig.allow(t, res.HeldID); len(got.ApprovedRemovals) != 0 || got.Outcome != OutcomeFailed || devicesByName(rig.s.Current().Inv)["spine-01"].Addresses[0].String() == "10.77.0.1" {
		t.Fatalf("b can't be reached, so the approval waits for its answer: %+v\n%s", got, rig.out)
	}
}

// What the signed list says of an entry with several reasons: the first of the removals port49d counts, or nothing if it has none.
func TestTheSignedListNamesTheFirstRemovalReasonOfAnEntry(t *testing.T) {
	rig := lostRig(t, siteSyncPolicy, inSite(10, 0, ""))
	next := setAttr(rig.src.inv, "site", "", 0, 1, 2) // no login and an attribute lost
	rig.src.inv = next
	shown := rig.sync(t)
	if len(shown.HeldRemovals) != 3 || !slices.Equal(shown.HeldRemovals[0].Reasons, []string{"no_login", "attribute_lost"}) {
		t.Fatalf("%+v", shown.HeldRemovals)
	}
	rig.approveAll(t, shown.HeldID)
	if got := approvedNames(rig.s.Current().Doc); got != "[leaf-01:no_login leaf-02:no_login leaf-03:no_login]" {
		t.Fatalf("%s", got)
	}
	// An entry with no such reason is no entry of the signed list.
	rig = lostRig(t, guardedPolicy("", true), at("room", 10))
	rig.src.inv = setAttr(rig.src.inv, "site", "", 0, 1, 2)
	shown = rig.sync(t)
	if len(shown.HeldRemovals) != 3 || !slices.Equal(shown.HeldRemovals[0].Reasons, []string{"attribute_lost"}) {
		t.Fatalf("%+v", shown.HeldRemovals)
	}
	rig.approveAll(t, shown.HeldID)
	if got := approvedNames(rig.s.Current().Doc); got != "[]" {
		t.Fatalf("%s", got)
	}
}

func (rig *syncRig) approveAll(t *testing.T, id string) {
	t.Helper()
	res, err := rig.s.Approve(t.Context(), "user:alice@example.com", id, nil)
	if err != nil || res.Approval != ApprovalDone {
		t.Fatalf("%v %+v", err, res)
	}
}

// 8,000 devices that lose an attribute are judged in well under a second: the index is by name.
func TestEightThousandDevicesThatLoseAnAttributeAreJudgedQuickly(t *testing.T) {
	n := 8000
	prevInv, nextInv := admission.Inventory{}, admission.Inventory{}
	names := make([]string, n)
	var fresh []deviceAttrs
	for i := 0; i < n; i++ {
		d := admission.Device{Name: fmt.Sprintf("leaf-%05d", i), Platform: "arista_eos", Transport: admission.TransportTCP,
			Addresses:  []netip.Addr{netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})},
			Attributes: map[string]string{"site": "dc1"}}
		prevInv.Devices = append(prevInv.Devices, d)
		d.Attributes = map[string]string{}
		nextInv.Devices = append(nextInv.Devices, d)
		fresh = append(fresh, deviceAttrs{d.Name, d.Attributes, d.Platform})
		names[i] = d.Name
	}
	prevPol, err := bundle.Parse([]byte(siteSyncPolicy), prevInv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := bundle.Parse([]byte(siteSyncPolicy), nextInv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	present := map[string]bool{}
	for _, name := range names {
		present[name] = true
	}
	began := time.Now()
	got := entries(entryInput{prev: &Published{Inv: prevInv, Doc: bundle.Document{Sources: map[string][]string{"a": names}}}, prevPol: prevPol, next: next,
		present: present, fresh: fresh, limit: 10, at: began})
	took := time.Since(began)
	if len(got) != n || !strings.Contains(strings.Join(got[0].Reasons, " "), "attribute_lost") {
		t.Fatalf("%d entries", len(got))
	}
	t.Logf("%d entries in %s", len(got), took)
	if took > 3*time.Second { // with -race it is several times slower
		t.Errorf("%s for %d devices", took, n)
	}
}

// An approval that lists a device whose new address is the old address of a device that still waits does not take that device: it stays as
// it was, and the approval does not say that it went through.
func TestADeviceThatStillWaitsIsNotApprovedAndNotSigned(t *testing.T) {
	rig := lostRig(t, siteSyncPolicy, inSite(40, 0, ""))
	next := admission.Inventory{Devices: slices.Clone(rig.src.inv.Devices[:35])} // leaf-36 to leaf-40 go
	for i := 0; i < 5; i++ {
		next.Devices[i].Attributes = map[string]string{"site": "lab"} // and leaf-01 to leaf-05 lose their login
	}
	next.Devices[0].Addresses = rig.src.inv.Devices[39].Addresses // leaf-01 takes the address of leaf-40
	rig.src.inv = next
	shown := rig.sync(t)
	if heldDevices(shown) != 10 {
		t.Fatalf("%d wait\n%s", heldDevices(shown), rig.out)
	}
	res, err := rig.s.Approve(t.Context(), "user:alice@example.com", shown.HeldID, []string{"leaf-01", "leaf-02", "leaf-03", "leaf-04", "leaf-05"})
	if err != nil {
		t.Fatal(err)
	}
	var approved []string
	for _, r := range res.ApprovedRemovals {
		approved = append(approved, r.Device)
	}
	if slices.Contains(approved, "leaf-01") || len(approved) != 4 || strings.Contains(approvedNames(rig.s.Current().Doc), "leaf-01") {
		t.Fatalf("approved %v, signed %s\n%s", approved, approvedNames(rig.s.Current().Doc), rig.out)
	}
	if got := devicesByName(rig.s.Current().Inv)["leaf-01"]; got.Addresses[0].String() != "10.0.0.1" || got.Attributes["site"] != "dc1" {
		t.Errorf("leaf-01 is still as it was: %+v", got)
	}
	if slices.ContainsFunc(res.Allowed, func(c HeldChange) bool { return c.Device == "leaf-01" }) {
		t.Errorf("its change is not allowed: %+v", res.Allowed)
	}
}
