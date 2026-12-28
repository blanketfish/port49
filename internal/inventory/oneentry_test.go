package inventory

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
)

// moveRig is lostRig with a second source b that gives nothing yet, and a clock of its own.
type moveRig struct {
	*syncRig
	b   *memSource
	now time.Time
}

func newMoveRig(t *testing.T, policy string, inv admission.Inventory) *moveRig {
	t.Helper()
	rig := &moveRig{syncRig: lostRig(t, policy, inv), b: &memSource{name: "b"}, now: time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)}
	rig.s.Now = func() time.Time { return rig.now }
	rig.s.Sources = append(rig.s.Sources, rig.b)
	rig.now = rig.now.Add(2 * time.Hour)
	if res := rig.sync(t); res.Outcome == OutcomeFailed || res.Outcome == OutcomeRefused {
		t.Fatalf("%+v", res)
	}
	return rig
}

func (r *moveRig) later(d time.Duration) { r.now = r.now.Add(d) }

func (r *moveRig) approve(t *testing.T, id string, devices ...string) Result {
	t.Helper()
	res, err := r.s.Approve(context.Background(), "user:alice@example.com", id, devices)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func addrOf(i int, third byte) []netip.Addr {
	return []netip.Addr{netip.AddrFrom4([4]byte{10, third, 0, byte(i + 1)})}
}

// Every pair of reasons that one device can have: the device waits once, an approval lets it through once, the record in force is the one
// the source gives, and the entry carries a change to make on the device exactly when the address, transport or key is another.
func TestADeviceWithTwoReasonsWaitsOnceAndIsApprovedOnceAndIsInForce(t *testing.T) {
	core := func(d *admission.Device) { d.Attributes = map[string]string{"site": "core"} }
	clear := func(d *admission.Device) { d.Attributes = map[string]string{} }
	type row struct {
		name   string
		policy string
		inv    func() admission.Inventory
		move   bool
		edit   func(i int, d *admission.Device)
		want   []string
		change bool
	}
	site := func() admission.Inventory { return inSite(10, 0, "") }
	room := func() admission.Inventory { return at("room", 10) }
	// racksPolicy names the attribute rack in a scope that no grant uses; the key of a device comes from its site.
	racksPolicy := strings.Replace(guardedPolicy("", true), "  - {name: guarded,", "  - {name: racks, match: {rack: r1}, on_missing: exclude}\n  - {name: guarded,", 1)
	racks := func() admission.Inventory { return setAttr(at("core", 10), "rack", "r1") }
	rows := []row{
		{"no login and an attribute lost", siteSyncPolicy, site, false, func(i int, d *admission.Device) { clear(d) }, []string{"no_login", "attribute_lost"}, false},
		{"the same with another address", siteSyncPolicy, site, false, func(i int, d *admission.Device) { clear(d); d.Addresses = addrOf(i, 9) },
			[]string{"no_login", "attribute_lost"}, true},
		{"no login and another address", siteSyncPolicy, site, false, func(i int, d *admission.Device) {
			d.Attributes = map[string]string{"site": "lab"}
			d.Addresses = addrOf(i, 9)
		}, []string{"no_login"}, true},
		{"refused and an attribute lost", siteSyncPolicy, site, false, func(i int, d *admission.Device) {
			clear(d)
			d.Addresses = []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})}
		}, []string{"refused", "attribute_lost"}, false}, // a refused device has no key to change on it
		{"no address and an attribute lost", racksPolicy, racks, false, func(i int, d *admission.Device) { d.Attributes = map[string]string{"site": "core"}; d.Addresses = nil },
			[]string{"no_address", "attribute_lost"}, false},
		{"moved with another address", siteSyncPolicy, site, true, func(i int, d *admission.Device) { d.Addresses = addrOf(i, 9) },
			[]string{"moved", "address"}, true},
		{"moved, no login and an attribute lost", siteSyncPolicy, site, true, func(i int, d *admission.Device) { clear(d) },
			[]string{"no_login", "attribute_lost", "moved"}, false},
		{"moved and no login", siteSyncPolicy, site, true, func(i int, d *admission.Device) { d.Attributes = map[string]string{"site": "lab"} },
			[]string{"no_login", "moved"}, false},
		{"moved and refused", siteSyncPolicy, site, true, func(i int, d *admission.Device) {
			d.Addresses = []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})}
		}, []string{"refused", "moved", "address"}, true},
		{"moved with no address", racksPolicy, racks, true, func(i int, d *admission.Device) { d.Addresses = nil },
			[]string{"no_address", "moved", "address"}, false},
		{"moved with another key", guardedPolicy("", true), room, true, func(i int, d *admission.Device) { core(d) },
			[]string{"moved", "key"}, true},
		{"moved and an attribute lost", guardedPolicy("", true), room, true, func(i int, d *admission.Device) { clear(d) },
			[]string{"attribute_lost", "moved"}, false},
		{"moved to another transport", guardedPolicy("", true), room, true, func(i int, d *admission.Device) { d.Transport = admission.TransportTLS },
			[]string{"moved", "transport"}, true},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			rig := newMoveRig(t, r.policy, r.inv())
			next := admission.Inventory{Devices: slices.Clone(rig.src.inv.Devices)}
			var given []admission.Device
			for i := 0; i < 3; i++ {
				next.Devices[i].Attributes = map[string]string{}
				for k, v := range rig.src.inv.Devices[i].Attributes {
					next.Devices[i].Attributes[k] = v
				}
				r.edit(i, &next.Devices[i])
				given = append(given, next.Devices[i])
			}
			rig.src.inv = next
			if r.move {
				rig.src.inv = admission.Inventory{Devices: next.Devices[3:]}
				rig.b.inv = admission.Inventory{Devices: given}
			}
			rig.later(time.Minute)
			shown := rig.sync(t)
			if len(shown.HeldRemovals) != 3 || heldDevices(shown) != 3 || shown.HeldID == "" {
				t.Fatalf("shown %d entries for %d devices: %+v\n%s", len(shown.HeldRemovals), heldDevices(shown), shown.HeldRemovals, rig.out)
			}
			for _, e := range shown.HeldRemovals {
				if !slices.Equal(e.Reasons, r.want) || len(e.Why) != len(e.Reasons) || (e.Change != "") != r.change {
					t.Fatalf("%s: reasons %v (want %v), %d texts, change %q (want one: %v)", e.Device, e.Reasons, r.want, len(e.Why), e.Change, r.change)
				}
				if e.To != map[bool]string{true: "b"}[r.move] {
					t.Errorf("%s: to %q", e.Device, e.To)
				}
			}
			if !strings.Contains(rig.out.String(), "3 devices wait for approval") { // the log counts devices, not reasons
				t.Errorf("the log:\n%s", rig.out)
			}
			if len(rig.s.Current().Doc.Sources["a"]) != 10 || len(rig.s.Current().Doc.Sources["b"]) != 0 {
				t.Errorf("a waiting device stays under the source that had it: %v", rig.s.Current().Doc.Sources)
			}
			rig.later(time.Minute)
			done := rig.approve(t, shown.HeldID)
			if done.Approval != ApprovalDone || len(done.ApprovedRemovals) != 3 || heldDevices(done) != 0 {
				t.Fatalf("one approval: %q approved %d, %d wait\n%s", done.Approval, len(done.ApprovedRemovals), heldDevices(done), rig.out)
			}
			for i, want := range given {
				got := devicesByName(rig.s.Current().Inv)[want.Name]
				if !slices.Equal(got.Addresses, want.Addresses) || got.Transport != want.Transport || fmt.Sprint(got.Attributes) != fmt.Sprint(want.Attributes) {
					t.Errorf("device %d in force is %+v, the source gives %+v", i, got, want)
				}
				if r.move && !slices.Contains(rig.s.Current().Doc.Sources["b"], want.Name) {
					t.Errorf("%s is not under b after the approval", want.Name)
				}
			}
			for _, e := range done.ApprovedRemovals {
				if (e.Change != "") != r.change {
					t.Errorf("%s: the approval says %q", e.Device, e.Change)
				}
			}
			seq := rig.s.Current().Doc.Sequence
			again := rig.approve(t, shown.HeldID)
			if len(again.ApprovedRemovals) != 0 || heldDevices(again) != 0 || len(again.Allowed) != 0 || rig.s.Current().Doc.Sequence != seq {
				t.Errorf("the same ID again approves %d, %d wait, bundle %d to %d", len(again.ApprovedRemovals), heldDevices(again), seq, rig.s.Current().Doc.Sequence)
			}
		})
	}
}

// Rule 1 and 3: the first approval finds the device's other reason, and an approval takes what it lists even if another device joined
// the waiting ones after the look; that one has its own list.
func TestAnApprovalTakesWhatItListsAndTheDeviceThatJoinedGetsItsOwnList(t *testing.T) {
	rig := newMoveRig(t, siteSyncPolicy, inSite(10, 0, ""))
	next := admission.Inventory{Devices: slices.Clone(rig.src.inv.Devices)}
	for i := 0; i < 3; i++ {
		next.Devices[i].Attributes, next.Devices[i].Addresses = map[string]string{"site": "lab"}, addrOf(i, 9)
	}
	rig.src.inv = next
	rig.later(time.Minute)
	shown := rig.sync(t)
	if heldDevices(shown) != 3 {
		t.Fatalf("%+v", shown)
	}
	// A fourth device joins them after the look.
	joined := admission.Inventory{Devices: slices.Clone(next.Devices)}
	joined.Devices[3].Attributes = map[string]string{"site": "lab"}
	rig.src.inv = joined
	rig.later(time.Minute)
	res := rig.approve(t, shown.HeldID)
	if res.Approval != ApprovalDone || len(res.ApprovedRemovals) != 3 || heldNames(res) != "leaf-04" || res.HeldID == shown.HeldID || res.HeldID == "" {
		t.Fatalf("%q approved %d, waits %q, ID %s then %s\n%s", res.Approval, len(res.ApprovedRemovals), heldNames(res), shown.HeldID, res.HeldID, rig.out)
	}
	for _, name := range []string{"leaf-01", "leaf-02", "leaf-03"} {
		if got := devicesByName(rig.s.Current().Inv)[name]; got.Attributes["site"] != "lab" {
			t.Errorf("%s: %v", name, got.Attributes)
		}
	}
	if got := devicesByName(rig.s.Current().Inv)["leaf-04"]; got.Attributes["site"] != "dc1" {
		t.Errorf("the new one stays as it was: %v", got.Attributes)
	}
	// Its own list can be approved too.
	rig.later(time.Minute)
	if last := rig.approve(t, res.HeldID); last.Approval != ApprovalDone || heldDevices(last) != 0 {
		t.Fatalf("%+v", last)
	}
}

// A record that differs from the one shown makes that device wait again, and only that one.
func TestARecordThatDiffersFromTheOneShownWaitsAgainAndOnlyThatOne(t *testing.T) {
	rig := newMoveRig(t, siteSyncPolicy, inSite(10, 0, ""))
	next := admission.Inventory{Devices: slices.Clone(rig.src.inv.Devices)}
	for i := 0; i < 3; i++ {
		next.Devices[i].Attributes, next.Devices[i].Addresses = map[string]string{"site": "lab"}, addrOf(i, 9)
	}
	rig.src.inv = next
	rig.later(time.Minute)
	shown := rig.sync(t)
	changed := admission.Inventory{Devices: slices.Clone(next.Devices)}
	changed.Devices[1].Addresses = addrOf(1, 8) // leaf-02 gets yet another address after the look
	rig.src.inv = changed
	rig.later(time.Minute)
	res := rig.approve(t, shown.HeldID)
	if res.Approval != ApprovalDone || len(res.ApprovedRemovals) != 2 || heldNames(res) != "leaf-02" {
		t.Fatalf("%q approved %d, waits %q\n%s", res.Approval, len(res.ApprovedRemovals), heldNames(res), rig.out)
	}
	if got := devicesByName(rig.s.Current().Inv)["leaf-02"].Addresses[0].String(); got != "10.0.0.2" {
		t.Errorf("leaf-02 has %s in force; it was not approved", got)
	}
}

// The ID of a list stays the same over ten syncs with nothing new, whatever the numbers in the reasons do.
func TestTheIDStaysTheSameOverTenSyncsWithNothingNew(t *testing.T) {
	rig := newHoldRig(t, 20)
	rig.src.inv = at("room", 15)
	first := rig.sync(t)
	if len(first.HeldRemovals) != 5 || first.HeldID == "" {
		t.Fatalf("%+v", first)
	}
	for i := 0; i < 10; i++ {
		rig.later(7 * time.Minute) // the hour moves on, and with it the numbers
		res := rig.sync(t)
		if res.HeldID != first.HeldID || len(res.HeldRemovals) != 5 {
			t.Fatalf("sync %d: ID %s, want %s, %d waiting", i+1, res.HeldID, first.HeldID, len(res.HeldRemovals))
		}
	}
	// And a dry run says the same as the first sync did: the reasons and their numbers stay with the entry.
	dry := rig.s.Preview(context.Background())
	for k, e := range dry.HeldRemovals {
		if !slices.Equal(e.Reasons, first.HeldRemovals[k].Reasons) || !slices.Equal(e.Why[:1], first.HeldRemovals[k].Why[:1]) || e.Note != NoteWaited {
			t.Fatalf("%+v, first %+v", e, first.HeldRemovals[k])
		}
	}
	if !strings.Contains(dry.HeldRemovals[0].Why[0], "5 of 20 devices of a would be gone within an hour") {
		t.Errorf("the numbers of the first look: %q", dry.HeldRemovals[0].Why[0])
	}
}
