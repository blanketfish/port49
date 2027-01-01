package inventory

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
)

// give sets the addresses of the named device in the source.
func (r *holdRig) give(name string, addresses ...string) {
	inv := admission.Inventory{Devices: slices.Clone(r.src.inv.Devices)}
	for i, d := range inv.Devices {
		if d.Name == name {
			inv.Devices[i].Addresses = nil
			for _, a := range addresses {
				inv.Devices[i].Addresses = append(inv.Devices[i].Addresses, netip.MustParseAddr(a))
			}
		}
	}
	r.src.inv = inv
}

// fourAway gives leaf-01 to leaf-04 other addresses, which is one more than the limit.
func (r *holdRig) fourAway() {
	for _, n := range []string{"1", "2", "3", "4"} {
		r.give("leaf-0"+n, "10.9.0."+n)
	}
}

func TestManyNewAddressesAreHeldAndTheRestIsPublished(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.fourAway()
	rig.set("core", "leaf-09") // a key change counts with them
	rig.src.inv.Devices = slices.DeleteFunc(rig.src.inv.Devices, func(d admission.Device) bool { return d.Name == "leaf-10" })
	res := rig.sync(t)
	if len(res.Held) != 5 || strings.Contains(rig.addresses(), "10.9.0") || strings.Contains(rig.addresses(), "leaf-10") {
		t.Fatalf("%+v %s", res, rig.addresses())
	}
	if !strings.Contains(res.HeldSummary, "keep their old TACACS+ key, transport and address") ||
		!strings.Contains(res.HeldSummary, "another address: 4 devices (leaf-01, leaf-02, leaf-03") || len(res.Claims) != 0 {
		t.Errorf("%s %+v", res.HeldSummary, res.Claims)
	}
	if res = rig.allow(t, res.HeldID); len(res.Held) != 0 || !strings.Contains(rig.addresses(), "leaf-04=10.9.0.4") {
		t.Fatalf("%+v %s", res, rig.addresses())
	}
}

// Two devices that swap count, and so does one that loses an address it had. A device that gets an address that sorts after its own
// does not.
func TestASwapAndALostAddressCountAndAnAddressAddedAtTheEndDoesNot(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.give("leaf-01", "10.0.0.2")
	rig.give("leaf-02", "10.0.0.1")
	for _, n := range []string{"3", "4", "5", "6"} {
		rig.give("leaf-0"+n, "10.0.0."+n, "10.9.0."+n)
	}
	if res := rig.sync(t); len(res.Held)+len(res.Claims) != 0 || !strings.HasPrefix(rig.addresses(), "leaf-01=10.0.0.2 leaf-02=10.0.0.1 leaf-03=10.0.0.3") {
		t.Fatalf("%+v %s", res, rig.addresses())
	}
	for _, n := range []string{"3", "4", "5", "6"} {
		rig.give("leaf-0"+n, "10.9.0."+n)
	}
	res := rig.sync(t)
	if len(res.Held) != 4 || res.Held[0].Text() != "address 10.0.0.3, 10.9.0.3 → 10.9.0.3" || !strings.HasPrefix(rig.addresses(), "leaf-01=10.0.0.2 leaf-02=10.0.0.1 leaf-03=10.0.0.3") {
		t.Fatalf("%+v %s", res, rig.addresses())
	}
}

// Devices that change one by one count together within the hour, as the other changes do.
func TestAddressesChangedOverSeveralSyncsCountTogether(t *testing.T) {
	rig := newHoldRig(t, 10)
	for i, n := range []string{"1", "2", "3", "4"} {
		rig.give("leaf-0"+n, "10.9.0."+n)
		res := rig.sync(t)
		if want := i == 3; (len(res.Held) > 0) != want {
			t.Fatalf("sync %d: %+v", i+1, res)
		}
		rig.later(10 * time.Minute)
	}
}

// The addresses of IPv4 and of IPv6 count on their own.
func TestALostFamilyCounts(t *testing.T) {
	rig := newHoldRig(t, 4)
	for _, n := range []string{"1", "2", "3", "4"} {
		rig.give("leaf-0"+n, "10.0.0."+n, "fd00::"+n)
	}
	if res := rig.sync(t); len(res.Held) != 0 {
		t.Fatalf("%+v", res)
	}
	for _, n := range []string{"1", "2", "3", "4"} {
		rig.give("leaf-0"+n, "10.9.0."+n, "fd00::"+n)
	}
	if res := rig.sync(t); len(res.Held) != 4 || res.Held[0].FromAddress != "10.0.0.1" || res.Held[0].ToAddress != "10.9.0.1" {
		t.Fatalf("%+v", res)
	}
}

// If only the address changes, the new attributes count at once, since they may bring a deny.
func TestADeviceHeldForItsAddressGetsItsNewAttributes(t *testing.T) {
	rig := newHoldRig(t, 4)
	rig.fourAway()
	for i := range rig.src.inv.Devices {
		rig.src.inv.Devices[i].Attributes = map[string]string{"site": "room", "rack": "new"}
	}
	res := rig.sync(t)
	if d := rig.device(t, "leaf-01"); len(res.Held) != 4 || d.Attributes["rack"] != "new" || d.Addresses[0].String() != "10.0.0.1" {
		t.Fatalf("%+v %+v", res, d)
	}
}

// A new device with a held device's old address waits, and the page comes at once, also when it turns up later than the hold.
func TestANewDeviceWithAHeldAddressIsLeftOutAndNamed(t *testing.T) {
	rig := newHoldRig(t, 4)
	before := rig.src.inv
	rig.fourAway()
	held := rig.sync(t)
	if rig.out.Reset(); testutil.ToFloat64(rig.s.Metrics.AddressesClaimed) != 0 {
		t.Fatal("nobody has an old address yet")
	}
	rig.src.inv.Devices = append(rig.src.inv.Devices, admission.Device{Name: "edge-09", Platform: "arista_eos",
		Attributes: map[string]string{"site": "room"}, Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.1")}, Transport: admission.TransportTCP})
	res := rig.sync(t)
	if len(res.Held) != 4 || res.HeldID != held.HeldID || strings.Contains(rig.addresses(), "edge-09") ||
		testutil.ToFloat64(rig.s.Metrics.AddressesClaimed) != 1 || testutil.ToFloat64(rig.s.Metrics.LeftOut) != 1 {
		t.Fatalf("%+v %s", res, rig.addresses())
	}
	for _, want := range []string{"port49 still treats whoever connects from 10.0.0.1 as leaf-01. The inventory says it's edge-09 now",
		"--approve " + held.HeldID, "Undo the edit", "1 device is left out", "Allow or undo that change, and port49 serves it"} {
		if strings.Count(rig.out.String(), want) != 1 {
			t.Errorf("want %q once in:\n%s", want, rig.out)
		}
	}
	if len(res.LeftOut) != 1 || !strings.Contains(res.LeftOut[0], "device edge-09 is left out: it has 10.0.0.1, the old address of leaf-01") {
		t.Errorf("%q", res.LeftOut)
	}
	if rig.out.Reset(); rig.sync(t).Outcome != OutcomeUnchanged || rig.out.Len() != 0 {
		t.Errorf("said again:\n%s", rig.out)
	}
	dry := rig.s.Preview(t.Context())
	if !slices.Equal(dry.Claims, []AddressClaim{{Address: "10.0.0.1", Device: "leaf-01", ClaimedBy: "edge-09"}}) {
		t.Errorf("%+v", dry.Claims)
	}
	// Undone.
	rig.src.inv = before
	if res := rig.sync(t); len(res.Held)+len(res.LeftOut) != 0 || testutil.ToFloat64(rig.s.Metrics.AddressesClaimed) != 0 {
		t.Fatalf("%+v", res)
	}
}

// leaf-05 keeps its own address and gets leaf-01's old one too, which sorts first. It is on the list with its own change, and goes
// through when it is allowed after leaf-01.
func TestADeviceHeldForAnothersAddressIsOnTheList(t *testing.T) {
	rig := newHoldRig(t, 5)
	rig.fourAway()
	rig.give("leaf-05", "10.0.0.1", "10.0.0.5")
	res := rig.sync(t)
	if len(res.Held) != 5 || res.Held[4].Text() != "address 10.0.0.5 → 10.0.0.1, 10.0.0.5" || !strings.Contains(rig.addresses(), "leaf-05=10.0.0.5") {
		t.Fatalf("%+v %s", res, rig.addresses())
	}
	id := res.HeldID
	if res = rig.sync(t); res.HeldID != id {
		t.Errorf("the ID was %s and is %s", id, res.HeldID)
	}
	if res = rig.allow(t, id, "leaf-05"); len(res.Allowed) != 0 || !slices.Equal(res.StillHeld, []string{"leaf-05"}) ||
		!slices.Equal(res.AllowWith, []string{"leaf-01"}) || !strings.Contains(res.StillHeldSummary, "leaf-05 stays held") {
		t.Fatalf("%+v", res)
	}
	if wt, _ := rig.s.Waiting(id); !slices.Contains(wt.Devices(), "leaf-05") {
		t.Errorf("leaf-05 stays held, and is spent on the list: %v", wt.Devices())
	}
	if res = rig.allow(t, id, "leaf-01"); len(res.Allowed) != 1 || len(res.Held) != 4 || !strings.Contains(rig.addresses(), "leaf-05=10.0.0.5") {
		t.Fatalf("%+v %s", res, rig.addresses())
	}
	if res = rig.allow(t, id, "leaf-05"); len(res.Allowed) != 1 || len(res.Held) != 3 || !strings.Contains(rig.addresses(), "leaf-05=10.0.0.1") {
		t.Fatalf("%+v %s", res, rig.addresses())
	}
}

// leaf-05 gets another key and leaf-01's old address as a second one. Leave for both lets both through.
func TestAKeyAndAnothersAddressAreAllowedTogether(t *testing.T) {
	rig := newHoldRig(t, 5)
	rig.fourAway()
	rig.give("leaf-05", "10.0.0.1", "10.0.0.5")
	rig.set("core", "leaf-05")
	res := rig.sync(t)
	if d := rig.device(t, "leaf-05"); len(res.Held) != 5 || d.Attributes["site"] != "room" || len(d.Addresses) != 1 {
		t.Fatalf("%+v %+v", res, d)
	}
	res = rig.allow(t, res.HeldID, "leaf-01", "leaf-05")
	if d := rig.device(t, "leaf-05"); len(res.Allowed) != 2 || len(res.Held) != 3 || d.Attributes["site"] != "core" || len(d.Addresses) != 2 {
		t.Fatalf("%+v %+v", res, d)
	}
}

// Claims outlast a restart: before the first sync that works, and while the source of the device that was left out can't be read.
func TestTheClaimOfAHeldAddressOutlastsARestart(t *testing.T) {
	rig, b, _, _ := twoSources(t)
	rig.s.MaxConnectionChanges = 0
	rig.sync(t)
	old := rig.src.inv.Devices[0]
	moved := devices(len(rig.src.inv.Devices))
	moved.Devices[0].Addresses = []netip.Addr{netip.MustParseAddr("10.9.0.1")}
	rig.src.inv = moved
	was := b.inv
	b.inv = admission.Inventory{Devices: append(slices.Clone(was.Devices), admission.Device{Name: "edge-09", Platform: "arista_eos",
		Addresses: old.Addresses, Transport: admission.TransportTCP})}
	if res := rig.sync(t); len(res.Claims) != 1 || len(res.LeftOut) != 1 {
		t.Fatalf("%+v", res)
	}
	sources := rig.s.Sources
	rig.s = rig.syncer(rig.s.Key)
	rig.s.Sources = sources
	if err := rig.s.Restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := testutil.ToFloat64(rig.s.Metrics.AddressesClaimed); n != 1 {
		t.Fatalf("after the restart the gauge is %v", n)
	}
	b.err = errors.New("b is down")
	if res := rig.sync(t); res.Outcome == OutcomeFailed || len(res.Unread) != 1 || len(res.Claims) != 1 ||
		testutil.ToFloat64(rig.s.Metrics.AddressesClaimed) != 1 {
		t.Fatalf("while b can't be read: %+v", res)
	}
	b.err, b.inv = nil, was
	if res := rig.sync(t); len(res.Held) != 1 || len(res.Claims) != 0 || testutil.ToFloat64(rig.s.Metrics.AddressesClaimed) != 0 {
		t.Fatalf("the new device is gone: %+v", res)
	}
}

// A device that is being set up has no platform yet, and one may have a name that can't be printed. port49 takes both for leaf-01. One
// that has the address of a device that isn't held, or that the held device still has, is nothing new.
func TestADeviceThatCannotBeServedClaimsAHeldAddressToo(t *testing.T) {
	rig := newHoldRig(t, 6)
	rig.give("leaf-04", "10.0.0.4", "fd00::4")
	rig.sync(t)
	rig.fourAway()
	rig.give("leaf-04", "10.9.0.4", "fd00::4")
	unserved := func(name, address string) {
		rig.src.inv.Devices = append(rig.src.inv.Devices, admission.Device{Name: name, SourceID: "17", Addresses: []netip.Addr{netip.MustParseAddr(address)},
			Transport: admission.TransportTCP})
	}
	unserved("panel-4", "fd00::4")
	unserved("panel-6", "10.0.0.6")
	if res := rig.sync(t); len(res.Held) != 4 || len(res.Claims) != 0 {
		t.Fatalf("%+v", res)
	}
	unserved("edge-09", "10.0.0.1")
	res := rig.sync(t)
	if !slices.Equal(res.Claims, []AddressClaim{{Address: "10.0.0.1", Device: "leaf-01", ClaimedBy: "edge-09"}}) ||
		testutil.ToFloat64(rig.s.Metrics.AddressesClaimed) != 1 {
		t.Fatalf("%+v", res)
	}
	// The next one is the one the new line names.
	rig.out.Reset()
	unserved("edge\x1b[2J", "10.0.0.3")
	if res = rig.sync(t); len(res.Claims) != 2 || !strings.Contains(rig.out.String(), "connects from 10.0.0.3 as leaf-03. The inventory says it's ID 17 now. "+
		"The same goes for 1 more address") || strings.Contains(rig.out.String(), "\x1b") {
		t.Fatalf("%+v\n%s", res.Claims, rig.out)
	}
	if res = rig.allow(t, res.HeldID); len(res.Claims) != 0 || testutil.ToFloat64(rig.s.Metrics.AddressesClaimed) != 0 {
		t.Fatalf("%+v", res)
	}
}

// The held device's source is down after a restart, and the device that has its address now can't be served.
func TestAClaimOnADeviceWhoseSourceIsDown(t *testing.T) {
	rig, b, _, _ := twoSources(t)
	rig.s.MaxConnectionChanges = 0
	rig.sync(t)
	moved := devices(len(rig.src.inv.Devices))
	moved.Devices[0].Addresses = []netip.Addr{netip.MustParseAddr("10.9.0.1")}
	rig.src.inv = moved
	rig.sync(t)
	sources := rig.s.Sources
	rig.s = rig.syncer(rig.s.Key)
	rig.s.Sources = sources
	if err := rig.s.Restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	rig.src.err = errors.New("a is down")
	b.inv.Devices = append(slices.Clone(b.inv.Devices), admission.Device{Name: "edge-09", Transport: admission.TransportTCP,
		Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.1")}})
	if res := rig.sync(t); len(res.Held) != 1 || len(res.Claims) != 1 || res.Claims[0].ClaimedBy != "edge-09" {
		t.Fatalf("%+v", res)
	}
}
