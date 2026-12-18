package inventory

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/sot"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// withPDUs is inv and n devices pdu-001.. that have no address.
func withPDUs(inv admission.Inventory, n int) admission.Inventory {
	for i := 1; i <= n; i++ {
		inv.Devices = append(inv.Devices, admission.Device{Name: fmt.Sprintf("pdu-%03d", i), Platform: "arista_eos",
			Attributes: map[string]string{"site": "dc1"}, Transport: admission.TransportTCP})
	}
	return inv
}

// keyByAttribute admits a device by its attribute too, so one without an address stays admitted.
var keyByAttribute = strings.Replace(syncPolicy, "key_ref: lab_key}]", "key_ref: lab_key}, {match: {attributes: {site: dc1}}, key_ref: lab_key}]", 1)

// A key group by address alone no longer admits a device without one: the line and the count are
// the same as for a device an attribute still admits.
func TestALostAddressIsNamedWhicheverKeyGroupAdmitsTheDevice(t *testing.T) {
	for _, pol := range []string{syncPolicy, keyByAttribute} {
		rig := newSyncRig(t, pol, devices(20))
		rig.sync(t)
		inv := devices(20)
		inv.Devices[6].Addresses, inv.Devices[6].Attributes = nil, map[string]string{"site": "dc1"}
		rig.src.inv = inv
		if res := rig.sync(t); res.Outcome != OutcomePublished || len(res.LostDevices) != 1 ||
			!strings.HasPrefix(res.LostDevices[0], "leaf-07 lost its address, so port49 no longer serves it. ") ||
			testutil.ToFloat64(rig.s.Metrics.ServedLost) != 1 {
			t.Errorf("%s %s: lost %q", res.Outcome, res.Reason, res.LostDevices)
		}
	}
}

// linesWith is the lines of out that hold want.
func linesWith(out, want string) []string {
	var got []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, want) {
			got = append(got, l)
		}
	}
	return got
}

// 500 devices without an address are one line, said again only when the set changes.
func TestDevicesWithoutAnAddressAreOneLine(t *testing.T) {
	rig := newSyncRig(t, keyByAttribute, withPDUs(devices(3), 500))
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || len(res.WithoutAddress) != 500 || len(res.LeftOut) != 0 {
		t.Fatalf("%s %s: %d without an address", res.Outcome, res.Reason, len(res.WithoutAddress))
	}
	const want = "port49-inventory: bundle 1: source a: 500 devices have no address, so port49 can't serve them: " +
		"pdu-001, pdu-002, pdu-003 and 497 more (port49 inventory sync --show-left-out lists them). "
	got := linesWith(rig.out.String(), "no address")
	if len(got) != 1 || !strings.HasPrefix(got[0], want) {
		t.Fatalf("got %q\nwant one line starting %q", got, want)
	}
	if n := testutil.ToFloat64(rig.s.Metrics.WithoutAddress); n != 500 {
		t.Errorf("port49_inventory_devices_without_address is %v", n)
	}
	if n := testutil.ToFloat64(rig.s.Metrics.LeftOut); n != 0 {
		t.Errorf("port49_inventory_devices_left_out is %v; they are published", n)
	}
	if n := testutil.ToFloat64(rig.s.Metrics.ServedLost); n != 0 {
		t.Errorf("a device that never had an address counted as lost: %v", n)
	}

	rig.out.Reset()
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || rig.out.Len() != 0 ||
		len(res.LeftOutSummary) != 1 || len(res.WithoutAddress) != 500 {
		t.Fatalf("an unchanged sync: %s, summary %q, said %q", res.Outcome, res.LeftOutSummary, rig.out)
	}

	// Another device changes, the set doesn't: the new bundle repeats nothing.
	rig.src.inv = withPDUs(devices(4), 500)
	if res := rig.sync(t); res.Outcome != OutcomePublished || len(linesWith(rig.out.String(), "no address")) != 0 {
		t.Fatalf("%s: %s", res.Outcome, rig.out)
	}

	rig.src.inv = withPDUs(devices(4), 501)
	rig.out.Reset()
	if rig.sync(t); len(linesWith(rig.out.String(), "501 devices have no address")) != 1 ||
		len(linesWith(rig.out.String(), "no address")) != 1 {
		t.Fatalf("one more device: %s", rig.out)
	}
}

// A set that keeps its size and its first names is still another set.
func TestASetThatSwapsADeviceIsSaidAgain(t *testing.T) {
	rig := newSyncRig(t, keyByAttribute, withPDUs(devices(3), 5))
	rig.sync(t)
	inv := withPDUs(devices(3), 5)
	inv.Devices[len(inv.Devices)-1].Name = "pdu-900"
	rig.src.inv = inv
	rig.s.Bounds["a"] = 100
	rig.out.Reset()
	rig.sync(t)
	if len(linesWith(rig.out.String(), "5 devices have no address")) != 1 {
		t.Fatalf("not said: %s", rig.out)
	}
}

func TestDevicesLeftOutAreOneLineForEachReason(t *testing.T) {
	inv := devices(5)
	inv.Devices[1].Platform = ""
	inv.Devices[2].Platform = ""
	inv.Devices[3].Name = "leaf\nINJECTED"
	rig := newSyncRig(t, syncPolicy, inv)
	res := rig.sync(t)
	out := rig.out.String()
	if res.Outcome != OutcomePublished || len(res.LeftOut) != 3 || len(res.LeftOutSummary) != 2 ||
		strings.Contains(out, "INJECTED") {
		t.Fatalf("%+v %s", res, out)
	}
	for _, want := range []string{
		"source a: 2 devices are left out, so port49 can't serve them, because each has no platform: leaf-02, leaf-03. ",
		"source a: 1 device is left out, so port49 can't serve it, because it has a name that is not",
		": #3. ",
	} {
		if len(linesWith(out, want)) != 1 {
			t.Errorf("want one line with %q in:\n%s", want, out)
		}
	}
}

// A device port49 served gets a line by name, and only it raises the counter.
func TestAServedDeviceThatStopsIsNamed(t *testing.T) {
	rig := newSyncRig(t, keyByAttribute, withPDUs(devices(30), 2))
	rig.s.Bounds["a"] = 50
	rig.sync(t)
	rig.out.Reset()

	inv := withPDUs(devices(30), 2)
	inv.Devices[6].Addresses = nil
	inv.Devices[6].Attributes = map[string]string{"site": "dc1"}
	inv.Devices[7].Platform = ""
	inv.Devices[30].Platform = "" // pdu-001, never served
	rig.src.inv = inv
	res := rig.sync(t)
	out := rig.out.String()
	if res.Outcome != OutcomePublished || len(res.LostDevices) != 2 {
		t.Fatalf("%s %s: lost %q", res.Outcome, res.Reason, res.LostDevices)
	}
	for _, want := range []string{
		"leaf-07 lost its address, so port49 no longer serves it. ",
		"leaf-08 is left out because it has no platform, so port49 no longer serves it. ",
	} {
		if len(linesWith(out, want)) != 1 {
			t.Errorf("want one line with %q in:\n%s", want, out)
		}
	}
	if n := testutil.ToFloat64(rig.s.Metrics.ServedLost); n != 2 {
		t.Errorf("port49_inventory_served_devices_lost_total is %v, want 2", n)
	}
	rig.out.Reset()
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.LostDevices) != 0 || rig.out.Len() != 0 ||
		testutil.ToFloat64(rig.s.Metrics.ServedLost) != 2 {
		t.Fatalf("said or counted again: %+v %s", res.LostDevices, rig.out)
	}
}

func TestAtMostTwentyLostDevicesAreNamed(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(60))
	rig.s.Bounds["a"] = 50
	rig.sync(t)
	inv := devices(60)
	for i := 0; i < 23; i++ {
		inv.Devices[i].Platform = ""
	}
	rig.src.inv = inv
	rig.out.Reset()
	res := rig.sync(t)
	if len(res.LostDevices) != 21 || !strings.HasPrefix(res.LostDevices[20], "and 3 more ") ||
		len(linesWith(rig.out.String(), "no longer serves it")) != 20 {
		t.Fatalf("%q", res.LostDevices)
	}
	if n := testutil.ToFloat64(rig.s.Metrics.ServedLost); n != 23 {
		t.Errorf("counted %v, want all 23", n)
	}
}

// A device the policy never admitted was not served, so it is not lost.
func TestADeviceThePolicyRefusedIsNotLost(t *testing.T) {
	inv := devices(20)
	inv.Devices[6].Addresses = []netip.Addr{netip.MustParseAddr("192.0.2.7")} // in no key group
	rig := newSyncRig(t, syncPolicy, inv)
	rig.sync(t)
	inv = devices(20)
	inv.Devices[6].Addresses = nil
	rig.src.inv = inv
	if res := rig.sync(t); res.Outcome != OutcomePublished || len(res.LostDevices) != 0 ||
		testutil.ToFloat64(rig.s.Metrics.ServedLost) != 0 {
		t.Fatalf("%s %s: lost %q", res.Outcome, res.Reason, res.LostDevices)
	}
}

// The alert reads a start from process_start_time_seconds, and a rise from a count that starts at 0.
func TestTheLostDeviceAlertHasWhatItReads(t *testing.T) {
	reg := prometheus.NewRegistry()
	NewMetrics(reg)
	got, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, f := range got {
		have[f.GetName()] = true
	}
	for _, name := range []string{"process_start_time_seconds", "port49_inventory_served_devices_lost_total"} {
		if !have[name] {
			t.Errorf("%s is not exported at start", name)
		}
	}
}

// A refused sync changes nothing in force, so no device is lost by it.
func TestARefusedSyncLosesNoDevice(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(10))
	rig.sync(t)
	inv := devices(10)
	for i := 0; i < 5; i++ {
		inv.Devices[i].Platform = ""
	}
	rig.src.inv = inv
	if res := rig.sync(t); res.Outcome != OutcomeRefused || testutil.ToFloat64(rig.s.Metrics.ServedLost) != 0 {
		t.Fatalf("%+v", res)
	}
}

// A device another source now gives is still served.
func TestADeviceThatMovedToAnotherSourceIsNotLost(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(10))
	b := &memSource{name: "b"}
	rig.s.Sources = append(rig.s.Sources, b)
	rig.sync(t)
	inv := devices(10)
	b.inv.Devices = []admission.Device{inv.Devices[0]}
	inv.Devices[0].Platform = ""
	rig.src.inv = inv
	if res := rig.sync(t); len(res.LostDevices) != 0 || testutil.ToFloat64(rig.s.Metrics.ServedLost) != 0 {
		t.Fatalf("%+v", res)
	}
}

// A connector's advice names the filter it has; has_primary_ip is named only where the primary IP
// is the one address a device can have, since elsewhere it would drop devices that work.
func TestTheAdviceNamesAFilterThatIsSafe(t *testing.T) {
	for _, c := range []struct {
		addr     sot.Addresses
		has, not string
	}{
		{sot.Addresses{Primary: true}, "Give each a primary IP, or leave them out with filter.tags or filter.has_primary_ip: true", "interface"},
		{sot.Addresses{Primary: true, Interfaces: []string{"Loopback0"}}, "filter.tags", "has_primary_ip"},
		{sot.Addresses{Interfaces: []string{"Loopback0"}}, "filter.tags", "primary"},
	} {
		got := sot.NoAddressAdvice(c.addr)
		if !strings.Contains(got, c.has) || strings.Contains(got, c.not) {
			t.Errorf("%+v: %q", c.addr, got)
		}
	}
	if _, ok := any((*sot.Source)(nil)).(Adviser); !ok {
		t.Error("sot.Source gives no advice")
	}
}
