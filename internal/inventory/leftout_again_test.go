package inventory

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
)

// The line for several devices can mix PDUs, which need nothing, with a switch that needs an address.
func TestTheLineForSeveralDevicesSaysWhatToDo(t *testing.T) {
	inv := withPDUs(devices(9), 2)
	inv.Devices[1].Platform, inv.Devices[2].Platform = "", ""
	inv.Devices[3].Attributes = map[string]string{"site": "a\tb"}
	inv.Devices[4].Attributes = inv.Devices[3].Attributes
	rig := newSyncRig(t, keyByAttribute, inv)
	rig.sync(t)
	const ignore = "Ignore the ones nobody needs to log in to. "
	for _, want := range []string{
		": pdu-001, pdu-002. " + ignore + "Give each of the others an address in the source\n",
		": leaf-02, leaf-03. " + ignore + "Give each of the others a platform\n",
		": leaf-04, leaf-05. " + ignore + "Correct that in the source for the others\n",
	} {
		if !strings.Contains(rig.out.String(), want) {
			t.Errorf("want a line that ends %q in:\n%s", want, rig.out)
		}
	}
}

// Most devices without an address are PDUs, which need nothing, so the line says that first. It offers
// no filter: one that drops a tenth of the devices stops every sync, and one with a forgotten tag takes
// a working device out.
func TestTheLineSaysWhatToDo(t *testing.T) {
	inv := devices(5)
	inv.Devices[1].Platform = ""
	inv.Devices[2].Platform, inv.Devices[2].Addresses = "arista_eos", nil
	inv.Devices[3].Attributes = map[string]string{"site": "a\tb"}
	rig := newSyncRig(t, keyByAttribute, inv)
	rig.sync(t)
	out := rig.out.String()
	for _, want := range []string{
		"no address, so port49 can't serve it: leaf-03. If nobody needs to log in to it, ignore this. Otherwise give it an address in the source\n",
		"has no platform: leaf-02. If nobody needs to log in to it, ignore this. Otherwise give it a platform\n",
		": leaf-04. If nobody needs to log in to it, ignore this. Otherwise correct that in the source\n",
	} {
		if len(linesWith(out+"\n", strings.TrimSuffix(want, "\n"))) != 1 || !strings.Contains(out, want) {
			t.Errorf("want a line that ends %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "filter") {
		t.Errorf("a filter is offered:\n%s", out)
	}
}

// Of 501 devices, 500 of them known, the line names the new one.
func TestTheLineNamesTheNewDevices(t *testing.T) {
	rig := newSyncRig(t, keyByAttribute, withPDUs(devices(3), 500))
	rig.sync(t)
	inv := withPDUs(devices(3), 500)
	bare := func(name string) {
		inv.Devices = append(inv.Devices, admission.Device{Name: name, Platform: "arista_eos",
			Attributes: map[string]string{"site": "dc1"}, Transport: admission.TransportTCP})
	}
	bare("zleaf-new")
	rig.src.inv = inv
	rig.out.Reset()
	res := rig.sync(t)
	want := "source a: 501 devices have no address, so port49 can't serve them. 1 of them is new: zleaf-new (port49-inventory " +
		"sync --show-left-out lists them all). Ignore the ones nobody needs to log in to. Give each of the others an address in the source"
	if len(linesWith(rig.out.String(), want)) != 1 || !slices.Equal(res.LeftOutSummary, []string{want}) {
		t.Fatalf("want %q in:\n%s\nsummary %q", want, rig.out, res.LeftOutSummary)
	}
	for i := 1; i <= 5; i++ {
		bare(fmt.Sprintf("zz-%d", i))
	}
	rig.src.inv = inv
	rig.out.Reset()
	rig.sync(t)
	if want := ". 5 of them are new: zz-1, zz-2, zz-3 and 2 more (port49-inventory "; len(linesWith(rig.out.String(), want)) != 1 {
		t.Fatalf("want %q in:\n%s", want, rig.out)
	}
}

// The same devices in another order, or a nameless one at another place, are no news.
func TestTheLineIsNotRepeatedForAnotherOrder(t *testing.T) {
	inv := withPDUs(devices(3), 5)
	inv.Devices = append(inv.Devices, admission.Device{Name: "", Platform: "arista_eos"})
	rig := newSyncRig(t, keyByAttribute, inv)
	rig.sync(t)
	if len(linesWith(rig.out.String(), ": #8. ")) != 1 {
		t.Fatalf("the nameless device: %s", rig.out)
	}
	again := withPDUs(devices(4), 5)
	again.Devices = append(again.Devices, admission.Device{Name: "", Platform: "arista_eos"})
	slices.Reverse(again.Devices)
	rig.src.inv = again
	rig.out.Reset()
	if res := rig.sync(t); res.Outcome != OutcomePublished || len(linesWith(rig.out.String(), "can't serve")) != 0 {
		t.Fatalf("%s: said again:\n%s", res.Outcome, rig.out)
	}
	if rig.sync(t); len(linesWith(rig.out.String(), "can't serve")) != 0 {
		t.Fatalf("said again after a list that is not in order:\n%s", rig.out)
	}
	again.Devices = append(again.Devices, admission.Device{Name: "", Platform: "arista_eos"})
	rig.src.inv = again
	rig.out.Reset()
	rig.sync(t)
	if len(linesWith(rig.out.String(), "2 devices are left out")) != 1 {
		t.Fatalf("one more nameless device is not said:\n%s", rig.out)
	}
}

// A device whose name can't be printed is shown by its ID, which finds it in NetBox or Nautobot.
func TestADeviceWithNoUsableNameIsShownByItsID(t *testing.T) {
	inv := devices(3)
	inv.Devices[1].Name, inv.Devices[1].SourceID = "pdu rack 4", "1234"
	rig := newSyncRig(t, syncPolicy, inv)
	res := rig.sync(t)
	if len(linesWith(rig.out.String(), ": ID 1234. ")) != 1 || len(res.LeftOut) != 1 ||
		!strings.HasPrefix(res.LeftOut[0], "source a: device ID 1234 has a name that is not") {
		t.Fatalf("%q\n%s", res.LeftOut, rig.out)
	}
}
