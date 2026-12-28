package inventory

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/plainwords"
	"github.com/blanketfish/port49/internal/sot"
	"github.com/blanketfish/port49/internal/sot/sottest"
)

// record is a device as NetBox gives it: no address if address is "".
func record(name, id, site, address string) admission.Device {
	d := admission.Device{Name: name, SourceID: id, Platform: "arista_eos", Transport: admission.TransportTCP, Attributes: map[string]string{"site": site}}
	if address != "" {
		d.Addresses = []netip.Addr{netip.MustParseAddr(address)}
	}
	return d
}

// wantsNetBox is a memSource that has filters, as NetBox does.
type wantsNetBox struct{ *memSource }

func (wantsNetBox) AddressWanted() string { return "a primary IP" }

func duplicateRig(t *testing.T, records ...admission.Device) *syncRig {
	t.Helper()
	inv := devices(30)
	inv.Devices = append(inv.Devices, records...)
	rig := newSyncRig(t, keyByAttribute, inv)
	rig.s.Sources[0] = wantsNetBox{rig.src}
	return rig
}

func TestOneMessageHasAllDuplicates(t *testing.T) {
	rig := duplicateRig(t, record("sw-1", "12", "dc1", "10.0.1.1"), record("sw-1", "57", "dc2", ""), record("edge-1", "8", "dc1", "10.0.1.2"),
		record("edge-2", "9", "dc2", "10.0.1.2"))
	res := rig.sync(t)
	const want = "source a: 1 device name and 1 address are there more than once, so port49 can't tell the devices apart: " +
		"sw-1 (ID 12, site dc1; ID 57, site dc2, no address), 10.0.1.2 (edge-1, ID 8, site dc1; edge-2, ID 9, site dc2). Give each device its own name " +
		"and address. Or keep the ones nobody logs in to out with filter.tags: first tag every device that port49 should serve, because one " +
		"without the tag loses its logins"
	if res.Outcome != OutcomeRefused || res.Reason != want || len(linesWith(rig.out.String(), want)) != 1 {
		t.Errorf("%s %s\nlog %s\nwant %s", res.Outcome, res.Reason, rig.out, want)
	}
	if words := plainwords.Find(want); len(words) > 0 {
		t.Errorf("says %q", words)
	}
	if want := []string{"sw-1: source a, ID 12, site dc1", "sw-1: source a, ID 57, site dc2, no address",
		"10.0.1.2: edge-1, source a, ID 8, site dc1", "10.0.1.2: edge-2, source a, ID 9, site dc2"}; !slices.Equal(res.Duplicates, want) {
		t.Errorf("%q", res.Duplicates)
	}
	rig.out.Reset()
	if rig.sync(t); rig.out.Len() != 0 {
		t.Errorf("said again: %s", rig.out)
	}
}

func TestALongListOfDuplicatesIsCut(t *testing.T) {
	var records []admission.Device
	for i := range 30 {
		for site := range 4 {
			records = append(records, record(fmt.Sprintf("sw-%02d", i), fmt.Sprint(100*site+i), fmt.Sprintf("dc%d", site), fmt.Sprintf("10.1.%d.%d", site, i)))
		}
	}
	res := duplicateRig(t, records...).sync(t)
	if !strings.Contains(res.Reason, "30 device names are there more than once") || !strings.Contains(res.Reason, "ID 204, site dc2; and 1 more) and 25 more "+
		"(port49-inventory sync --show-left-out lists them all). Give each device its own name. Or ") || strings.Contains(res.Reason, "sw-05") {
		t.Error(res.Reason)
	}
	if len(res.Duplicates) != 120 {
		t.Errorf("%d records", len(res.Duplicates))
	}
}

// Nobody logs in to either, so both are left out and the rest goes on.
func TestDevicesOfOneNameWithoutAnAddressAreLeftOut(t *testing.T) {
	rig := duplicateRig(t, record("pdu-1", "12", "dc1", ""), record("pdu-1", "57", "dc2", ""), record("pdu-2", "58", "dc2", ""))
	res := rig.sync(t)
	const line = "source a: 2 devices are left out, so port49 can't serve them, because each has no address that port49 can use and shares its " +
		"name with another such device: pdu-1 (ID 12), pdu-1 (ID 57). Ignore the ones nobody needs to log in to. Give each of the others a name " +
		"of its own and a primary IP"
	if res.Outcome != OutcomePublished || len(res.LeftOut) != 2 || len(res.WithoutAddress) != 1 || !slices.Contains(res.LeftOutSummary, line) {
		t.Fatalf("%s %s: %q", res.Outcome, res.Reason, res.LeftOutSummary)
	}
	if words := plainwords.Find(line); len(words) > 0 {
		t.Errorf("says %q", words)
	}
	for _, d := range rig.s.Current().Inv.Devices {
		if d.Name == "pdu-1" {
			t.Error("pdu-1 is published, and which of the two it is nobody knows")
		}
	}
	if n := testutil.ToFloat64(rig.s.Metrics.LeftOut); n != 2 {
		t.Errorf("port49_inventory_devices_left_out is %v", n)
	}
	// One gets an address: now the name could mean either.
	rig.src.inv.Devices[31].Addresses = []netip.Addr{netip.MustParseAddr("10.0.9.9")}
	if res := rig.sync(t); res.Outcome != OutcomeRefused || !strings.Contains(res.Reason, "pdu-1 (ID 12, site dc1, no address; ID 57, site dc2)") {
		t.Errorf("%s %s", res.Outcome, res.Reason)
	}
}

// Left out, the record without an address could get the other's name between two syncs, and nothing would notice.
func TestANameIsADuplicateIfOneRecordHasAnAddress(t *testing.T) {
	rig := duplicateRig(t, record("leaf-x", "12", "dc1", "10.0.1.1"))
	rig.sync(t)
	rig.src.inv.Devices = append(rig.src.inv.Devices, record("leaf-x", "57", "dc2", ""))
	if res := rig.sync(t); res.Outcome != OutcomeRefused {
		t.Fatalf("%+v", res)
	}
	// The address goes over to the other record.
	rig.src.inv.Devices[30].Addresses, rig.src.inv.Devices[31].Addresses = nil, []netip.Addr{netip.MustParseAddr("10.0.9.9")}
	if res := rig.sync(t); res.Outcome != OutcomeRefused || rig.s.Current().Doc.Sequence != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestANameHasAnAddressIfTheTokenMayNotSeeIt(t *testing.T) {
	rig := duplicateRig(t, record("pdu-1", "12", "dc1", ""), record("pdu-1", "57", "dc2", ""))
	w := hiddenDevice("pdu-1", "10.0.0.77", "")
	w.Device.Addresses, w.Device.SourceID = nil, "99"
	rig.src.inv.Withheld = []admission.Withheld{w}
	if res := rig.sync(t); res.Outcome != OutcomeRefused || !strings.Contains(res.Reason, "ID 57, site dc2, no address; ID 99)") {
		t.Errorf("%s %s", res.Outcome, res.Reason)
	}
}

// Whoever may edit a site in the source can't write into the log with its name.
func TestASiteNameCannotWriteALogLine(t *testing.T) {
	rig := duplicateRig(t, record("leaf-x", "12", "dc1", "10.0.1.1"))
	w := hiddenDevice("leaf-x", "10.0.0.77", "")
	w.Device.SourceID = "99"
	w.Device.Attributes = map[string]string{"site": "dc2\nport49-inventory: sync (api): published bundle 9\x1b[2J"}
	rig.src.inv.Withheld = []admission.Withheld{w}
	res := rig.sync(t)
	if res.Outcome != OutcomeRefused || !strings.Contains(res.Reason, "leaf-x (ID 12, site dc1; ID 99)") {
		t.Errorf("%s %q", res.Outcome, res.Reason)
	}
	if said := rig.out.String() + strings.Join(res.Duplicates, ""); strings.Contains(said, "published bundle 9") || strings.Contains(said, "\x1b") {
		t.Errorf("%q", said)
	}
}

// A served device that becomes one of such a pair is out of service: counted, named and bounded like any other.
func TestAServedDeviceThatIsLeftOutForItsNameIsLost(t *testing.T) {
	setup := func(bound int) *syncRig {
		rig := duplicateRig(t, record("leaf-x", "12", "dc1", "10.0.1.1"))
		rig.sync(t)
		rig.out.Reset()
		rest := devices(30)
		rest.Devices[0].Attributes = map[string]string{"site": "dc1"} // a site stays set on another device, or the loss of the attribute is refused
		rig.src.inv.Devices = append(rest.Devices, record("leaf-x", "12", "dc1", ""), record("leaf-x", "57", "dc2", ""))
		rig.s.MaxRemovedPercent = bound
		return rig
	}
	// Over the bound it waits for approval, served as it was, and nothing is lost.
	if rig := setup(1); true {
		res := rig.sync(t)
		if res.Outcome != OutcomePublished || len(res.HeldRemovals) != 1 || res.HeldRemovals[0].Device != "leaf-x" ||
			testutil.ToFloat64(rig.s.Metrics.ServedLost) != 0 {
			t.Fatalf("%s %s %+v", res.Outcome, res.Reason, res.HeldRemovals)
		}
	}
	rig := setup(10)
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || len(linesWith(rig.out.String(), "leaf-x is left out because it has no address that port49 can use")) != 1 ||
		testutil.ToFloat64(rig.s.Metrics.ServedLost) != 1 {
		t.Errorf("%s %s, lost %v:\n%s", res.Outcome, res.Reason, testutil.ToFloat64(rig.s.Metrics.ServedLost), rig.out)
	}
}

// The devices of a source that fails stay as they were, so ones that moved to the other source are in both.
func TestDevicesThatMovedFromASourceThatFailsAreNamedTogether(t *testing.T) {
	rig, b, syncOne, _ := twoSources(t)
	rig.sync(t)
	rig.src.err = errors.New("a is down")
	syncOne("a")
	b.inv.Devices = append(b.inv.Devices, devices(2).Devices...)
	res := syncOne("b")
	if res.Outcome != OutcomeRefused || !strings.Contains(res.Reason, "Give each device its own name, or, if it is one device in two sources, take it out of one") ||
		!strings.Contains(res.Reason, "If leaf-01, leaf-02 moved to b, take them out of b again until a answers") || len(res.Duplicates) != 4 {
		t.Errorf("%s %s", res.Outcome, res.Reason)
	}
}

// NetBox as recorded, except that two of its devices have one name.
func TestNetBoxDevicesOfOneNameAreFoundByTheirIDs(t *testing.T) {
	for _, stack := range []string{"netbox-4", "nautobot-2", "nautobot-3"} {
		t.Run(stack, func(t *testing.T) {
			rig := newSyncRig(t, syncPolicy, admission.Inventory{})
			nb := sottest.New(t, stack, 6)
			nb.View.Names = map[int]string{5: sottest.Name(2)}
			product, _, _ := strings.Cut(stack, "-")
			m := sot.Mapping{Addresses: sot.Addresses{Primary: true}}
			if product == "nautobot" {
				// As the recording was read: it has no list of location types.
				m.Map = map[string]string{"site": "role.name"} // a name the line can show, with no list of locations
			}
			src, err := sot.New(sot.Config{Name: "a", Product: product, URL: nb.URL, CAFile: nb.CAFile, Token: sot.NewSecret("t"), API: "auto",
				PageSize: 50, Log: rig.out, Mapping: m})
			if err != nil {
				t.Fatal(err)
			}
			rig.s.Sources = []Source{src}
			res := rig.sync(t)
			t.Log(res.Reason)
			if res.Outcome != OutcomeRefused || !strings.Contains(res.Reason, "1 device name is there more than once") || strings.Count(res.Reason, "ID ") != 2 ||
				strings.Count(res.Reason, "site ") != 2 || !strings.Contains(res.Reason, "filter.tags") || len(res.Duplicates) != 2 {
				t.Errorf("%s %s", res.Outcome, res.Reason)
			}
		})
	}
}
