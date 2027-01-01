//go:build linux

package port49d

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
)

// movedTo gives each device an address in 10.<net>.0.0/24.
func movedTo(net byte, devices []admission.Device) []admission.Device {
	for i := range devices {
		a := devices[i].Addresses[0].As4()
		a[1] = net
		devices[i].Addresses = []netip.Addr{netip.AddrFrom4(a)}
	}
	return devices
}

func (rig *reloadRig) addressOf(device string) string {
	r, _ := rig.b.Policy.Load().Admitted(device)
	return fmt.Sprint(r.Device.Addresses)
}

// fileRig serves 20 devices of site room from an inventory_file.
func fileRig(t *testing.T) *reloadRig { return splitRig(t, sitePolicy, 20) }

func TestAFileThatRenumbersManyDevicesIsRefusedUntilItsIDIsAllowed(t *testing.T) {
	rig := fileRig(t)
	rig.writeInventory(t, siteFile(append(movedTo(9, atSite("room", 1, 3)), atSite("room", 4, 20)...)...))
	rig.pollTwice()
	if rig.addressOf("sw3") != "[10.9.0.3]" {
		t.Fatalf("three were refused: %s", rig.out.String())
	}
	rig.writeInventory(t, siteFile(movedTo(9, atSite("room", 1, 20))...))
	rig.pollTwice()
	if rig.addressOf("sw4") != "[10.0.0.4]" {
		t.Fatalf("17 went through: %s", rig.out.String())
	}
	inOrder(t, rig.out.String(), "refused", "gives 17 devices another TACACS+ key, transport or address", "another address: 17 devices (", "undo the edit")
	rig.sighupWith(t, "approve_changes: "+rig.idSaid(t))
	if rig.addressOf("sw4") != "[10.9.0.4]" {
		t.Fatalf("the ID did not let it through: %s", rig.out.String())
	}
}

func TestTheOldAddressesComeBackWithoutLeaveForADay(t *testing.T) {
	for name, c := range map[string]struct {
		after time.Duration
		back  string
	}{"after an hour": {time.Hour, "[10.0.0.1]"}, "after 25 hours": {25 * time.Hour, "[10.9.0.1]"}} {
		rig := fileRig(t)
		rig.writeInventory(t, siteFile(movedTo(9, atSite("room", 1, 20))...))
		rig.pollTwice()
		rig.sighupWith(t, "approve_changes: "+rig.idSaid(t))
		rig.now = rig.now.Add(c.after)
		rig.writeInventory(t, siteFile(atSite("room", 1, 20)...))
		rig.pollTwice()
		if got := rig.addressOf("sw1"); got != c.back {
			t.Errorf("%s: %s, want %s: %s", name, got, c.back, rig.out.String())
		}
	}
}

// The alert of a start on a wrong file ends with the undo, though every device has its key all the time.
func TestAStartOnAFileWithWrongAddressesIsSaidAndUndone(t *testing.T) {
	rig := fileRig(t).startAgain(t, sitePolicy, siteFile(movedTo(9, atSite("room", 1, 20))...))
	if rig.addressOf("sw1") != "[10.9.0.1]" || unconfirmed(rig) != 20 {
		t.Fatalf("gauge %v: %s", unconfirmed(rig), rig.out.String())
	}
	inOrder(t, rig.out.String(), "keys: at a start of port49d, 20 devices got another TACACS+ key, transport or address: another address: 20 devices")
	rig.writeInventory(t, siteFile(atSite("room", 1, 20)...))
	rig.pollTwice()
	if rig.addressOf("sw1") != "[10.0.0.1]" || unconfirmed(rig) != 0 {
		t.Fatalf("gauge %v after the undo: %s", unconfirmed(rig), rig.out.String())
	}
	if strings.Contains(rig.out.String(), "their logins fail now") {
		t.Errorf("the repair of a start is said as if it were one more fault: %s", rig.out.String())
	}
}

// The policy changes the key and the file the address of the same four devices: they are four, however the two changes are split.
func TestAKeyByThePolicyAndAnAddressByTheFileAreCountedOnce(t *testing.T) {
	rig := splitRig(t, sitePolicy, 4)
	rig.write(t, roomToCore())
	rig.writeInventory(t, siteFile(movedTo(9, atSite("room", 1, 4))...))
	rig.sighupWith(t, "max_connection_changes: 3")
	if rig.keyOf("sw1") != "k" || rig.addressOf("sw1") != "[10.0.0.1]" {
		t.Fatalf("went through: %s", rig.out.String())
	}
	rig.sighupWith(t, "max_connection_changes: 4")
	if rig.keyOf("sw1") != "core" || rig.addressOf("sw1") != "[10.9.0.1]" {
		t.Fatalf("four devices were counted as more: %s", rig.out.String())
	}
}

// The file swaps the addresses of two devices among many changes: the page comes with the refusal, and ends with
// the undo or the ID.
func TestARefusedFileThatGivesAHeldAddressAwayPages(t *testing.T) {
	room := siteFile(atSite("room", 1, 20)...)
	devices := movedTo(9, atSite("room", 1, 20))
	devices[0].Addresses = atSite("room", 2, 2)[0].Addresses
	claimed := func(rig *reloadRig) float64 { return testutil.ToFloat64(rig.m.HeldAddressesClaimed) }
	rig := fileRig(t)
	rig.writeInventory(t, siteFile(devices...))
	rig.pollTwice()
	if rig.addressOf("sw2") != "[10.0.0.2]" || claimed(rig) != 1 {
		t.Fatalf("gauge %v: %s", claimed(rig), rig.out.String())
	}
	inOrder(t, rig.out.String(), "inventory.approve_changes: ", "port49 still treats whoever connects from 10.0.0.2 as sw2. The inventory says it's sw1 now")
	// Another fault in the file ends nothing, and neither does a file that can't be parsed.
	rig.r.cfg.MaxRemovedPercent = 10
	for _, file := range []string{siteFile(devices[:10]...), "devices: ["} {
		rig.writeInventory(t, file)
		rig.pollTwice()
		if claimed(rig) != 1 {
			t.Fatalf("gauge %v: %s", claimed(rig), rig.out.String())
		}
	}
	// The claim undone does, though the file is still refused.
	rig.writeInventory(t, siteFile(atSite("room", 1, 10)...))
	rig.pollTwice()
	if claimed(rig) != 0 || testutil.ToFloat64(rig.m.InventoryFileRefused) != 1 {
		t.Fatalf("gauge %v without the claim: %s", claimed(rig), rig.out.String())
	}
	rig.writeInventory(t, siteFile(devices...))
	rig.pollTwice()
	rig.writeInventory(t, room)
	rig.pollTwice()
	if claimed(rig) != 0 {
		t.Fatalf("gauge %v after the undo: %s", claimed(rig), rig.out.String())
	}
	rig.writeInventory(t, siteFile(devices...))
	rig.pollTwice()
	rig.sighupWith(t, "approve_changes: "+rig.idSaid(t))
	if rig.addressOf("sw1") != "[10.0.0.2]" || claimed(rig) != 0 {
		t.Fatalf("gauge %v after the ID: %s", claimed(rig), rig.out.String())
	}
}

func TestThePageForAHeldAddressComesAgainAfterARestart(t *testing.T) {
	out := captureStderr(t)
	cfgPath, cfg := siteDaemon(t)
	devices := movedTo(9, atSite("room", 1, 5))
	devices[0].Addresses = atSite("room", 2, 2)[0].Addresses
	_, stop := startDaemonOn(t, cfgPath, out)
	writePolicyFile(t, cfg.InventoryFile, siteFile(devices...))
	waitMetric(t, out, "port49_inventory_held_addresses_claimed 1")
	waitForRecord(t, cfg, func(l lastRun) bool { return l.Inventory.Refused != nil })
	stop()
	startDaemonOn(t, cfgPath, out)
	inOrder(t, out.String(), "port49d: inventory: "+usesLastRun)
	waitMetric(t, out, "port49_inventory_held_addresses_claimed 1")
}

// withFirst gives each device one more address, a lower one than its own.
func withFirst(net byte, devices []admission.Device) []admission.Device {
	for i := range devices {
		a := devices[i].Addresses[0].As4()
		a[0], a[1] = 9, net
		devices[i].Addresses = append([]netip.Addr{netip.AddrFrom4(a)}, devices[i].Addresses...)
	}
	return devices
}

// siteFileAll is siteFile with every address of each device, in order.
func siteFileAll(devices ...admission.Device) string {
	var b strings.Builder
	b.WriteString("devices:\n")
	for _, d := range devices {
		var list []string
		for _, a := range d.Addresses {
			list = append(list, a.String())
		}
		fmt.Fprintf(&b, "  - {name: %s, platform: arista_eos, addresses: [%s], attributes: {site: %s}}\n", d.Name, strings.Join(list, ", "), d.Attributes["site"])
	}
	return b.String()
}

// A file that gives devices another first address, or takes one of two away, is taken: those devices go on working, and the log says
// who. A file that replaces the addresses is refused as before.
func TestAFileThatAddsAFirstAddressOrLosesOneIsTakenWithAWarning(t *testing.T) {
	rig := fileRig(t)
	rig.writeInventory(t, siteFileAll(append(withFirst(8, atSite("room", 1, 10)), atSite("room", 11, 20)...)...))
	rig.pollTwice()
	if got := rig.addressOf("sw10"); got != "[9.8.0.10 10.0.0.10]" {
		t.Fatalf("a first address added to 10 devices: %s\n%s", got, rig.out.String())
	}
	inOrder(t, rig.out.String(), "10 devices with a lost address or another first one: sw1, sw10, sw2 and 7 more", "its logins go on")
	if strings.Contains(rig.out.String(), "reload (inventory file changed) refused") {
		t.Errorf("refused:\n%s", rig.out.String())
	}
	lost := withFirst(8, atSite("room", 1, 10))
	for i := range lost {
		lost[i].Addresses = lost[i].Addresses[:1]
	}
	rig.writeInventory(t, siteFileAll(append(lost, atSite("room", 11, 20)...)...))
	rig.pollTwice()
	if got := rig.addressOf("sw10"); got != "[9.8.0.10]" {
		t.Fatalf("one of two lost on 10 devices: %s\n%s", got, rig.out.String())
	}
}
