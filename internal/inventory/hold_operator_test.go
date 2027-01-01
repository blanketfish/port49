package inventory

// An ordinary day for the operator, a list that waits, and what a person reads.

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
)

func limWords(s string) int { return len(strings.Fields(s)) }

// lastLine is the service's last log line with word in it.
func (r *holdRig) limLogLine(word string) string {
	lines := strings.Split(strings.TrimSpace(r.out.String()), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.Contains(lines[i], word) {
			return lines[i]
		}
	}
	return ""
}

func (r *holdRig) limApprove(id string, devices ...string) (Result, error) {
	return r.s.Approve(context.Background(), "user:alice@example.com", id, devices)
}

// Loopbacks that sort before the primary address are added to 40 of 50 devices, an honest change that now waits. Someone looks at the
// list. Before they approve, the source changes a little: the other 10 get theirs. What does the approval of the first ID do, is
// anything asked again at the next sync, and does one more change within the hour pass?
func TestLoopbacksAddedToAFleetThenALittleMore(t *testing.T) {
	rig := limRig(t, limDevices(50))
	lo := func(n int) {
		inv := rig.limClone()
		for i := 0; i < n; i++ {
			inv.Devices[i].Addresses = []netip.Addr{limAddr(0, 255, i+1), limAddr(50, 0, i+1)}
		}
		rig.src.inv = inv
	}
	lo(40)
	res := rig.sync(t)
	t.Logf("40 loopbacks added: waits=%d id=%s", limWaits(res), res.HeldID)
	line := rig.limLogLine("approv")
	t.Logf("the log line has %d words:\n%s", limWords(line), line)
	pre := rig.s.Preview(context.Background())
	id1 := pre.HeldID
	rig.later(5 * time.Minute)
	lo(50)
	res = rig.sync(t) // the schedule runs before the person approves
	id2 := res.HeldID
	t.Logf("the other 10 follow: waits=%d id=%s (was %s)", limWaits(res), id2, id1)
	got, err := rig.limApprove(id1)
	t.Logf("approving the first ID: err=%v outcome=%s allowed=%d still waiting=%d new id=%s", err, got.Outcome, len(got.Allowed), limWaits(got), got.HeldID)
	if err == nil && len(got.Allowed) == 0 {
		t.Logf("nothing was approved by the first ID: the person has to look and touch again")
	}
	if limWaits(got) > 0 {
		got2, err2 := rig.limApprove(got.HeldID)
		t.Logf("approving the second ID: err=%v allowed=%d still waiting=%d", err2, len(got2.Allowed), limWaits(got2))
	}
	rig.later(time.Minute)
	res = rig.sync(t)
	t.Logf("the next sync: waits=%d; devices with the loopback first: %d of 50", limWaits(res), func() int {
		n := 0
		for _, d := range rig.s.Current().Inv.Devices {
			if d.Addresses[0].As4()[2] == 255 {
				n++
			}
		}
		return n
	}())
	if limWaits(res) != 0 {
		t.Errorf("the approved list is asked again at the next sync")
	}
	// One router is replaced within the same hour and gets another address.
	rig.later(time.Minute)
	inv := rig.limClone()
	inv.Devices[49].Addresses = []netip.Addr{limAddr(0, 255, 50), limAddr(60, 0, 50)}
	rig.src.inv = inv
	res = rig.sync(t)
	t.Logf("one more device changes within the hour after the approval: waits=%d", limWaits(res))
	if limWaits(res) != 0 {
		t.Errorf("after an approval of 50, one changed device within the hour waits: approved devices count toward the hour")
	}
}

// A device of the list changes again before the approval: the other 39 are what the person saw.
func TestOneDeviceOfTheListChangesAgainBeforeTheApproval(t *testing.T) {
	rig := limRig(t, limDevices(50))
	inv := rig.limClone()
	for i := 0; i < 40; i++ {
		inv.Devices[i].Addresses = []netip.Addr{limAddr(0, 255, i+1), limAddr(50, 0, i+1)}
	}
	rig.src.inv = inv
	res := rig.sync(t)
	id := res.HeldID
	rig.later(time.Minute)
	inv = rig.limClone()
	inv.Devices[0].Addresses = []netip.Addr{limAddr(0, 254, 1), limAddr(50, 0, 1)}
	rig.src.inv = inv
	got, err := rig.limApprove(id)
	t.Logf("approving the ID after leaf-01 changed again: err=%v allowed=%d still waiting=%d new id=%s", err, len(got.Allowed), limWaits(got), got.HeldID)
	if err == nil && len(got.Allowed) < 39 {
		t.Errorf("one device changed again, and the approval let %d of the other 39 through", len(got.Allowed))
	}
}

// A platform name is corrected for 50 devices from one port49 knows to another it knows (a fleet recorded as NX-OS that is EOS).
// One approval, nothing asked again, and one more correction within the hour.
func TestAPlatformCorrectedForAFleet(t *testing.T) {
	inv := limDevices(50)
	for i := range inv.Devices {
		inv.Devices[i].Platform = "cisco_nxos"
	}
	rig := limRig(t, inv)
	next := rig.limClone()
	for i := 0; i < 49; i++ {
		next.Devices[i].Platform = "arista_eos"
	}
	rig.src.inv = next
	res := rig.sync(t)
	line := rig.limLogLine("wait")
	t.Logf("49 platforms corrected: waits=%d id=%s; the log line has %d words:\n%s", limWaits(res), res.HeldID, limWords(line), line)
	got, err := rig.limApprove(res.HeldID)
	t.Logf("approved: err=%v allowed=%d approved entries=%d still waiting=%d", err, len(got.Allowed), len(got.ApprovedRemovals), limWaits(got))
	rig.later(time.Minute)
	res = rig.sync(t)
	if limWaits(res) != 0 {
		t.Errorf("asked again at the next sync: %d", limWaits(res))
	}
	rig.later(time.Minute)
	next = rig.limClone()
	next.Devices[49].Platform = "arista_eos"
	rig.src.inv = next
	res = rig.sync(t)
	t.Logf("the last device corrected within the hour after the approval: waits=%d", limWaits(res))
	if limWaits(res) != 0 {
		t.Errorf("after an approval of 49, one more corrected platform within the hour waits")
	}
}

// What an ordinary day brings: a new site, a router swapped for another make at the same address, a router swapped with a new address,
// a primary address set for a device that had none.
func TestOrdinaryDay(t *testing.T) {
	inv := limDevices(30)
	inv.Devices[29].Addresses = nil // a device that has no address yet
	rig := limRig(t, inv)
	t.Logf("at the start leaf-30 has %d addresses", len(rig.device(t, "leaf-30").Addresses))
	// A new site: 20 devices.
	next := rig.limClone()
	for i := 0; i < 20; i++ {
		next.Devices = append(next.Devices, admission.Device{Name: "new-" + string(rune('a'+i)), Platform: "arista_eos",
			Addresses: []netip.Addr{limAddr(70, 0, i+1)}, Attributes: map[string]string{"site": "new"}})
	}
	rig.src.inv = next
	res := rig.sync(t)
	t.Logf("a new site of 20: outcome=%s waits=%d", res.Outcome, limWaits(res))
	if limWaits(res) != 0 {
		t.Errorf("a new site waits")
	}
	rig.later(2 * time.Hour)
	// A router swapped for another make, same name and address.
	next = rig.limClone()
	next.Devices[0].Platform = "cisco_iosxe"
	rig.src.inv = next
	res = rig.sync(t)
	t.Logf("one router swapped for another make: waits=%d platform=%s", limWaits(res), rig.device(t, "leaf-01").Platform)
	if limWaits(res) != 0 {
		t.Errorf("one swapped router waits")
	}
	// A second one within the hour, with a new address too.
	rig.later(10 * time.Minute)
	next = rig.limClone()
	next.Devices[1].Platform = "cisco_iosxe"
	next.Devices[1].Addresses = []netip.Addr{limAddr(51, 0, 2)}
	rig.src.inv = next
	res = rig.sync(t)
	t.Logf("a second swapped router in the hour, with a new address: waits=%d (50 devices; 10%% is 5)", limWaits(res))
	for _, r := range res.HeldRemovals {
		t.Logf("  %s: %s: %s", r.Device, strings.Join(r.Reasons, ", "), strings.Join(r.Why, " | "))
	}
	rig.later(2 * time.Hour)
	// The primary address set for the first time.
	next = rig.limClone()
	next.Devices[29].Addresses = []netip.Addr{limAddr(50, 0, 30)}
	rig.src.inv = next
	res = rig.sync(t)
	t.Logf("a first address for leaf-30: waits=%d", limWaits(res))
	if limWaits(res) != 0 {
		t.Errorf("a first address waits")
	}
}

// With all_interfaces every link address is an address of the device. A spine is taken out: each of 8 leaves loses one link address
// and keeps its loopback and its other links. A VLAN is retired: each of 8 leaves loses one address.
func TestASpineLessWithAllInterfaces(t *testing.T) {
	inv := devices(8)
	for i := range inv.Devices {
		inv.Devices[i].Addresses = []netip.Addr{limAddr(0, 0, i+1), limAddr(1, 1, i+1), limAddr(1, 2, i+1), limAddr(1, 3, i+1)}
	}
	rig := limRig(t, inv)
	next := rig.limClone()
	for i := range next.Devices {
		next.Devices[i].Addresses = next.Devices[i].Addresses[:3] // the link to spine 3 is gone
	}
	rig.src.inv = next
	res := rig.sync(t)
	t.Logf("8 leaves lose the link address to one spine and keep their loopback (the first address) and two links: waits=%d", limWaits(res))
	if len(res.Held) > 0 {
		t.Logf("  first row: %s %s", res.Held[0].Device, res.Held[0].Text())
	}
}

// A list waits: 20 of 50 devices would get another platform. Meanwhile a stolen device is taken out of the source, and one router gets
// another address. Then time passes.
func TestWhileAListWaits(t *testing.T) {
	rig := limRig(t, limDevices(50))
	next := rig.limClone()
	for i := 0; i < 20; i++ {
		next.Devices[i].Platform = "eos"
	}
	rig.src.inv = next
	res := rig.sync(t)
	id := res.HeldID
	t.Logf("20 of 50 would get another platform: waits=%d; leaf-01 is still %s", limWaits(res), rig.device(t, "leaf-01").Platform)
	rig.later(10 * time.Minute)
	// The stolen device: leaf-50 is removed from the source.
	next = rig.limClone()
	next.Devices = next.Devices[:49]
	rig.src.inv = next
	res = rig.sync(t)
	_, still := func() (admission.Device, bool) {
		for _, d := range rig.s.Current().Inv.Devices {
			if d.Name == "leaf-50" {
				return d, true
			}
		}
		return admission.Device{}, false
	}()
	t.Logf("a stolen device is removed while the list waits: waits=%d; leaf-50 is still served: %v; id %s (was %s)", limWaits(res), still, res.HeldID, id)
	if still {
		for _, r := range res.HeldRemovals {
			if r.Device == "leaf-50" {
				t.Logf("  leaf-50: %s: note=%s: %s", strings.Join(r.Reasons, ", "), r.Note, strings.Join(r.Why, " | "))
			}
		}
		got, err := rig.limApprove(res.HeldID, "leaf-50")
		gone := !slices.ContainsFunc(rig.s.Current().Inv.Devices, func(d admission.Device) bool { return d.Name == "leaf-50" })
		t.Logf("  approved alone with --device: err=%v; leaf-50 gone: %v; still waiting: %d", err, gone, limWaits(got))
		t.Errorf("one removed device of 50 waits because another list waits: a stolen device stays served until someone approves it")
	}
	// One router gets another address.
	rig.later(10 * time.Minute)
	next = rig.limClone()
	next.Devices[40].Addresses = []netip.Addr{limAddr(51, 0, 41)}
	rig.src.inv = next
	res = rig.sync(t)
	t.Logf("one router gets another address while the list waits: waits=%d; leaf-41 at %v", limWaits(res), rig.device(t, "leaf-41").Addresses)
	if rig.device(t, "leaf-41").Addresses[0] != limAddr(51, 0, 41) {
		t.Errorf("one changed address waits because another list waits")
	}
	// Time passes and nobody approves.
	for _, d := range []time.Duration{2 * time.Hour, 24 * time.Hour, 8 * 24 * time.Hour} {
		rig.later(d)
		res = rig.sync(t)
		_, known := rig.s.Waiting(res.HeldID)
		t.Logf("%s later: outcome=%s waits=%d; leaf-01 is still %s; the ID can be approved: %v", d, res.Outcome, limWaits(res),
			rig.device(t, "leaf-01").Platform, known)
	}
}

// A list of changed addresses waits: 5 of 50 lose an address. Meanwhile one router is replaced and gets another address, a stolen
// device is removed, and a platform is corrected on one device.
func TestWhileAnAddressListWaits(t *testing.T) {
	rig := limRig(t, limDevices(50))
	next := rig.limClone()
	for i := 0; i < 5; i++ {
		next.Devices[i].Addresses = []netip.Addr{limAddr(51, 0, i+1)}
	}
	rig.src.inv = next
	res := rig.sync(t)
	id := res.HeldID
	t.Logf("5 of 50 get another address: waits=%d id=%s", limWaits(res), id)
	rig.later(10 * time.Minute)
	next = rig.limClone()
	next.Devices[40].Addresses = []netip.Addr{limAddr(51, 0, 41)}
	rig.src.inv = next
	res = rig.sync(t)
	t.Logf("one more router gets another address 10 minutes later: waits=%d id=%s; leaf-41 at %v", limWaits(res), res.HeldID,
		rig.device(t, "leaf-41").Addresses)
	rig.later(2 * time.Hour)
	res = rig.sync(t)
	t.Logf("two hours later, nothing else changed: waits=%d; leaf-41 at %v", limWaits(res), rig.device(t, "leaf-41").Addresses)
	if rig.device(t, "leaf-41").Addresses[0] != limAddr(51, 0, 41) {
		got, err := rig.limApprove(res.HeldID, "leaf-41")
		t.Logf("approved alone: err=%v allowed=%d; leaf-41 at %v; still waiting=%d", err, len(got.Allowed), rig.device(t, "leaf-41").Addresses, limWaits(got))
	}
	next = rig.limClone()
	next.Devices = next.Devices[:49]
	rig.src.inv = next
	res = rig.sync(t)
	gone := !slices.ContainsFunc(rig.s.Current().Inv.Devices, func(d admission.Device) bool { return d.Name == "leaf-50" })
	t.Logf("a stolen device is removed while the list waits: leaf-50 gone: %v; waits=%d", gone, limWaits(res))
	if !gone {
		t.Errorf("a removed device stays while a list of addresses waits")
	}
}

// S5: another list is stored under the ID of the one a dry run shows now (a made collision). What does the person see?
func TestADryRunWhoseIDIsTaken(t *testing.T) {
	rig := limRig(t, limDevices(20))
	next := rig.limClone()
	for i := 0; i < 5; i++ {
		next.Devices[i].Addresses = []netip.Addr{limAddr(51, 0, i+1)}
	}
	rig.src.inv = next
	pre := rig.s.Preview(context.Background())
	id := pre.HeldID
	t.Logf("the dry run shows %d changes under %s; first: %s %s", len(pre.Held), id, pre.Held[0].Device, pre.Held[0].Text())
	// The editor's other list with the same ID: the same devices, other addresses.
	other := rig.limClone()
	for i := 0; i < 5; i++ {
		other.Devices[i].Addresses = []netip.Addr{limAddr(0, 9, i+1)}
	}
	rig.src.inv = other
	pre2 := rig.s.Preview(context.Background())
	t.Logf("the editor's list has ID %s; first: %s %s", pre2.HeldID, pre2.Held[0].Device, pre2.Held[0].Text())
	// Make the collision: store the first list under the second one's ID, as a list shown earlier.
	st := *rig.s.changes
	st.Shown = slices.Clone(st.Shown)
	for i := range st.Shown {
		if st.Shown[i].ID == pre2.HeldID {
			st.Shown[i].Changes = pre.Held
		}
	}
	if err := rig.s.saveChanges(st); err != nil {
		t.Fatal(err)
	}
	pre3 := rig.s.Preview(context.Background())
	t.Logf("a dry run now: outcome=%s reason=%q id=%s first: %s %s", pre3.Outcome, pre3.Reason, pre3.HeldID, pre3.Held[0].Device, pre3.Held[0].Text())
	wt, ok := rig.s.Waiting(pre3.HeldID)
	if ok {
		t.Logf("`--approve %s` prints before the touch: %s %s", pre3.HeldID, wt.Held[0].Device, wt.Held[0].Text())
	}
	got, err := rig.limApprove(pre3.HeldID)
	t.Logf("the approval: err=%v outcome=%s allowed=%d still waiting=%d id=%s; leaf-01 at %v", err, got.Outcome, len(got.Allowed), limWaits(got),
		got.HeldID, rig.device(t, "leaf-01").Addresses)
	if len(got.Allowed) != 0 {
		t.Errorf("the editor's list went through under the ID of the list that was shown")
	}
}
