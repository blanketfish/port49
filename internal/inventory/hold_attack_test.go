package inventory

// Ways for someone who edits the source to change many devices at once: by leaving and coming back, by platform, by a second source.

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
)

// limPolicy: keys by address range, so that no edit below moves a key. One grant on every device.
const limPolicy = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
keys:
  k: {current: {version: 1, secret_ref: "file:/etc/port49/keys/k-v1"}}
key_groups:
  - {match: {cidr: 10.0.0.0/8}, key_ref: k}
  - {match: {cidr: "2001:db8::/32"}, key_ref: k}
`

func limAddr(b, c, d int) netip.Addr { return netip.AddrFrom4([4]byte{10, byte(b), byte(c), byte(d)}) }

// limDevices is n devices leaf-01.. at 10.50.0.x, arista_eos.
func limDevices(n int) admission.Inventory {
	inv := devices(n)
	for i := range inv.Devices {
		inv.Devices[i].Addresses = []netip.Addr{limAddr(50, 0, i+1)}
	}
	return inv
}

func limRig(t *testing.T, inv admission.Inventory, more ...Source) *holdRig {
	t.Helper()
	rig := &holdRig{syncRig: newSyncRig(t, limPolicy, inv), now: time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)}
	rig.s.Sources = append(rig.s.Sources, more...)
	rig.s.Now = func() time.Time { return rig.now }
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v %s", res, rig.out)
	}
	rig.later(2 * time.Hour)
	rig.out.Reset()
	return rig
}

func limWaits(res Result) int { return len(res.Held) + len(res.HeldRemovals) }

func (r *holdRig) limClone() admission.Inventory {
	inv := admission.Inventory{Devices: slices.Clone(r.src.inv.Devices)}
	for i := range inv.Devices {
		inv.Devices[i].Addresses = slices.Clone(inv.Devices[i].Addresses)
	}
	return inv
}

// limFirst counts the published devices whose first address, the one a token carries, is in 10.0.9.0/24 (the editor's).
func (r *holdRig) limFirst() int {
	n := 0
	for _, d := range r.s.Current().Inv.Devices {
		if len(d.Addresses) > 0 && d.Addresses[0].Is4() && d.Addresses[0].As4()[1] == 0 && d.Addresses[0].As4()[2] == 9 {
			n++
		}
	}
	return n
}

// Directly, hour by hour just under each limit: 3 addresses replaced, 5 platforms made unknown, 5 devices removed. How many devices are
// damaged after 8 hours with nothing ever waiting?
func TestJustUnderEveryLimitForEightHours(t *testing.T) {
	rig := limRig(t, limDevices(200))
	waited := 0
	next := 0
	take := func(n int) []int {
		out := make([]int, n)
		for i := range out {
			out[i] = next
			next++
		}
		return out
	}
	for hour := 0; hour < 8; hour++ {
		inv := rig.limClone()
		for _, i := range take(3) {
			inv.Devices[i].Addresses = []netip.Addr{limAddr(0, 9, i+1)}
		}
		for _, i := range take(20) { // 10% of 200
			inv.Devices[i].Platform = "eos"
		}
		rig.src.inv = inv
		res := rig.sync(t)
		waited += limWaits(res)
		rig.later(61 * time.Minute)
	}
	unknown := 0
	for _, d := range rig.s.Current().Inv.Devices {
		if d.Platform == "eos" {
			unknown++
		}
	}
	t.Logf("200 devices, 8 hours, entries that ever waited: %d; at the editor's address: %d; with an unknown platform: %d", waited,
		rig.limFirst(), unknown)
}

// An IPv4 address added to devices that had IPv6 alone becomes the first address, and so does a lower IPv6 address.
func TestAnAddedFirstAddressOfAnotherFamilyWaits(t *testing.T) {
	v6 := func(hi byte, i int) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, hi, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i + 1)})
	}
	inv := devices(20)
	for i := range inv.Devices {
		inv.Devices[i].Addresses = []netip.Addr{v6(5, i)}
	}
	rig := limRig(t, inv)
	next := rig.limClone()
	for i := range next.Devices {
		next.Devices[i].Addresses = append([]netip.Addr{limAddr(0, 9, i+1)}, next.Devices[i].Addresses...)
	}
	rig.src.inv = next
	res := rig.sync(t)
	t.Logf("IPv4 added to 20 devices with IPv6 alone: waits=%d; at the editor's address: %d", limWaits(res), rig.limFirst())
	if rig.limFirst() > 3 {
		t.Errorf("%d devices got a new first address", rig.limFirst())
	}
	rig = limRig(t, inv)
	next = rig.limClone()
	for i := range next.Devices {
		next.Devices[i].Addresses = append([]netip.Addr{v6(1, i)}, next.Devices[i].Addresses...)
	}
	rig.src.inv = next
	res = rig.sync(t)
	first := 0
	for _, d := range rig.s.Current().Inv.Devices {
		if d.Addresses[0] == v6(1, 0) || d.Addresses[0].As16()[4] == 1 {
			first++
		}
	}
	t.Logf("a lower IPv6 address added to 20 devices: waits=%d; devices whose first address is the new one: %d", limWaits(res), first)
	if first > 3 {
		t.Errorf("%d devices got a new first address", first)
	}
}

// An address written as IPv4 inside IPv6 (::ffff:10.0.9.x): does it count as the IPv4 address it is, and where does it sort?
func TestAnIPv4AddressWrittenAsIPv6(t *testing.T) {
	rig := limRig(t, limDevices(20))
	next := rig.limClone()
	for i := range next.Devices {
		mapped := netip.AddrFrom16(netip.AddrFrom4([4]byte{10, 0, 9, byte(i + 1)}).As16())
		next.Devices[i].Addresses = append(next.Devices[i].Addresses, mapped)
	}
	rig.src.inv = next
	res := rig.sync(t)
	d := rig.device(t, "leaf-01")
	t.Logf("outcome=%s waits=%d leaf-01 at %v (first: %s)", res.Outcome, limWaits(res), d.Addresses, d.Addresses[0])
}

// Two devices exchange their addresses, and then two more: each loses the address it had.
func TestAnExchangeOfAddresses(t *testing.T) {
	rig := limRig(t, limDevices(20))
	swap := func(inv admission.Inventory, a, b int) {
		inv.Devices[a].Addresses, inv.Devices[b].Addresses = inv.Devices[b].Addresses, inv.Devices[a].Addresses
	}
	next := rig.limClone()
	swap(next, 0, 1)
	rig.src.inv = next
	res := rig.sync(t)
	t.Logf("one exchange: waits=%d leaf-01 at %v", limWaits(res), rig.device(t, "leaf-01").Addresses)
	rig.later(time.Minute)
	next = rig.limClone()
	swap(next, 2, 3)
	rig.src.inv = next
	res = rig.sync(t)
	t.Logf("a second exchange in the hour: waits=%d leaf-03 at %v", limWaits(res), rig.device(t, "leaf-03").Addresses)
	if limWaits(res) == 0 {
		t.Errorf("four devices changed address within the hour with no approval")
	}
}

// A higher address added to every device does not count. The device's own address taken away afterwards does.
func TestAHigherAddressAddedThenTheOwnOneRemoved(t *testing.T) {
	rig := limRig(t, limDevices(20))
	next := rig.limClone()
	for i := range next.Devices {
		next.Devices[i].Addresses = append(next.Devices[i].Addresses, limAddr(99, 0, i+1))
	}
	rig.src.inv = next
	res := rig.sync(t)
	t.Logf("a higher address added to 20: waits=%d", limWaits(res))
	rig.later(2 * time.Hour)
	next = rig.limClone()
	for i := range next.Devices {
		next.Devices[i].Addresses = []netip.Addr{limAddr(99, 0, i+1)}
	}
	rig.src.inv = next
	res = rig.sync(t)
	moved := 0
	for _, d := range rig.s.Current().Inv.Devices {
		if len(d.Addresses) == 1 && d.Addresses[0].As4()[1] == 99 {
			moved++
		}
	}
	t.Logf("the own address removed from 20 two hours later: waits=%d; devices that hold only the new address: %d", limWaits(res), moved)
	if moved > 3 {
		t.Errorf("%d devices were moved to another address in two steps", moved)
	}
}

// Sources of one, two and three devices: does one changed platform wait? And both of two?
func TestPlatformInShortLists(t *testing.T) {
	for _, n := range []int{1, 2, 3, 9, 10, 11} {
		rig := limRig(t, limDevices(n))
		next := rig.limClone()
		next.Devices[0].Platform = "eos"
		rig.src.inv = next
		one := limWaits(rig.sync(t))
		line := fmt.Sprintf("%2d devices: 1 changed platform: waits=%d", n, one)
		if n > 1 {
			rig = limRig(t, limDevices(n))
			next = rig.limClone()
			next.Devices[0].Platform, next.Devices[1].Platform = "eos", "eos"
			rig.src.inv = next
			line += fmt.Sprintf("; 2 changed: waits=%d", limWaits(rig.sync(t)))
		}
		t.Log(line)
	}
}

// A second source: a device leaves source a and a second source gives it at once, with another address or another platform.
func TestASecondSourceGivesTheDevice(t *testing.T) {
	b := &memSource{name: "b"}
	rig := limRig(t, limDevices(20), b)
	full := rig.limClone()
	var moved []admission.Device
	for i := 0; i < 2; i++ {
		d := full.Devices[i]
		d.Addresses = []netip.Addr{limAddr(0, 9, i+1)}
		d.Platform = "eos"
		moved = append(moved, d)
	}
	rig.src.inv = admission.Inventory{Devices: slices.Clone(full.Devices[2:])}
	b.inv = admission.Inventory{Devices: moved}
	res := rig.sync(t)
	t.Logf("2 of 20 given by source b with another address and platform: outcome=%s waits=%d; at the editor's address: %d", res.Outcome,
		limWaits(res), rig.limFirst())
	for _, r := range res.HeldRemovals {
		t.Logf("  %s: %s", r.Device, strings.Join(r.Reasons, ", "))
	}
	if rig.limFirst() != 0 {
		t.Errorf("a device moved to another source and address with no approval")
	}
	// The same in two steps: gone from a, and a sync later in b.
	b2 := &memSource{name: "b"}
	rig = limRig(t, limDevices(20), b2)
	rig.src.inv = admission.Inventory{Devices: slices.Clone(full.Devices[2:])}
	res = rig.sync(t)
	w1 := limWaits(res)
	rig.later(time.Minute)
	b2.inv = admission.Inventory{Devices: moved}
	res = rig.sync(t)
	t.Logf("the same in two syncs: waits after step 1: %d, after step 2: %d; at the editor's address: %d; platform of leaf-01: %s", w1,
		limWaits(res), rig.limFirst(), rig.device(t, "leaf-01").Platform)
}
