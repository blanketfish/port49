package inventory

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// withAddresses gives the first n devices of the source the addresses of make(i), i from 1.
func (r *holdRig) withAddresses(n int, make func(i int) []string) {
	for i := 1; i <= n; i++ {
		r.give(fmt.Sprintf("leaf-%02d", i), make(i)...)
	}
}

func addr(base string, i int) string { return fmt.Sprintf("%s.%d", base, i) }

// An address that sorts before the device's own is the one the broker sends with a token, so more than the limit of such devices wait.
func TestAFirstAddressAddedCountsAndWaits(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.withAddresses(4, func(i int) []string { return []string{addr("9.0.0", i), addr("10.0.0", i)} })
	res := rig.sync(t)
	if len(res.Held) != 4 || res.HeldID == "" || len(rig.device(t, "leaf-01").Addresses) != 1 {
		t.Fatalf("%+v", res)
	}
	// The same, one device at a time within the hour.
	rig = newHoldRig(t, 10)
	for i := 1; i <= 4; i++ {
		rig.withAddresses(i, func(i int) []string { return []string{addr("9.0.0", i), addr("10.0.0", i)} })
		res = rig.sync(t)
		rig.later(5 * time.Minute)
		if (len(res.Held) == 1) != (i == 4) {
			t.Fatalf("sync %d: %+v", i, res)
		}
	}
}

// An address that sorts after the device's own, or one of another family, changes nothing that a token carries.
func TestAnAddressAddedAfterTheFirstDoesNotCount(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.withAddresses(10, func(i int) []string {
		return []string{addr("10.0.0", i), addr("10.9.0", i), fmt.Sprintf("fd00::%d", i)}
	})
	if res := rig.sync(t); res.Outcome != OutcomePublished || len(res.Held) != 0 || len(rig.device(t, "leaf-10").Addresses) != 3 {
		t.Fatalf("%+v", res)
	}
}

// The second step of the replacement of an address: the first one goes. It counts even when the first step was long ago.
func TestTheFirstAddressRemovedCounts(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.withAddresses(10, func(i int) []string { return []string{addr("10.0.0", i), addr("10.9.0", i)} })
	rig.sync(t)
	rig.later(48 * time.Hour)
	rig.withAddresses(10, func(i int) []string { return []string{addr("10.9.0", i)} })
	if res := rig.sync(t); len(res.Held) != 10 || len(rig.device(t, "leaf-01").Addresses) != 2 {
		t.Fatalf("%+v", res)
	}
}

// With interface addresses a device has its primary address and a loopback: another loopback, the primary kept, counts.
func TestAnotherLoopbackCounts(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.withAddresses(10, func(i int) []string { return []string{addr("10.0.0", i), addr("10.60.0", i)} })
	rig.sync(t)
	rig.later(2 * time.Hour)
	rig.withAddresses(10, func(i int) []string { return []string{addr("10.0.0", i), addr("10.60.1", i)} })
	res := rig.sync(t)
	if len(res.Held) != 10 || res.Held[0].Text() != "address 10.0.0.1, 10.60.0.1 → 10.0.0.1, 10.60.1.1" {
		t.Fatalf("%+v", res)
	}
}

// An installation with primary addresses only: a second address that sorts last counts nothing, another primary address counts.
func TestPrimaryAddressesOnly(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.withAddresses(10, func(i int) []string { return []string{addr("10.9.0", i)} })
	if res := rig.sync(t); len(res.Held) != 10 {
		t.Fatalf("another primary address: %+v", res)
	}
}

// Two devices that swap their addresses count as two, and a swap of many waits.
func TestAnExchangeOfAddressesBetweenDevicesCounts(t *testing.T) {
	rig := newHoldRig(t, 10)
	for i := 1; i <= 10; i += 2 {
		rig.give(fmt.Sprintf("leaf-%02d", i), addr("10.0.0", i+1))
		rig.give(fmt.Sprintf("leaf-%02d", i+1), addr("10.0.0", i))
	}
	res := rig.sync(t)
	if len(res.Held) != 10 {
		t.Fatalf("%+v", res)
	}
}

// A renumbering that was approved is not asked again at the next sync, and a list that waits does not stop what was published.
func TestAnApprovedRenumberingIsNotAskedAgain(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.withAddresses(10, func(i int) []string { return []string{addr("9.0.0", i), addr("10.0.0", i)} })
	held := rig.sync(t)
	if len(held.Held) != 10 {
		t.Fatalf("%+v", held)
	}
	if cur := rig.s.Current(); cur == nil || cur.Inv.Devices[0].Addresses[0].String() != "10.0.0.1" || len(cur.Inv.Devices) != 10 {
		t.Fatalf("what was published is still served: %+v", cur)
	}
	rig.later(time.Minute)
	if res := rig.sync(t); res.HeldID != held.HeldID {
		t.Fatalf("the list changed by itself: %s then %s", held.HeldID, res.HeldID)
	}
	if res := rig.allow(t, held.HeldID); len(res.Held) != 0 || len(rig.device(t, "leaf-01").Addresses) != 2 {
		t.Fatalf("%+v", res)
	}
	rig.later(time.Minute)
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.Held) != 0 {
		t.Fatalf("asked again: %+v", res)
	}
	rig.later(2 * time.Hour)
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.Held) != 0 {
		t.Fatalf("asked again an hour later: %+v", res)
	}
}

// The first sync after an update compares the new rule with records that were written without it: nothing waits only for that.
func TestTheFirstSyncAfterAnUpdateHoldsNothingForTheNewRule(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.withAddresses(10, func(i int) []string { return []string{addr("10.0.0", i), addr("10.9.0", i)} })
	rig.sync(t) // a list of the kind that was in force before: two addresses each
	rig.later(48 * time.Hour)
	rig.restart(t)
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.Held)+len(res.HeldRemovals) != 0 {
		t.Fatalf("%+v", res)
	}
	if !slices.Equal(rig.device(t, "leaf-01").Addresses, []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.9.0.1")}) ||
		strings.Contains(rig.out.String(), "wait") {
		t.Fatalf("%s", rig.out)
	}
}
