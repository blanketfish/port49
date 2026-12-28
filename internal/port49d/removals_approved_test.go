package port49d

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/inventory"
)

// A signed list names the removals a person approved, and port49d and the broker leave exactly those out of their own limit
// (plan: approve-removals, tasks 1 and 2). Everything else is counted as before.

var bothRoles = []config.Role{config.RoleDaemon, config.RoleBroker}

// asRole makes the rig's reloader port49d or the broker.
func (rig *serviceRig) asRole(role config.Role) {
	rig.r.cfg.Role = role
	rig.r.proc = procOf(rig.r.cfg)
}

// leaves is leaf1 to leafN at 10.0.0.i.
func leaves(n int) []admission.Device {
	var out []admission.Device
	for i := 1; i <= n; i++ {
		out = append(out, deviceAt(fmt.Sprintf("leaf%d", i), fmt.Sprintf("10.0.0.%d", i)))
	}
	return out
}

// docOf is a list as the service seals it at at, with the removals it names, opened as port49d opens it.
func (rig *serviceRig) docOf(t *testing.T, seq int64, at time.Time, policyBody string, devs []admission.Device,
	approved []bundle.ApprovedRemoval, held []string) received {
	t.Helper()
	d := bundle.NewDocument(seq, at, []byte(policyBody), "1.1.0", admission.Inventory{Devices: devs}, nil)
	d.ApprovedRemovals, d.HeldRemovals = approved, held
	raw, err := bundle.Seal(d, rig.key)
	if err != nil {
		t.Fatal(err)
	}
	doc, inv, err := bundle.Open(raw, []ed25519.PublicKey{rig.pub})
	if err != nil {
		t.Fatal(err)
	}
	return received{pub: &inventory.Published{Raw: raw, Doc: doc, Inv: inv}, raw: raw, etag: bundle.ETag(raw)}
}

// at is the clock the rig's lists are published by: step minutes after the first.
func (rig *serviceRig) at(step int) time.Time {
	return rig.start.Add(time.Duration(step) * time.Minute)
}

// receiveAt moves the rig's clock to step and receives d.
func (rig *serviceRig) receiveAt(step int, d received) {
	rig.now = rig.at(step)
	rig.receive(d)
}

func gone(at time.Time, how string, names ...string) []bundle.ApprovedRemoval {
	var out []bundle.ApprovedRemoval
	for _, n := range names {
		out = append(out, bundle.ApprovedRemoval{Device: n, How: how, At: at})
	}
	return out
}

func (rig *serviceRig) devices() int { return len(rig.b.Policy.Load().Devices()) }

// 1. Approved removals are not counted; the others are, and the refusal says so.
func TestApprovedRemovalsAreLeftOutOfTheLimit(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		rig.receiveAt(1, rig.docOf(t, 2, rig.at(1), groupedPolicy, leaves(5), gone(rig.at(1), bundle.Removed, "leaf6", "leaf7", "leaf8"), nil))
		if rig.devices() != 5 || rig.r.seq != 2 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 {
			t.Fatalf("%v: 3 of 8 approved and not applied: %s", role, rig.out.String())
		}

		rig = newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		rig.receiveAt(1, rig.docOf(t, 2, rig.at(1), groupedPolicy, leaves(5), gone(rig.at(1), bundle.Removed, "leaf6", "leaf7"), nil))
		out := rig.out.String()
		if rig.devices() != 8 || rig.r.seq != 1 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 ||
			!strings.Contains(out, "removes 1 of 8 devices") || !strings.Contains(out, "(2 more were approved and are not counted)") {
			t.Fatalf("%v: 3 gone, 2 approved: %s", role, out)
		}
	}
}

// 2. An approval is for one way of leaving service.
func TestAnApprovalForAnotherReasonCountsForNothing(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		rig.receiveAt(1, rig.docOf(t, 2, rig.at(1), groupedPolicy, leaves(5), gone(rig.at(1), bundle.NoLogin, "leaf6", "leaf7", "leaf8"), nil))
		if rig.devices() != 8 || !strings.Contains(rig.out.String(), "removes 3 of 8 devices") {
			t.Fatalf("%v: approved as no_login, but gone: %s", role, rig.out.String())
		}
	}
}

// 3. A reader that missed lists takes the one that still names the approvals.
func TestALaterListStillNamesTheApprovalsOfTheOnesMissed(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 40, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		approved := append(gone(rig.at(3), bundle.Removed, "leaf8"), gone(rig.at(7), bundle.Removed, "leaf6", "leaf7")...)
		rig.receiveAt(10, rig.docOf(t, 50, rig.at(10), groupedPolicy, leaves(5), approved, nil))
		if rig.devices() != 5 || rig.r.seq != 50 {
			t.Fatalf("%v: lists 43 to 49 missed, and list 50 not applied: %s", role, rig.out.String())
		}
	}
}

// 4. After a restart, from the copy it saved or the service's mirror.
func TestApprovedRemovalsHoldAfterARestartAndAtAStart(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		first := rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(8), nil, nil)
		rig.receiveAt(0, first)
		rig.restart(t)
		rig.receiveAt(1, rig.docOf(t, 2, rig.at(1), groupedPolicy, leaves(5), gone(rig.at(1), bundle.Removed, "leaf6", "leaf7", "leaf8"), nil))
		if rig.devices() != 5 || rig.r.seq != 2 {
			t.Fatalf("%v: after a restart: %s", role, rig.out.String())
		}

		// At a start: the mirror's copy against the persisted one.
		named := rig.docOf(t, 2, rig.at(1), groupedPolicy, leaves(5), gone(rig.at(1), bundle.Removed, "leaf6", "leaf7", "leaf8"), nil)
		bare := rig.docOf(t, 2, rig.at(1), groupedPolicy, leaves(5), nil, nil)
		// Approved before the persisted copy was published: the copy already had them out or back.
		stale := rig.docOf(t, 2, rig.at(1), groupedPolicy, leaves(5), gone(rig.at(0), bundle.Removed, "leaf6", "leaf7", "leaf8"), nil)
		for name, c := range map[string]struct {
			mirror received
			taken  bool
		}{"approved": {named, true}, "not approved": {bare, false}, "approved before the copy": {stale, false}} {
			rig.now = rig.at(2)
			var got coldPick
			var err error
			cfg := rig.cfg
			cfg.Role = role
			rig.with(func() {
				got, err = startCopy(cfg, []coldPick{{p: c.mirror.pub, from: "the mirror's copy"}, {p: first.pub, from: "the persisted copy"}}, rig.m)
			})
			if err != nil || (got.from == "the mirror's copy") != c.taken {
				t.Fatalf("%v, %v: started from %q: %v", role, name, got.from, err)
			}
		}
	}
}

// 5. An old approval does not excuse a later loss.
func TestAnApprovalOlderThanTheListInForceExcusesNothing(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 40, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		old := gone(rig.at(3), bundle.Removed, "leaf6", "leaf7", "leaf8")
		rig.receiveAt(3, rig.docOf(t, 43, rig.at(3), groupedPolicy, leaves(5), old, nil)) // approved and gone
		rig.receiveAt(5, rig.docOf(t, 45, rig.at(5), groupedPolicy, leaves(8), nil, nil)) // back in the source
		if rig.devices() != 8 {
			t.Fatalf("%v: they are back: %s", role, rig.out.String())
		}
		rig.receiveAt(6, rig.docOf(t, 46, rig.at(6), groupedPolicy, leaves(8), nil, nil))
		rig.receiveAt(10, rig.docOf(t, 50, rig.at(10), groupedPolicy, leaves(5), old, nil)) // gone again, by mistake
		if rig.devices() != 8 || rig.r.seq != 46 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 ||
			!strings.Contains(rig.out.String(), "removes 3 of 8 devices") {
			t.Fatalf("%v: a loss that nobody approved went through: %s", role, rig.out.String())
		}
		// An entry as old as the list in force is not newer either.
		rig.receiveAt(11, rig.docOf(t, 51, rig.at(11), groupedPolicy, leaves(5), gone(rig.at(6), bundle.Removed, "leaf6", "leaf7", "leaf8"), nil))
		if rig.devices() != 8 {
			t.Fatalf("%v: an entry as old as the list in force excused: %s", role, rig.out.String())
		}
	}
}

// 6. Nobody has counted what the service takes out first after an inventory_file.
func TestTheFirstListAfterAFileExcusesNothing(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.r.cfg.MaxRemovedPercent = 100
		rig.receiveAt(0, rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		// What the start from an inventory_file leaves: nothing from the service in force.
		rig.r.inForce, rig.r.seq, rig.r.docPolicy, rig.r.latest, rig.r.latestRaw = "", 0, "", nil, nil
		rig.r.inForceAt = rig.r.inForceAt.AddDate(-1, 0, 0)
		rig.r.cfg.MaxRemovedPercent = 10
		rig.r.onFile = true
		rig.receiveAt(1, rig.docOf(t, 1, rig.at(1), groupedPolicy, leaves(5), gone(rig.at(1), bundle.Removed, "leaf6", "leaf7", "leaf8"), nil))
		if rig.devices() != 8 || !rig.r.onFile || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 {
			t.Fatalf("%v: approvals counted on the first list: %s", role, rig.out.String())
		}
	}
}

// restoredRig is a rig with leaf1 to leaf7 in force, and leaf8 taken out by an approval at list 42. The service is restored after
// that: its next list is again number 42 or lower, and has leaf8 back, held.
func restoredRig(t *testing.T, role config.Role) *serviceRig {
	t.Helper()
	rig := newServiceRig(t, groupedPolicy)
	rig.asRole(role)
	rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil))
	rig.receiveAt(1, rig.docOf(t, 42, rig.at(1), groupedPolicy, leaves(7), gone(rig.at(1), bundle.Removed, "leaf8"), nil))
	if rig.devices() != 7 || rig.r.seq != 42 {
		t.Fatalf("%v: the setup: %s", role, rig.out.String())
	}
	return rig
}

// 7. A restored service that brings back a device that was taken out is not taken, until it publishes a list without it.
func TestARestoredServiceThatBringsBackATakenOutDeviceIsRefused(t *testing.T) {
	for _, role := range bothRoles {
		rig := restoredRig(t, role)
		back := func(seq int64, step int) received {
			return rig.docOf(t, seq, rig.at(step), groupedPolicy, leaves(8), nil, []string{"leaf8"})
		}
		rig.receiveAt(2, back(42, 2)) // the number did not go up: the service lost its state or was restored
		out := rig.out.String()
		if rig.devices() != 7 || rig.r.seq != 42 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 ||
			!strings.Contains(out, "restored from an older copy, and its inventory brings back 1 device that "+procOf(rig.r.cfg)) ||
			!strings.Contains(out, "leaf8") || !strings.Contains(out, "Nothing else from your source of truth reaches") ||
			!strings.Contains(out, "First check that these devices should really go") ||
			!strings.Contains(out, "run `port49-inventory sync --approve ID --device NAME` with the ID that the dry run prints, for these devices only (leaf8)") ||
			!strings.Contains(out, "put it back in your source of truth, and the next list ends this") {
			t.Fatalf("%v: restored, leaf8 back, not refused: %s", role, out)
		}
		// Also after a restart, and with a number that is higher again.
		rig.restart(t)
		rig.receiveAt(3, back(43, 3))
		if rig.devices() != 7 || rig.r.seq != 42 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 {
			t.Fatalf("%v: applied after a restart: %s", role, rig.out.String())
		}
		// A list that no longer has it ends it.
		rig.receiveAt(4, rig.docOf(t, 44, rig.at(4), groupedPolicy, leaves(7), nil, nil))
		if rig.r.seq != 44 || rig.r.wentBack != 0 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 {
			t.Fatalf("%v: a list with no hold is still refused: %s", role, rig.out.String())
		}
	}
}

// An ordinary hold keeps the device as port49d has it, and a restore doesn't make it a reason to refuse: the stolen device
// that went out beside it must go.
func TestAnOrdinaryHoldAfterARestoreDoesNotStopTheList(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(20), nil, nil))
		rig.receiveAt(1, rig.docOf(t, 41, rig.at(1), groupedPolicy, leaves(19), nil, []string{"leaf1"})) // leaf20 was stolen
		out := rig.out.String()
		if rig.devices() != 19 || rig.r.wentBack != 0 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 ||
			strings.Contains(out, "approve their removal") {
			t.Fatalf("%v: an ordinary hold stopped the list: %s", role, out)
		}
	}
}

// A held device that port49d has with another record is not an ordinary hold either.
func TestAHeldDeviceWithAnotherRecordAfterARestoreIsRefused(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		old := append([]admission.Device{deviceAt("leaf1", "10.0.0.101")}, leaves(8)[1:]...)
		rig.receiveAt(1, rig.docOf(t, 41, rig.at(1), groupedPolicy, old, nil, []string{"leaf1"}))
		if rig.r.seq != 41 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 || !strings.Contains(rig.out.String(), "leaf1") ||
			leaf1Address(rig) == "10.0.0.101" {
			t.Fatalf("%v: %s", role, rig.out.String())
		}
	}
}

// A person's approval counts after a restore too: it is what takes the stolen device out.
func TestAnApprovalCountsAfterARestore(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		rig.receiveAt(1, rig.docOf(t, 41, rig.at(1), groupedPolicy, leaves(5), gone(rig.at(1), bundle.Removed, "leaf6", "leaf7", "leaf8"), nil))
		if rig.devices() != 5 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 {
			t.Fatalf("%v: %s", role, rig.out.String())
		}
	}
}

// A hold on a service that was not restored is a normal list.
func TestAHeldRemovalWithNoRestoreIsApplied(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		rig.receiveAt(1, rig.docOf(t, 2, rig.at(1), groupedPolicy, leaves(8), nil, []string{"leaf8"}))
		if rig.r.seq != 2 || rig.r.wentBack != 0 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 {
			t.Fatalf("%v: a normal hold was refused: %s", role, rig.out.String())
		}
	}
}

// The same where the service's policy is not port49d's, so port49d counts by itself: a hold alone is no reason to refuse.
func TestAHeldRemovalWithAnotherPolicyAndNoRestoreIsApplied(t *testing.T) {
	rig := newServiceRig(t, groupedPolicy)
	rig.receiveAt(0, rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(8), nil, nil))
	rig.receiveAt(1, rig.docOf(t, 2, rig.at(1), groupedPolicy+"# the service's copy\n", leaves(8), nil, []string{"leaf8"}))
	if rig.r.seq != 2 || rig.r.wentBack != 0 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 {
		t.Fatalf("a hold, with no restore, was refused: %s", rig.out.String())
	}
}

// The mirror at a start: the same rule as for a document, for port49d and for the broker.
func TestAMirrorThatBringsBackATakenOutDeviceIsNotTakenAfterARestore(t *testing.T) {
	for _, role := range bothRoles {
		for name, c := range map[string]struct {
			seq   int64
			devs  int
			held  []string
			taken bool
		}{
			"leaf8 back and held, the sequence went back": {42, 8, []string{"leaf8"}, false},
			"leaf8 back and held, a normal hold":          {43, 8, []string{"leaf8"}, true},
			"leaf1 held as it is, the sequence went back": {42, 7, []string{"leaf1"}, true},
			"nothing held, the sequence went back":        {42, 7, nil, true},
		} {
			rig := newServiceRig(t, groupedPolicy)
			persisted := rig.docOf(t, 42, rig.at(0), groupedPolicy, leaves(7), nil, nil)
			mirror := rig.docOf(t, c.seq, rig.at(1), groupedPolicy, leaves(c.devs), nil, c.held)
			rig.now = rig.at(2)
			cfg := rig.cfg
			cfg.Role = role
			var got coldPick
			var err error
			rig.with(func() {
				got, err = startCopy(cfg, []coldPick{{p: mirror.pub, from: "the mirror's copy"}, {p: persisted.pub, from: "the persisted copy"}}, rig.m)
			})
			if err != nil || (got.from == "the mirror's copy") != c.taken {
				t.Errorf("%v, %s: started from %q: %v", role, name, got.from, err)
			}
		}
	}
}

// After a start from the persisted copy, the broker too remembers that the service went back.
func TestTheBrokerRemembersThatTheServiceWentBack(t *testing.T) {
	rig := restoredRig(t, config.RoleBroker)
	rig.receiveAt(2, rig.docOf(t, 42, rig.at(2), groupedPolicy, leaves(7), nil, nil))
	if rig.r.wentBack != 0 {
		t.Fatalf("a list that holds nothing: %d", rig.r.wentBack)
	}
	rig.receiveAt(3, rig.docOf(t, 42, rig.at(3), groupedPolicy, leaves(8), nil, []string{"leaf8"}))
	if rig.r.wentBack != 42 {
		t.Fatalf("the broker did not note that the sequence went back: %d, %s", rig.r.wentBack, rig.out.String())
	}
	if back, _ := readWentBack(rig.cfg.InventoryService.StateDir, 1); back != 42 {
		t.Fatalf("not in its state_dir: %d", back)
	}
}

// The log says which devices a list took out that were approved.
func TestTheLogNamesTheDevicesAListTookOutThatWereApproved(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		rig.receiveAt(1, rig.docOf(t, 2, rig.at(1), groupedPolicy, leaves(5), gone(rig.at(1), bundle.Removed, "leaf6", "leaf7", "leaf8"), nil))
		if !strings.Contains(rig.out.String(), "bundle 2 took out 3 devices that a person approved: leaf6, leaf7, leaf8") {
			t.Fatalf("%v: %s", role, rig.out.String())
		}
		rig.receiveAt(2, rig.docOf(t, 3, rig.at(2), groupedPolicy, leaves(5), nil, nil))
		if strings.Count(rig.out.String(), "that a person approved") != 1 {
			t.Fatalf("%v: said again for a list that took out nothing: %s", role, rig.out.String())
		}
	}
}

// 8. All devices approved: nothing is left, and an empty list is never taken.
func TestAnEmptyListIsRefusedWhateverWasApproved(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		all := gone(rig.at(1), bundle.Removed, "leaf1", "leaf2", "leaf3", "leaf4", "leaf5", "leaf6", "leaf7", "leaf8")
		rig.receiveAt(1, rig.docOf(t, 2, rig.at(1), groupedPolicy, nil, all, nil))
		if rig.devices() != 8 || rig.r.seq != 1 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 {
			t.Fatalf("%v: an empty list: %s", role, rig.out.String())
		}
	}
}

// 9. A list and a policy that load together get the same excuse.
func TestApprovedRemovalsAreLeftOutWhenAPolicyAndAListLoadTogether(t *testing.T) {
	readdressed := strings.Replace(groupedPolicy, "cidr: 10.0.0.0/8", "cidr: 11.0.0.0/8", 1)
	moved := []admission.Device{deviceAt("leaf1", "11.0.0.1"), deviceAt("leaf2", "11.0.0.2")}
	rest := []string{"leaf3", "leaf4", "leaf5", "leaf6", "leaf7", "leaf8", "leaf9", "leaf10"}
	for name, approved := range map[string]bool{"approved": true, "not approved": false} {
		rig := newServiceRig(t, groupedPolicy)
		rig.receiveAt(0, rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(10), nil, nil))
		var names []bundle.ApprovedRemoval
		if approved {
			names = gone(rig.at(1), bundle.Removed, rest...)
		}
		rig.receiveAt(1, rig.docOf(t, 2, rig.at(1), readdressed, moved, names, nil))
		if rig.r.seq != 1 {
			t.Fatalf("%v: alone it should be refused: %s", name, rig.out.String())
		}
		rig.write(t, readdressed)
		rig.pollTwice()
		together := strings.Contains(rig.out.String(), "port49d: policy and inventory reloaded together")
		if approved && !strings.Contains(rig.out.String(), "bundle 2 took out 8 devices that a person approved") {
			t.Fatalf("a list loaded with its policy doesn't say what was approved: %s", rig.out.String())
		}
		if together != approved || (rig.r.seq == 2) != approved {
			t.Fatalf("%v: loaded together %v, sequence %d: %s", name, together, rig.r.seq, rig.out.String())
		}
	}
}

func leaf1Address(rig *serviceRig) string {
	r, _ := rig.b.Policy.Load().Admitted("leaf1")
	if len(r.Device.Addresses) == 0 {
		return ""
	}
	return r.Device.Addresses[0].String()
}

// leavesAt is leaf1 to leafN, the first moved of them at 10.0.1.i.
func leavesAt(n, moved int) []admission.Device {
	out := leaves(n)
	for i := 0; i < moved; i++ {
		out[i] = deviceAt(fmt.Sprintf("leaf%d", i+1), fmt.Sprintf("10.0.1.%d", i+1))
	}
	return out
}

var refusedID = regexp.MustCompile(`approve_changes: ([0-9a-f]{16})`)

// After a restore the service may give devices the addresses of the backup. `port49 ssh` connects to the address the broker
// sends, so the broker refuses such a list by the same rule and limit as port49d, and shows the same ID.
func TestAfterARestoreTheBrokerRefusesOlderAddressesAsPort49dDoes(t *testing.T) {
	ids := map[config.Role]string{}
	for _, role := range bothRoles {
		for name, c := range map[string]struct {
			restoreAt int // moved devices the restored list has back at their old address
			taken     bool
		}{"5 devices at their old addresses": {5, false}, "2 devices at their old addresses": {2, true}} {
			rig := newServiceRig(t, groupedPolicy)
			rig.asRole(role)
			rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil))
			// The service moves 5 devices, and port49d takes it: the service counted, with the same policy.
			rig.receiveAt(1, rig.docOf(t, 42, rig.at(1), groupedPolicy, leavesAt(8, 5), nil, nil))
			if rig.addressOfLeaf("leaf1") != "10.0.1.1" {
				t.Fatalf("%v: the setup: %s", role, rig.out.String())
			}
			// Restored from the backup of list 41: its next list has the older addresses again, for some of them.
			back := leavesAt(8, 5)
			for i := 0; i < c.restoreAt; i++ {
				back[i] = deviceAt(fmt.Sprintf("leaf%d", i+1), fmt.Sprintf("10.0.0.%d", i+1))
			}
			rig.receiveAt(2, rig.docOf(t, 41, rig.at(2), groupedPolicy, back, nil, nil))
			took := rig.addressOfLeaf("leaf1") == "10.0.0.1"
			if took != c.taken || (!c.taken && testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1) {
				t.Fatalf("%v, %s: taken %v: %s", role, name, took, rig.out.String())
			}
			if !c.taken {
				m := refusedID.FindStringSubmatch(rig.out.String())
				if m == nil || !strings.Contains(rig.out.String(), "sequence went back") {
					t.Fatalf("%v, %s: no ID or no word about the restore: %s", role, name, rig.out.String())
				}
				ids[role] = m[1]
			}
		}
	}
	if ids[config.RoleDaemon] == "" || ids[config.RoleDaemon] != ids[config.RoleBroker] {
		t.Fatalf("port49d and the broker show different IDs for the same list: %v", ids)
	}
}

func (rig *serviceRig) addressOfLeaf(name string) string {
	r, _ := rig.b.Policy.Load().Admitted(name)
	if len(r.Device.Addresses) == 0 {
		return ""
	}
	return r.Device.Addresses[0].String()
}

// Without a restore the broker counts nothing: the service did, with the same policy, and port49d judges for itself.
func TestWithoutARestoreTheBrokerTakesWhatItsMirrorHasAtAStart(t *testing.T) {
	rig := newServiceRig(t, groupedPolicy)
	persisted := rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil)
	mirror := rig.docOf(t, 42, rig.at(1), groupedPolicy+"# another policy\n", leavesAt(8, 5), nil, nil)
	for _, role := range bothRoles {
		rig.now = rig.at(2)
		cfg := rig.cfg
		cfg.Role = role
		var got coldPick
		var err error
		rig.with(func() {
			got, err = startCopy(cfg, []coldPick{{p: mirror.pub, from: "the mirror's copy"}, {p: persisted.pub, from: "the persisted copy"}}, rig.m)
		})
		if err != nil || (got.from == "the mirror's copy") != (role == config.RoleBroker) {
			t.Errorf("%v: started from %q: %v", role, got.from, err)
		}
		os.Remove(filepath.Join(cfg.InventoryService.StateDir, wentBackName))
	}
}

// A list with unread sources after a restore is refused by port49d and by the broker alike.
func TestAfterARestoreUnreadSourcesAreRefusedByThePortAndTheBroker(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		rig.receiveAt(1, rig.unread(t, rig.docOf(t, 41, rig.at(1), groupedPolicy, leaves(9), nil, nil)))
		if rig.devices() != 8 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 ||
			!strings.Contains(rig.out.String(), "restored from an older copy while netbox can't be read") {
			t.Fatalf("%v: %s", role, rig.out.String())
		}
		// Without a restore the same list is taken.
		rig2 := newServiceRig(t, groupedPolicy)
		rig2.asRole(role)
		rig2.receiveAt(0, rig2.docOf(t, 41, rig2.at(0), groupedPolicy, leaves(8), nil, nil))
		rig2.receiveAt(1, rig2.unread(t, rig2.docOf(t, 42, rig2.at(1), groupedPolicy, leaves(9), nil, nil)))
		if rig2.devices() != 9 {
			t.Fatalf("%v: refused with no restore: %s", role, rig2.out.String())
		}
	}
}

// A bad field in a list that the service signed says that, and not that the signature is wrong.
func TestAListWithAGoodSignatureAndABadFieldIsNotCalledUnsigned(t *testing.T) {
	rig := newServiceRig(t, groupedPolicy)
	d := bundle.NewDocument(1, rig.now, []byte(groupedPolicy), "1.1.0", admission.Inventory{Devices: leaves(3)}, nil)
	d.ApprovedRemovals = gone(rig.now, "vanished", "leaf9")
	raw, err := bundle.Seal(d, rig.key)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rig.r.openDocument(raw)
	if err == nil || strings.Contains(err.Error(), "not signed by any key") || !strings.Contains(err.Error(), "signed by the service's key") ||
		!strings.Contains(err.Error(), "same version") {
		t.Fatalf("%v", err)
	}
	raw[len(raw)-12] ^= 1
	if _, err = rig.r.openDocument(raw); err == nil || !strings.Contains(err.Error(), "not signed by any key") {
		t.Fatalf("a tampered one: %v", err)
	}
}

// Without a restore the broker counts no changes at a reload: the service counted, and port49d counts for itself when the policies differ.
func TestWithoutARestoreTheBrokerTakesAddressChangesAtAReload(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil))
		rig.receiveAt(1, rig.docOf(t, 42, rig.at(1), groupedPolicy+"# another policy\n", leavesAt(8, 5), nil, nil))
		moved := rig.addressOfLeaf("leaf1") == "10.0.1.1"
		if moved != (role == config.RoleBroker) {
			t.Fatalf("%v: moved %v: %s", role, moved, rig.out.String())
		}
	}
}

// After a restore, at a start, the broker counts the changes of the mirror's copy as port49d does: five moved addresses are over the limit, so
// the start goes on from the persisted copy.
func TestAfterARestoreTheBrokerCountsTheChangesOfTheMirrorsCopyAtAStart(t *testing.T) {
	rig := newServiceRig(t, groupedPolicy)
	persisted := rig.docOf(t, 42, rig.at(1), groupedPolicy, leavesAt(8, 5), nil, nil)
	mirror := rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil) // the restored list: the old addresses again
	for _, role := range bothRoles {
		rig.now = rig.at(2)
		cfg := rig.cfg
		cfg.Role = role
		var got coldPick
		var err error
		rig.with(func() {
			got, err = startCopy(cfg, []coldPick{{p: mirror.pub, from: "the mirror's copy"}, {p: persisted.pub, from: "the persisted copy"}}, rig.m)
		})
		if err != nil || got.from != "the persisted copy" {
			t.Errorf("%v: started from %q (%v), and the five moved addresses of the restored copy must not be taken", role, got.from, err)
		}
		os.Remove(filepath.Join(cfg.InventoryService.StateDir, wentBackName))
	}
}

// port49d missed the list that took 2 of 20 out, and sees the one after it: the service lets through no more than the limit in an hour, so what
// port49d sees is within it, and it takes the list.
func TestAListAfterAMissedOneWithinTheHoursLimitIsTaken(t *testing.T) {
	for _, role := range bothRoles {
		rig := newServiceRig(t, groupedPolicy)
		rig.asRole(role)
		rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(20), nil, nil))
		rig.receiveAt(1, rig.docOf(t, 43, rig.at(1), groupedPolicy, leaves(18), nil, nil)) // list 42, with 2 gone, was missed
		if got := len(rig.b.Policy.Load().Devices()); got != 18 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 {
			t.Fatalf("%v: %d devices, refused %v: %s", role, got, testutil.ToFloat64(rig.m.InventoryBundleRefused), rig.out.String())
		}
	}
}

// After a long gap the list takes out more than the limit. A start goes on from the copy it had, and the log says what to do: raise the
// limit for this list, and put it back afterwards.
func TestAStartAfterALongGapThatTakesOutMoreThanTheLimitSaysWhatToDo(t *testing.T) {
	rig := newServiceRig(t, groupedPolicy)
	persisted := rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(20), nil, nil)
	mirror := rig.docOf(t, 45, rig.at(600), groupedPolicy, leaves(12), nil, nil) // ten hours later: 8 of 20 gone
	for _, role := range bothRoles {
		rig.now = rig.at(601)
		cfg := rig.cfg
		cfg.Role = role
		logged := len(rig.out.String())
		var got coldPick
		var err error
		rig.with(func() {
			got, err = startCopy(cfg, []coldPick{{p: mirror.pub, from: "the mirror's copy"}, {p: persisted.pub, from: "the persisted copy"}}, rig.m)
		})
		if err != nil || got.from != "the persisted copy" {
			t.Errorf("%v: started from %q (%v)", role, got.from, err)
		}
		out := rig.out.String()[logged:]
		for _, want := range []string{"max_removed_percent", "SIGHUP", "put it back"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: the log must say %q:\n%s", role, want, out)
			}
		}
		os.Remove(filepath.Join(cfg.InventoryService.StateDir, wentBackName))
	}
}
