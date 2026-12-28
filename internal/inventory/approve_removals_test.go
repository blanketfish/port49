package inventory

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

// threeGone is a fleet of ten that lost leaf-08, leaf-09 and leaf-10 in the source, which waits for approval.
func threeGone(t *testing.T) (*holdRig, Result) {
	t.Helper()
	rig := newHoldRig(t, 10)
	rig.src.inv = at("room", 7)
	res := rig.sync(t)
	if len(res.HeldRemovals) != 3 || res.HeldID == "" {
		t.Fatalf("%+v", res)
	}
	return rig, res
}

func approvedNames(doc bundle.Document) string {
	var out []string
	for _, a := range doc.ApprovedRemovals {
		out = append(out, a.Device+":"+a.How)
	}
	return fmt.Sprint(out)
}

// Approve one of three: that one goes, two stay under a new ID, and the next plain sync does not let them go.
func TestApprovingOneOfThreeLetsOnlyThatOneGo(t *testing.T) {
	rig, shown := threeGone(t)
	before := rig.s.Current().Doc
	rig.later(time.Minute)
	res := rig.allow(t, shown.HeldID, "leaf-09")
	if heldNames(res) != "leaf-08 leaf-10" || res.HeldID == shown.HeldID || rig.inForce("leaf-09") || !rig.inForce("leaf-08") || !rig.inForce("leaf-10") {
		t.Fatalf("%+v", res)
	}
	doc := rig.s.Current().Doc
	if approvedNames(doc) != "[leaf-09:removed]" || !doc.ApprovedRemovals[0].At.After(before.PublishedAt) || !doc.ApprovedRemovals[0].At.Equal(doc.PublishedAt) {
		t.Fatalf("the list: %s, at %v, published %v", approvedNames(doc), doc.ApprovedRemovals, doc.PublishedAt)
	}
	if len(res.ApprovedRemovals) != 1 || res.ApprovedRemovals[0].Device != "leaf-09" {
		t.Fatalf("the answer: %+v", res.ApprovedRemovals)
	}
	rig.later(time.Minute)
	if res = rig.sync(t); heldNames(res) != "leaf-08 leaf-10" || !rig.inForce("leaf-08") {
		t.Fatalf("a plain sync: %+v", res)
	}
}

// The whole list by its ID, and the signed list that the next port49d takes.
func TestApprovingTheWholeListByItsID(t *testing.T) {
	rig, shown := threeGone(t)
	rig.later(time.Minute)
	res := rig.allow(t, shown.HeldID)
	doc := rig.s.Current().Doc
	if len(res.HeldRemovals) != 0 || approvedNames(doc) != "[leaf-08:removed leaf-09:removed leaf-10:removed]" || rig.inForce("leaf-08") || len(doc.HeldRemovals) != 0 {
		t.Fatalf("%+v %s", res, approvedNames(doc))
	}
}

// D2: what changed between the look and the approval is not approved.
func TestWhatChangedAfterTheLookIsNotApproved(t *testing.T) {
	t.Run("a device is back", func(t *testing.T) {
		rig, shown := threeGone(t)
		rig.src.inv = at("room", 8)
		res := rig.allow(t, shown.HeldID)
		if heldNames(res) != "leaf-09 leaf-10" && len(res.HeldRemovals) != 0 {
			t.Fatalf("%+v", res)
		}
		if !slices.Equal(res.Back, []string{"leaf-08"}) || !rig.inForce("leaf-08") {
			t.Fatalf("back %v", res.Back)
		}
	})
	t.Run("another device disappeared too", func(t *testing.T) {
		rig, shown := threeGone(t)
		rig.src.inv = at("room", 6)
		res := rig.allow(t, shown.HeldID)
		if heldNames(res) != "leaf-07" || res.HeldID == shown.HeldID || !rig.inForce("leaf-07") || rig.inForce("leaf-08") {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("a second approval of the same list", func(t *testing.T) {
		rig, shown := threeGone(t)
		rig.allow(t, shown.HeldID)
		rig.later(time.Minute)
		res := rig.allow(t, shown.HeldID)
		if len(res.ApprovedRemovals) != 0 || len(res.HeldRemovals) != 0 || len(res.Back) != 0 || rig.s.Current().Doc.Sequence != 3 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("an ID nobody showed", func(t *testing.T) {
		rig, _ := threeGone(t)
		if _, err := rig.s.Approve(t.Context(), "user:alice@example.com", "0123456789abcdef", nil); !errors.Is(err, ErrUnknownChange) {
			t.Fatal(err)
		}
	})
	t.Run("a device that is not on the list", func(t *testing.T) {
		rig, shown := threeGone(t)
		if _, err := rig.s.Approve(t.Context(), "user:alice@example.com", shown.HeldID, []string{"leaf-01"}); !errors.Is(err, ErrNotOnList) {
			t.Fatal(err)
		}
	})
	t.Run("the service restarts before the approval", func(t *testing.T) {
		rig, shown := threeGone(t)
		rig.restart(t)
		res := rig.allow(t, shown.HeldID)
		if len(res.HeldRemovals) != 0 || rig.inForce("leaf-08") {
			t.Fatalf("%+v", res)
		}
	})
}

// A device that nobody could log in to, approved: the new record is taken and the list says no_login.
func TestApprovingADeviceNobodyCouldLogInTo(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(10, 0, ""))
	rig.s.Now = func() time.Time { return time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC) }
	rig.sync(t)
	rig.src.inv = inSite(10, 3, "lab")
	shown := rig.sync(t)
	if len(shown.HeldRemovals) != 3 || shown.HeldRemovals[0].FirstRemoval() != "no_login" {
		t.Fatalf("%+v", shown)
	}
	rig.s.Now = func() time.Time { return time.Date(2026, 12, 18, 3, 1, 0, 0, time.UTC) }
	res, err := rig.s.Approve(t.Context(), "user:alice@example.com", shown.HeldID, nil)
	if err != nil || len(res.HeldRemovals) != 0 || approvedNames(rig.s.Current().Doc) != "[leaf-01:no_login leaf-02:no_login leaf-03:no_login]" {
		t.Fatalf("%+v %v %s", res, err, approvedNames(rig.s.Current().Doc))
	}
	for _, d := range rig.s.Current().Inv.Devices[:3] {
		if d.Attributes["site"] != "lab" {
			t.Fatalf("%s has not taken the new record", d.Name)
		}
	}
}

// An approval needs the sources of what it approves, and no others.
func TestAnApprovalNeedsOnlyItsOwnSources(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.inv = at("room", 5)
	shown := rig.sync(t)
	if len(shown.HeldRemovals) != 5 {
		t.Fatalf("%+v", shown)
	}
	rig.b.err = errors.New("b is down")
	rig.again(t, time.Minute)
	res := rig.allow(t, shown.HeldID)
	if len(res.HeldRemovals) != 0 || rig.has("leaf-10") || len(res.ApprovedRemovals) != 5 {
		t.Fatalf("b is down: %+v", res)
	}
	if !slices.Contains(rig.s.Current().Doc.UnreadSources, "b") && len(res.Unread) == 0 {
		t.Errorf("b is not named: %+v", res.Unread)
	}
	// Its own source down: nothing happens and the list stays.
	rig2 := newUnreadRig(t)
	rig2.src.inv = at("room", 5)
	shown = rig2.sync(t)
	rig2.src.err = errors.New("a is down")
	rig2.again(t, time.Minute)
	res = rig2.allow(t, shown.HeldID)
	if res.Outcome != OutcomeFailed || !rig2.has("leaf-10") {
		t.Fatalf("a is down: %+v", res)
	}
	rig2.src.err = nil
	rig2.again(t, time.Minute)
	if res = rig2.allow(t, shown.HeldID); len(res.HeldRemovals) != 0 || rig2.has("leaf-10") {
		t.Fatalf("a is back: %+v", res)
	}
}

// More than 20 000 devices cannot be named by one approval.
func TestAnApprovalOfMoreThan20000DevicesIsRefused(t *testing.T) {
	rig := newHoldRig(t, 10)
	var many []HeldRemoval
	for i := 0; i <= bundle.MaxRemovals; i++ {
		many = append(many, HeldRemoval{Device: fmt.Sprintf("x-%d", i), Source: "a", Reasons: []string{bundle.Removed}})
	}
	rig.s.mu.Lock()
	if err := rig.s.saveChanges(rig.s.changes.at(rig.now).showing("0123456789abcdef", nil, many, rig.now)); err != nil {
		t.Fatal(err)
	}
	rig.s.mu.Unlock()
	if _, err := rig.s.Approve(t.Context(), "user:alice@example.com", "0123456789abcdef", nil); !errors.Is(err, ErrTooManyToApprove) {
		t.Fatalf("%v", err)
	}
	if _, err := rig.s.Approve(t.Context(), "user:alice@example.com", "0123456789abcdef", []string{"x-1"}); err != nil {
		t.Fatalf("named: %v", err)
	}
}

// The list that the service signs: kept 30 days, without a device that is in service again, one entry for a device, the newest 20 000.
func TestTheSignedListOfApprovalsIsKeptTidy(t *testing.T) {
	now := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)
	p, err := bundle.Parse([]byte(syncPolicy), devices(3), policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	inv := devices(3) // leaf-01..03 are in service
	old := func(device, how string, age time.Duration) bundle.ApprovedRemoval {
		return bundle.ApprovedRemoval{Device: device, How: how, At: now.Add(-age)}
	}
	prev := &Published{Doc: bundle.Document{PublishedAt: now.Add(-time.Hour), ApprovedRemovals: []bundle.ApprovedRemoval{
		old("gone-new", bundle.Removed, time.Hour),
		old("gone-old", bundle.Removed, 31*24*time.Hour),
		old("leaf-01", bundle.Removed, time.Hour), // back in service
		old("leaf-02", bundle.NoLogin, time.Hour),
		old("leaf-03", bundle.NoAddress, time.Hour), // has an address again
	}}}
	got := approvedList(prev, []HeldRemoval{{Device: "leaf-02", Reasons: []string{bundle.Refused}}, {Device: "gone-3", Reasons: []string{bundle.Removed}}, {Device: "x", Reasons: []string{AttributeLost}}}, inv, p, now)
	if fmt.Sprint(got) != fmt.Sprint([]bundle.ApprovedRemoval{
		{Device: "gone-3", How: bundle.Removed, At: now}, {Device: "gone-new", How: bundle.Removed, At: now.Add(-time.Hour)},
		{Device: "leaf-02", How: bundle.Refused, At: now}}) {
		t.Fatalf("%v", got)
	}
	// 20 001 entries: the oldest goes.
	var many []bundle.ApprovedRemoval
	for i := 0; i <= bundle.MaxRemovals; i++ {
		many = append(many, old(fmt.Sprintf("gone-%d", i), bundle.Removed, time.Duration(i+1)*time.Second))
	}
	got = approvedList(&Published{Doc: bundle.Document{ApprovedRemovals: many}}, nil, inv, p, now)
	if len(got) != bundle.MaxRemovals || slices.ContainsFunc(got, func(a bundle.ApprovedRemoval) bool { return a.Device == fmt.Sprintf("gone-%d", bundle.MaxRemovals) }) {
		t.Fatalf("%d entries", len(got))
	}
}

// Two approvals at the same moment: one sync at a time, and no entry lost.
func TestTwoApprovalsAtOnceKeepBothEntries(t *testing.T) {
	rig, shown := threeGone(t)
	var wg sync.WaitGroup
	for _, name := range []string{"leaf-08", "leaf-09"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// The first approval changes the ID of what is left, and the second one's entry is the same.
			_, _ = rig.s.Approve(t.Context(), "user:alice@example.com", shown.HeldID, []string{name})
		}()
	}
	wg.Wait()
	doc := rig.s.Current().Doc
	if approvedNames(doc) != "[leaf-08:removed leaf-09:removed]" {
		t.Fatalf("%s", approvedNames(doc))
	}
}

// Whatever the service publishes, a port49d with the list before it in force takes: it counts only what nobody approved, and
// the service holds more than 10% of that. Edits are random; every list is opened as port49d opens it.
func TestWhatTheServicePublishesPort49dTakes(t *testing.T) {
	for seed := int64(1); seed <= 6; seed++ {
		rng := rand.New(rand.NewSource(seed))
		rig := newHoldRig(t, 40)
		next := 41
		var prevDoc bundle.Document
		var prevInv admission.Inventory
		prevDoc, prevInv = rig.s.Current().Doc, rig.s.Current().Inv
		parse := func(inv admission.Inventory) *policy.Policy {
			p, err := bundle.Parse([]byte(holdPolicy), inv, policy.Env{})
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		for step := 0; step < 60; step++ {
			rig.later(time.Duration(1+rng.Intn(40)) * time.Minute)
			inv := admission.Inventory{Devices: slices.Clone(rig.src.inv.Devices)}
			switch rng.Intn(4) {
			case 0, 1: // some devices go
				for k := rng.Intn(7); k > 0 && len(inv.Devices) > 5; k-- {
					i := rng.Intn(len(inv.Devices))
					inv.Devices = slices.Delete(inv.Devices, i, i+1)
				}
			case 2: // some come
				for k := rng.Intn(4); k > 0; k-- {
					inv.Devices = append(inv.Devices, at("room", 1).Devices[0])
					inv.Devices[len(inv.Devices)-1].Name = fmt.Sprintf("leaf-%d", next)
					inv.Devices[len(inv.Devices)-1].Addresses = devices(next).Devices[next-1].Addresses
					next++
				}
			}
			rig.src.inv = inv
			res := rig.sync(t)
			if rng.Intn(2) == 0 && res.HeldID != "" && len(res.HeldRemovals) > 0 {
				res, _ = rig.s.Approve(t.Context(), "user:alice@example.com", res.HeldID, nil)
			}
			cur := rig.s.Current()
			if cur.Doc.Sequence == prevDoc.Sequence {
				continue
			}
			if _, _, err := bundle.Open(cur.Raw, rig.pubs()); err != nil {
				t.Fatalf("seed %d step %d: port49d cannot open the list: %v", seed, step, err)
			}
			if err := bundle.CheckFrom(parse(prevInv), parse(cur.Inv), 10, "fix the source of truth", cur.Doc.ApprovedSince(prevDoc.PublishedAt), rig.now); err != nil {
				t.Fatalf("seed %d step %d: port49d refuses the list: %v", seed, step, err)
			}
			prevDoc, prevInv = cur.Doc, cur.Inv
		}
	}
}

// A removal that nobody was shown waits during an approval, however small; the next plain sync lets it go if it is within the limit.
func TestARemovalNobodyWasShownWaitsDuringAnApproval(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.inv = at("room", 5)
	shown := rig.sync(t)
	rig.b.inv = spines(9) // one of ten, which the limit lets through on its own
	rig.again(t, time.Minute)
	res := rig.allow(t, shown.HeldID)
	if heldNames(res) != "spine-10" || !rig.has("spine-10") || rig.has("leaf-10") {
		t.Fatalf("%+v", res)
	}
	// It waits only for not being seen, so a plain sync judges it by the limit: one of ten goes with the next sync.
	if len(res.HeldRemovals) != 1 || res.HeldRemovals[0].Note != NoteUnseen {
		t.Fatalf("%+v", res.HeldRemovals)
	}
	rig.again(t, time.Minute)
	if res = rig.sync(t); heldNames(res) != "" || rig.has("spine-10") {
		t.Fatalf("%+v\n%s", res, rig.out)
	}
}

// A device whose record changed again between the look and the approval waits under a new ID.
func TestARecordThatChangedAfterTheLookIsNotApproved(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(10, 0, ""))
	rig.sync(t)
	rig.src.inv = inSite(10, 3, "lab")
	shown := rig.sync(t)
	rig.src.inv.Devices[0].Attributes = map[string]string{"site": "lab2"}
	res, err := rig.s.Approve(t.Context(), "user:alice@example.com", shown.HeldID, nil)
	if err != nil || heldNames(res) != "leaf-01" || res.HeldID == shown.HeldID {
		t.Fatalf("%+v %v", res, err)
	}
}

// An approval says what it did: approved, nothing left because every device of its list is gone, or the list changed.
func TestAnApprovalSaysWhatItDid(t *testing.T) {
	rig, shown := threeGone(t)
	rig.later(time.Minute)
	if res := rig.allow(t, shown.HeldID); res.Approval != ApprovalDone || res.Approving != shown.HeldID || res.ApprovingDevices != 3 {
		t.Fatalf("the whole list approved: %q %q %d", res.Approval, res.Approving, res.ApprovingDevices)
	}
	rig.src.inv = at("room", 6) // one more is gone after the list was shown
	rig.later(time.Minute)
	waiting := rig.sync(t)
	if heldNames(waiting) != "leaf-07" {
		t.Fatalf("%+v", waiting)
	}
	rig.later(time.Minute)
	if res := rig.allow(t, shown.HeldID); res.Approval != ApprovalGone || heldNames(res) != "leaf-07" || !rig.inForce("leaf-07") || res.ApprovingDevices != 3 {
		t.Fatalf("the old ID while one waits: %q, %s", res.Approval, heldNames(res))
	}
	rig.later(time.Minute)
	if res := rig.allow(t, waiting.HeldID); res.Approval != ApprovalDone || rig.inForce("leaf-07") {
		t.Fatalf("the new ID: %q", res.Approval)
	}
	rig.later(time.Minute)
	if res := rig.allow(t, shown.HeldID); res.Approval != ApprovalGone || len(res.HeldRemovals) != 0 {
		t.Fatalf("the old ID with nothing waiting: %q", res.Approval)
	}
}

// A device of the list whose record is another one now still waits, and nothing was approved.
func TestAnApprovalOfAListThatChangedSaysSo(t *testing.T) {
	rig := lostRig(t, guardedPolicy("", true), setAttr(at("room", 10), "site", "core"))
	rig.src.inv = setAttr(rig.src.inv, "site", "", 0, 1, 2)
	shown := rig.sync(t)
	rig.src.inv = setAttr(rig.src.inv, "rack", "r9", 0) // leaf-01's record is another one after the look
	res, err := rig.s.Approve(context.Background(), "t", shown.HeldID, []string{"leaf-01"})
	if err != nil || res.Approval != ApprovalChanged || heldDevices(res) < 3 || len(res.ApprovedRemovals) != 0 {
		t.Fatalf("%v %q %d waiting\n%s", err, res.Approval, heldDevices(res), rig.out)
	}
}

// A device with two reasons to wait is approved with one command, once, and then it is through: a site that is cleared takes the
// attribute and the key group of its devices, and a site that is moved with a new address changes the address too.
func TestADeviceWithTwoReasonsToWaitIsApprovedOnce(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(admission.Inventory) admission.Inventory
	}{
		{"site cleared: an attribute lost and a key from another group", func(inv admission.Inventory) admission.Inventory {
			return setAttr(inv, "site", "", 0, 1, 2)
		}},
		{"site cleared, and a new address", func(inv admission.Inventory) admission.Inventory {
			out := setAttr(inv, "site", "", 0, 1, 2)
			for i := 0; i < 3; i++ {
				out.Devices[i].Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 9, 0, byte(i + 1)})}
			}
			return out
		}},
	} {
		for _, only := range []string{"", "leaf-01"} {
			name := c.name + " " + only
			rig := lostRig(t, guardedPolicy("", true), setAttr(at("room", 10), "site", "core"))
			rig.src.inv = c.edit(rig.src.inv)
			shown := rig.sync(t)
			if len(shown.HeldRemovals) != 3 || shown.HeldID == "" {
				t.Fatalf("%s: nothing waits: %+v", name, shown)
			}
			var devices []string
			if only != "" {
				devices = []string{only}
			}
			res, err := rig.s.Approve(context.Background(), "t", shown.HeldID, devices)
			wantWaiting := 0
			if only != "" {
				wantWaiting = 2
			}
			if err != nil || res.Approval != ApprovalDone || heldDevices(res) != wantWaiting {
				t.Fatalf("%s: one approval: %v %q, waiting %d removals and %d changes\n%s", name, err, res.Approval, len(res.HeldRemovals), len(res.Held), rig.out)
			}
			in := devicesByName(rig.s.Current().Inv)
			if _, same := in["leaf-01"].Attributes["site"]; same {
				t.Errorf("%s: leaf-01 still has the old record", name)
			}
		}
	}
}

// An approved loss of logins is forgotten when the device's record is another one than the approved one: its logins may be back, and the
// entry would excuse a later loss that nobody approved.
func TestAnApprovedNoLoginEntryGoesWhenTheRecordChanges(t *testing.T) {
	now := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)
	inv := devices(3)
	p, err := bundle.Parse([]byte(syncPolicy), inv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	entry := bundle.ApprovedRemoval{Device: "leaf-02", How: bundle.NoLogin, At: now.Add(-time.Hour)}
	prev := &Published{Inv: inv, Doc: bundle.Document{ApprovedRemovals: []bundle.ApprovedRemoval{entry}}}
	if got := approvedList(prev, nil, inv, p, now); len(got) != 1 {
		t.Fatalf("the record is the approved one, so the entry stays: %v", got)
	}
	changed := admission.Inventory{Devices: slices.Clone(inv.Devices)}
	changed.Devices[1].Attributes = map[string]string{"site": "somewhere else"}
	if got := approvedList(prev, nil, changed, p, now); len(got) != 0 {
		t.Fatalf("the record changed, so the entry goes: %v", got)
	}
}

// The five rows of the review, each approved with one command for the whole list and once with --device: nothing of the approved devices
// waits afterwards, and the record in force is the one the source gives.
func TestTheFiveRowsOfTheReviewAreApprovedOnce(t *testing.T) {
	newAddr := func(inv admission.Inventory, n int) admission.Inventory {
		out := admission.Inventory{Devices: slices.Clone(inv.Devices)}
		for i := 0; i < n; i++ {
			out.Devices[i].Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 9, 0, byte(i + 1)})}
		}
		return out
	}
	core := func(n int) admission.Inventory { return setAttr(at("room", n), "site", "core") }
	rows := []struct {
		name   string
		policy string
		inv    admission.Inventory
		edit   func(admission.Inventory) admission.Inventory
		waits  int
	}{
		{"site cleared on 3 of 10: no login and an attribute lost", siteSyncPolicy, inSite(10, 0, ""),
			func(i admission.Inventory) admission.Inventory { return setAttr(i, "site", "", 0, 1, 2) }, 3},
		{"3 of 10 moved to site lab with new addresses", siteSyncPolicy, inSite(10, 0, ""),
			func(i admission.Inventory) admission.Inventory { return newAddr(setAttr(i, "site", "lab", 0, 1, 2), 3) }, 3},
		{"5 of 10 the same", siteSyncPolicy, inSite(10, 0, ""),
			func(i admission.Inventory) admission.Inventory {
				return newAddr(setAttr(i, "site", "lab", 0, 1, 2, 3, 4), 5)
			}, 5},
		{"1 of 8 loses its address", guardedPolicy("", true), core(8),
			func(i admission.Inventory) admission.Inventory {
				out := admission.Inventory{Devices: slices.Clone(i.Devices)}
				out.Devices[0].Addresses = nil
				return out
			}, 1},
		{"1 of 8 loses its address and gets another key", strings.Replace(strings.Replace(guardedPolicy("", true), "  core: {current", "  lab2: {current: {version: 1, secret_ref: \"file:/k/lab2\"}}\n  core: {current", 1),
			"  - {match: {cidr: 10.0.0.0/8}", "  - {match: {attributes: {site: lab}}, key_ref: lab2}\n  - {match: {cidr: 10.0.0.0/8}", 1), core(8),
			func(i admission.Inventory) admission.Inventory {
				out := setAttr(i, "site", "lab", 0)
				out.Devices[0].Addresses = nil
				return out
			}, 1},
		{"site cleared on 2 of 10 and the key then comes from another group", guardedPolicy("", true), core(10),
			func(i admission.Inventory) admission.Inventory { return setAttr(i, "site", "", 0, 1) }, 2},
		{"site cleared on 4 of 10 and the key then comes from another group", guardedPolicy("", true), core(10),
			func(i admission.Inventory) admission.Inventory { return setAttr(i, "site", "", 0, 1, 2, 3) }, 4},
	}
	for _, row := range rows {
		for _, only := range []string{"", "leaf-01"} {
			name := row.name + " " + only
			rig := lostRig(t, row.policy, row.inv)
			rig.src.inv = row.edit(rig.src.inv)
			shown := rig.sync(t)
			if heldDevices(shown) != row.waits || shown.HeldID == "" {
				t.Fatalf("%s: %d wait, want %d\n%s", name, heldDevices(shown), row.waits, rig.out)
			}
			var devices []string
			want := 0
			if only != "" {
				devices, want = []string{only}, row.waits-1
			}
			res, err := rig.s.Approve(context.Background(), "t", shown.HeldID, devices)
			if err != nil || res.Approval != ApprovalDone || heldDevices(res) != want {
				t.Fatalf("%s: one approval: %v %q, %d wait, want %d\n%s", name, err, res.Approval, heldDevices(res), want, rig.out)
			}
			got := devicesByName(rig.s.Current().Inv)["leaf-01"]
			wantRec := devicesByName(rig.src.inv)["leaf-01"]
			if !maps.Equal(got.Attributes, wantRec.Attributes) || !slices.Equal(got.Addresses, wantRec.Addresses) {
				t.Errorf("%s: leaf-01 in force is %+v, the source gives %+v", name, got, wantRec)
			}
		}
	}
}

// The log line of a waiting list says the new address or key that an approval lets through, before the approval.
func TestTheLogLineOfAWaitingRemovalNamesTheChangeItCarries(t *testing.T) {
	rig := lostRig(t, siteSyncPolicy, inSite(10, 0, ""))
	inv := setAttr(rig.src.inv, "site", "lab", 0, 1, 2)
	for i := 0; i < 3; i++ {
		inv.Devices[i].Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 9, 0, byte(i + 1)})}
	}
	rig.src.inv = inv
	res := rig.sync(t)
	if !strings.Contains(res.HeldSummary, "leaf-01 would get address 10.0.0.1 → 10.9.0.1") {
		t.Fatalf("%s", res.HeldSummary)
	}
}

// A list that was approved shows what is left of it, so a person who approves it again is told that nothing waits, before any touch.
func TestAnApprovedListShowsWhatIsLeftOfIt(t *testing.T) {
	rig, shown := threeGone(t)
	rig.later(time.Minute)
	rig.allow(t, shown.HeldID, "leaf-09")
	wt, ok := rig.s.Waiting(shown.HeldID)
	if !ok || fmt.Sprint(wt.Devices()) != "[leaf-08 leaf-10]" {
		t.Fatalf("after one: %v %+v", ok, wt)
	}
	rig.later(time.Minute)
	rig.allow(t, shown.HeldID)
	wt, ok = rig.s.Waiting(shown.HeldID)
	if !ok || wt.ID != shown.HeldID || len(wt.Devices()) != 0 {
		t.Fatalf("after all: %v %+v", ok, wt)
	}
}

// A removal that comes back and goes again is the same list, with the same ID: what was spent on it is forgotten, so that it can be approved
// again, by anyone. Below ten devices every removal waits, so this is an ordinary undo and redo, and the device can be a stolen one.
func TestAListThatIsHeldAgainCanBeApprovedAgain(t *testing.T) {
	for name, back := range map[string]int{"an approval that went through": 0, "an approval that found a device back": 8} {
		t.Run(name, func(t *testing.T) {
			rig, shown := threeGone(t)
			rig.later(time.Minute)
			if back > 0 {
				rig.src.inv = at("room", back) // leaf-08 is back when the approval reads the source
			}
			rig.allow(t, shown.HeldID)
			if wt, _ := rig.s.Waiting(shown.HeldID); len(wt.Devices()) != 0 {
				t.Fatalf("after the approval: %v", wt.Devices())
			}
			rig.src.inv = at("room", 10) // put back
			rig.later(time.Minute)
			rig.sync(t)
			rig.src.inv = at("room", 7) // and removed again
			rig.later(time.Minute)
			res := rig.sync(t)
			if res.HeldID != shown.HeldID || len(res.HeldRemovals) != 3 {
				t.Fatalf("the list is not held again under the same ID: %+v", res)
			}
			wt, _ := rig.s.Waiting(shown.HeldID)
			if fmt.Sprint(wt.Devices()) != "[leaf-08 leaf-09 leaf-10]" {
				t.Fatalf("held again, and shown as %v", wt.Devices())
			}
			// And a dry run that shows it again forgets as well.
			rig.allow(t, shown.HeldID)
			rig.src.inv = at("room", 10)
			rig.later(time.Minute)
			rig.sync(t)
			rig.src.inv = at("room", 7)
			dry := rig.s.Preview(t.Context())
			if wt, _ = rig.s.Waiting(dry.HeldID); len(wt.Devices()) != 3 {
				t.Fatalf("shown again by a dry run, and listed as %v", wt.Devices())
			}
		})
	}
}

// The list that is shown for approval carries the sources and the limit that a dry run's answer carries, so that it is worded the same.
func TestTheShownListCarriesTheSourcesAndTheLimit(t *testing.T) {
	rig, shown := threeGone(t)
	wt, ok := rig.s.Waiting(shown.HeldID)
	if !ok || fmt.Sprint(wt.Sources) != fmt.Sprint(shown.Sources) || len(wt.Sources) == 0 || wt.RemovalLimit != shown.RemovalLimit || wt.RemovalLimit == 0 {
		t.Fatalf("%v %+v, the sync said sources %v and limit %d", ok, wt, shown.Sources, shown.RemovalLimit)
	}
}
