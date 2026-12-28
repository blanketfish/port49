package inventory

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
)

// rwEdit gives the first source the devices that f makes of its own.
func rwEdit(r *rwRig, f func(d []admission.Device) []admission.Device) {
	var a []admission.Device
	for _, d := range r.src.inv.Devices {
		a = append(a, rwClone(d))
	}
	r.src.inv = admission.Inventory{Devices: f(a)}
}

// rwWaitsOnce fails if a device is on the list of what waits twice, as an entry and as a change.
func rwWaitsOnce(t *testing.T, res Result) {
	t.Helper()
	seen := map[string]bool{}
	for _, name := range slices.Concat(rwNames(res.HeldRemovals), rwChangeNames(res.Held)) {
		if seen[name] {
			t.Errorf("%s waits twice: %s", name, rwWaits(res))
		}
		seen[name] = true
	}
}

func rwNames(es []HeldRemoval) (out []string) {
	for _, e := range es {
		out = append(out, e.Device)
	}
	return
}

func rwChangeNames(cs []HeldChange) (out []string) {
	for _, c := range cs {
		out = append(out, c.Device)
	}
	return
}

func rwEntry(t *testing.T, res Result, device string) HeldRemoval {
	t.Helper()
	for _, e := range res.HeldRemovals {
		if e.Device == device {
			return e
		}
	}
	t.Fatalf("%s has no entry: %s", device, rwWaits(res))
	return HeldRemoval{}
}

// Finding 1. Of 40 devices three get another address and d-05 goes to a site without a login, so it gets another key too. The loss is 1 of
// 40, which is under the limit, but its key change is the fourth of the hour: the device waits with its entry, once, whole, and says both.
func TestALostLoginBehindAChangeOverTheLimitWaitsAsOneEntryAndOneApprovalLetsItThrough(t *testing.T) {
	r := newRW(t, 40)
	rwEdit(r, func(d []admission.Device) []admission.Device {
		for i := 0; i < 3; i++ {
			d[i].Addresses = addrOf(i, 9)
		}
		d[5].Attributes = map[string]string{"site": "lab", "tag": "t"}
		return d
	})
	before := rwSay(r.device(t, "d-05"))
	res := r.sync(t)
	e := rwEntry(t, res, "d-05")
	if !slices.Equal(e.Reasons, []string{"no_login"}) || e.Note != NoteChange || e.Change == "" ||
		e.Held != "its key change is over the limit of 3 an hour (safety.max_connection_changes)" {
		t.Errorf("entry %+v", e)
	}
	rwWaitsOnce(t, res)
	if len(res.Held) != 3 && len(res.Held)+len(res.HeldRemovals) != 4 {
		t.Errorf("waits %s", rwWaits(res))
	}
	if now := rwSay(r.device(t, "d-05")); now != before {
		t.Errorf("d-05 waits and is %s, was %s", now, before)
	}
	if h := res.RemovalHours["a"]; h.Would != 0 {
		t.Errorf("a device that waits counts in the hour: %+v", h)
	}
	r.later(time.Minute)
	again := r.sync(t)
	if again.HeldID != res.HeldID {
		t.Errorf("the ID changed by itself: %s then %s", res.HeldID, again.HeldID)
	}
	r.later(time.Minute)
	done := r.allow(t, res.HeldID)
	if done.HeldID != "" || len(done.ApprovedRemovals) != 1 || rwSay(r.device(t, "d-05")) != rwSay(rwGiven(r)["d-05"]) {
		t.Errorf("one approval: waits %s, d-05 is %s", rwWaits(done), rwSay(r.device(t, "d-05")))
	}
}

// Finding 2. d-19 loses the attribute tag and gets another address as one of four: the tag is not gone while the old address stays.
func TestALostAttributeBehindAnAddressChangeOverTheLimitIsNotInForceWithTheOldAddress(t *testing.T) {
	r := newRW(t, 40)
	rwEdit(r, func(d []admission.Device) []admission.Device {
		for i := 16; i < 20; i++ {
			d[i].Addresses = addrOf(i, 9)
		}
		delete(d[19].Attributes, "tag")
		return d
	})
	before := rwSay(r.device(t, "d-19"))
	res := r.sync(t)
	e := rwEntry(t, res, "d-19")
	if !strings.Contains(e.Why[0], "tag") || !strings.Contains(e.Held, "address change is over the limit of 3 an hour") || !strings.Contains(e.Change, "address") {
		t.Errorf("the entry says %q, %q, %q", e.Why, e.Held, e.Change)
	}
	if now := rwSay(r.device(t, "d-19")); now != before {
		t.Errorf("half of the record is in force: %s, was %s", now, before)
	}
	r.later(time.Minute)
	if done := r.allow(t, res.HeldID); done.HeldID != "" || rwSay(r.device(t, "d-19")) != rwSay(rwGiven(r)["d-19"]) {
		t.Errorf("approved: waits %s, in force %s", rwWaits(done), rwSay(r.device(t, "d-19")))
	}
}

// Finding 3. Two devices swap addresses and one of them moves: each waits once, at every sync, under one ID.
func TestADeviceThatWaitsWithAChangeIsListedOnceAtEverySyncUnderOneID(t *testing.T) {
	r := newRW(t, 8)
	rwEdit(r, func(d []admission.Device) []admission.Device {
		d[3].Addresses, d[5].Addresses = d[5].Addresses, d[3].Addresses
		r.b.inv = admission.Inventory{Devices: append(slices.Clone(r.b.inv.Devices), d[3])}
		return slices.Delete(d, 3, 4)
	})
	var id string
	for i := 0; i < 4; i++ {
		res := r.sync(t)
		rwWaitsOnce(t, res)
		if i == 0 {
			id = res.HeldID
		}
		if res.HeldID == "" || res.HeldID != id {
			t.Fatalf("sync %d: ID %q, was %q; waits %s", i+1, res.HeldID, id, rwWaits(res))
		}
		r.later(10 * time.Minute)
	}
}

// Finding 4. d-19 gets another key and the address of d-18, which goes with four others and so waits: d-19 is held too, for the address, and its own change
// of key is the part that passed. The first sync shows the key as well, and the ID is the same at the second.
func TestADeviceThatTakesAWaitingAddressShowsItsOwnChangeAtOnce(t *testing.T) {
	r := newRW(t, 40)
	rwEdit(r, func(d []admission.Device) []admission.Device {
		d[19].Attributes = map[string]string{"site": "core", "tag": "t"}
		d[19].Addresses = d[18].Addresses
		return slices.Delete(d, 14, 19) // five of 40 go: over the limit, so they wait
	})
	res := r.sync(t)
	r.later(time.Minute)
	again := r.sync(t)
	rwWaitsOnce(t, res)
	rwWaitsOnce(t, again)
	if res.HeldID != again.HeldID {
		t.Errorf("the ID changed by itself:\n%s\n%s", rwWaits(res), rwWaits(again))
	}
	text := ""
	for _, c := range res.Held {
		if c.Device == "d-19" {
			text = c.Text()
		}
	}
	if !strings.Contains(text, "key") || !strings.Contains(text, "address") {
		t.Errorf("d-19 shows %q: %s", text, rwWaits(res))
	}
}

// Finding 5. The count of the devices that lost an attribute is in the answer of a real sync, with the one of the hour before.
func TestTheAnswerOfASyncHasTheHoursOfTheLossesAndTheirNumbersReachTheJSON(t *testing.T) {
	rig := newMoveRig(t, guardedPolicy("", false), at("room", 100))
	first := setAttr(at("room", 100), "site", "", 0, 1, 2, 3, 4, 5, 6, 7)
	rig.src.inv = first
	rig.later(time.Minute)
	if res := rig.sync(t); len(res.HeldRemovals) != 0 || res.Outcome != OutcomePublished {
		t.Fatalf("eight of 100 are under the limit: %+v", res)
	}
	rig.src.inv = setAttr(first, "site", "", 8, 9, 10, 11, 12)
	rig.later(time.Minute)
	res := rig.sync(t)
	h := res.LossHours["a"]
	if h.Would != 13 || h.Gone != 8 || h.Size != 100 {
		t.Fatalf("hour of the losses %+v, want 13 of 100 and 8 gone", h)
	}
	body, err := json.Marshal(res)
	if err != nil || !strings.Contains(string(body), `"loss_hour":{"a":{"would_be_gone":13,"gone_already":8,"size":100}}`) {
		t.Errorf("the answer: %s %v", body, err)
	}
}

// Finding 6. A dry run needs every source's answer, and says so when one answers with nothing.
func TestADryRunWithAnEmptiedSourceNeedsEverySourceAndSaysSo(t *testing.T) {
	r := newRW(t, 40)
	r.src.inv = admission.Inventory{}
	r.later(time.Minute)
	dry := r.s.Preview(t.Context())
	if dry.Outcome != OutcomeFailed || !strings.Contains(dry.Reason, "A dry run needs an answer from every source") {
		t.Errorf("%s: %s", dry.Outcome, dry.Reason)
	}
}

// Rule 6: the removals and the devices that lost an attribute are two counts. Six of each is 6 and 6 against a limit of 10%, not 12.
func TestRemovalsAndLostAttributesAreCountedApart(t *testing.T) {
	rig := lostRig(t, guardedPolicy("", false), at("room", 100))
	next := setAttr(at("room", 100), "site", "", 0, 1, 2, 3, 4, 5)
	next.Devices = next.Devices[:94]
	rig.src.inv = next
	res := rig.sync(t)
	if len(res.HeldRemovals) != 0 || res.Outcome != OutcomePublished || len(rig.s.Current().Inv.Devices) != 94 {
		t.Fatalf("6 removed and 6 lost of 100: %d wait\n%s", len(res.HeldRemovals), rig.out)
	}
}

// An approval of devices that moved needs the answer of the source that gives them now: if it can't be read, nothing is approved.
func TestAnApprovalOfMovedDevicesNeedsTheSourceThatGivesThemNow(t *testing.T) {
	rig, res := moveSpines(t, 3, func(i int, d *admission.Device) { d.Addresses = addrOf(i, 77) })
	rig.src.err = errors.New("connection refused")
	rig.later(time.Minute)
	got := rig.allow(t, res.HeldID)
	if got.Outcome != OutcomeFailed || len(got.ApprovedRemovals) != 0 || devicesByName(rig.s.Current().Inv)["spine-01"].Addresses[0].String() == "10.77.0.1" {
		t.Fatalf("a can't be read: %s %+v\n%s", got.Outcome, got.ApprovedRemovals, rig.out)
	}
}

// If the source that gives the moved devices now answers with nothing, the approval does not go on with its last answer.
func TestAnApprovalOfMovedDevicesDoesNotGoOnWhenTheNewSourceIsEmpty(t *testing.T) {
	rig, res := moveSpines(t, 3, func(i int, d *admission.Device) { d.Addresses = addrOf(i, 77) })
	rig.src.inv = admission.Inventory{}
	rig.later(time.Minute)
	got := rig.allow(t, res.HeldID)
	if got.Outcome != OutcomeFailed || len(got.ApprovedRemovals) != 0 || devicesByName(rig.s.Current().Inv)["spine-01"].Addresses[0].String() == "10.77.0.1" {
		t.Fatalf("a answers with nothing: %s %+v\n%s", got.Outcome, got.ApprovedRemovals, rig.out)
	}
}

// Rule 8: ordinary changes beside the moved devices need every source's answer. With the old source empty the whole list can't be approved,
// the refusal says that the moved devices can be, and approving them with --device works.
func TestAnEmptiedSourceStopsTheApprovalOfAListWithChangesAndNamesTheDevicesThatGo(t *testing.T) {
	rig, res := moveSpines(t, 3, func(i int, d *admission.Device) { d.Addresses = addrOf(i, 77) })
	next := admission.Inventory{Devices: slices.Clone(rig.src.inv.Devices)}
	for i := 0; i < 4; i++ { // four ordinary changes: over the limit of three
		next.Devices[i].Addresses = addrOf(i, 55)
	}
	rig.src.inv = next
	rig.b.inv = admission.Inventory{}
	rig.later(time.Minute)
	res = rig.sync(t)
	if len(res.HeldRemovals) != 3 || len(res.Held) != 4 {
		t.Fatalf("waits %s\n%s", rwWaits(res), rig.out)
	}
	rig.later(time.Minute)
	got := rig.allow(t, res.HeldID)
	if got.Outcome != OutcomeFailed || len(got.ApprovedRemovals) != 0 || !strings.Contains(got.Reason, "add --device spine-01 --device spine-02 --device spine-03") {
		t.Fatalf("the whole list: %s %q", got.Outcome, got.Reason)
	}
	rig.later(time.Minute)
	if got = rig.allow(t, res.HeldID, "spine-01", "spine-02", "spine-03"); len(got.ApprovedRemovals) != 3 {
		t.Fatalf("the moved devices alone: %s %q %s", got.Outcome, got.Reason, rig.out)
	}
}

// A device that is not seen while someone approves waits as "not seen" and is counted for no hour: when it is back as it was, it leaves
// nothing in the hour's count of the others.
func TestADeviceNotSeenDuringAnApprovalLeavesNothingInTheHoursCount(t *testing.T) {
	rig := newMoveRig(t, guardedPolicy("", false), at("room", 100))
	first := setAttr(at("room", 100), "site", "", upto(11)...) // eleven of 100: over the limit, waits
	rig.src.inv = first
	rig.later(time.Minute)
	shown := rig.sync(t)
	if len(shown.HeldRemovals) != 11 {
		t.Fatalf("%+v", shown)
	}
	rig.src.inv = setAttr(first, "site", "", 20, 21, 22, 23, 24, 25) // six more appear while the first is approved
	rig.later(time.Minute)
	if done := rig.approve(t, shown.HeldID); len(done.ApprovedRemovals) != 11 {
		t.Fatalf("%+v", done)
	}
	rig.src.inv = at("room", 100) // all are back
	rig.later(time.Minute)
	rig.sync(t)
	rig.src.inv = setAttr(at("room", 100), "site", "", 40, 41, 42, 43, 44, 45) // six lose it: 6% of 100 alone
	rig.later(time.Minute)
	res := rig.sync(t)
	if len(res.HeldRemovals) != 0 || res.LossHours["a"].Gone != 0 {
		t.Fatalf("six of 100: %d wait, hour %+v\n%s", len(res.HeldRemovals), res.LossHours["a"], rig.out)
	}
}

// The ID names where a device goes, and every reason.
func TestTheIDOfAListDiffersForAnotherSourceAndAnotherReasons(t *testing.T) {
	base := HeldRemoval{Device: "d", Source: "a", To: "b", Reasons: []string{"moved", "address"}, Was: "1", Now: "2", Change: "address x → y"}
	id := listID(nil, []HeldRemoval{base})
	other := base
	other.To = "c"
	if listID(nil, []HeldRemoval{other}) == id {
		t.Error("the ID is the same for another source that gives it now")
	}
	other = base
	other.Reasons = []string{"moved", "key"}
	if listID(nil, []HeldRemoval{other}) == id {
		t.Error("the ID is the same for other reasons")
	}
	other = base
	other.Note, other.Held, other.Why = "waited", "x", []string{"a", "b"}
	if listID(nil, []HeldRemoval{other}) != id {
		t.Error("the ID changes with what is not compared")
	}
}
