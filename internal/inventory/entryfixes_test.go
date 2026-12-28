package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
)

// rwNoAddress is how many devices the list in force serves without an address.
func rwNoAddress(r *rwRig) (n int) {
	for _, d := range r.s.Current().Inv.Devices {
		if len(d.Addresses) == 0 {
			n++
		}
	}
	return
}

// The hour's limit holds for devices that went and then wait for another reason. 80 devices, limit 10%: seven lose their address and pass; those
// seven and three more are removed and wait; seven others losing their address count with the seven that went an hour ago, so they wait.
func TestDevicesThatWentAndNowWaitStillCountInTheHour(t *testing.T) {
	r := newRW(t, 80)
	rwEdit(r, func(d []admission.Device) []admission.Device {
		for i := 0; i < 7; i++ {
			d[i].Addresses = nil
		}
		return d
	})
	r.later(5 * time.Minute)
	if res := r.sync(t); len(res.HeldRemovals) != 0 || rwNoAddress(r) != 7 {
		t.Fatalf("seven of 80 pass: %s", rwWaits(res))
	}
	rwEdit(r, func(d []admission.Device) []admission.Device { return d[10:] }) // d-00..d-09 are removed
	r.later(5 * time.Minute)
	if res := r.sync(t); len(res.HeldRemovals) != 10 {
		t.Fatalf("ten removed, over the limit: %s", rwWaits(res))
	}
	rwEdit(r, func(d []admission.Device) []admission.Device {
		for i := 0; i < 7; i++ {
			d[i].Addresses = nil // d-10..d-16
		}
		return d
	})
	r.later(5 * time.Minute)
	res := r.sync(t)
	if len(res.HeldRemovals) != 17 || rwNoAddress(r) != 7 {
		t.Fatalf("seven more would be 14 of 80 in an hour: %d wait, %d served without an address\n%s", len(res.HeldRemovals), rwNoAddress(r), rwWaits(res))
	}
	if h := res.RemovalHours["a"]; h.Gone != 7 {
		t.Errorf("the seven that went are in the hour: %+v", h)
	}
}

// A device that went, is back and goes again counts once in the hour.
func TestADeviceThatWentIsBackAndGoesAgainCountsOnceInTheHour(t *testing.T) {
	r := newRW(t, 80)
	gone := func(on bool) {
		rwEdit(r, func(d []admission.Device) []admission.Device {
			for i := 0; i < 5; i++ {
				if on {
					d[i].Addresses = nil
				} else {
					d[i].Addresses = addrOf(i, 0)
					d[i].Addresses[0] = rwDev(i).Addresses[0]
				}
			}
			return d
		})
		r.later(5 * time.Minute)
	}
	gone(true)
	r.sync(t)
	gone(false)
	r.sync(t)
	gone(true)
	r.sync(t)
	rwEdit(r, func(d []admission.Device) []admission.Device { // three more: 5 and 3 are 8 of 80, the limit
		for i := 5; i < 8; i++ {
			d[i].Addresses = nil
		}
		return d
	})
	r.later(5 * time.Minute)
	if res := r.sync(t); len(res.HeldRemovals) != 0 || rwNoAddress(r) != 8 {
		t.Fatalf("5 once and 3 more are 8 of 80: %s, %d served without an address", rwWaits(res), rwNoAddress(r))
	}
}

// The note and the words of a device that waits with its change stay at every later sync, as the reasons do.
func TestTheNoteOfADeviceThatWaitsWithItsChangeSurvivesTheNextSyncs(t *testing.T) {
	r := newRW(t, 40)
	rwEdit(r, func(d []admission.Device) []admission.Device {
		for i := 0; i < 3; i++ {
			d[i].Addresses = addrOf(i, 9)
		}
		d[5].Attributes = map[string]string{"site": "lab", "tag": "t"}
		return d
	})
	first := rwEntry(t, r.sync(t), "d-05")
	if first.Note != NoteChange || first.Held == "" {
		t.Fatalf("%+v", first)
	}
	for i := 0; i < 3; i++ {
		r.later(10 * time.Minute)
		e := rwEntry(t, r.sync(t), "d-05")
		if e.Note != NoteChange || e.Held != first.Held {
			t.Fatalf("sync %d: note %q, held %q", i+2, e.Note, e.Held)
		}
	}
}

// Two devices with the same name under two sources come in the same order every time.
func TestEntriesOfOneDeviceUnderTwoSourcesAreInOneOrder(t *testing.T) {
	for i := 0; i < 50; i++ {
		got := sortEntries([]HeldRemoval{{Device: "x", Source: "b"}, {Device: "x", Source: "a"}, {Device: "a", Source: "z"}})
		if !slices.Equal(heldKeys(got), []string{"a@z", "x@a", "x@b"}) {
			t.Fatalf("%v", heldKeys(got))
		}
	}
}

func heldKeys(es []HeldRemoval) (out []string) {
	for _, e := range es {
		out = append(out, e.Device+"@"+e.Source)
	}
	return
}

// The sources of the changes that wait are in the answer of a real sync, so that a command can say where to undo them.
func TestTheAnswerOfASyncNamesTheSourceOfEachChangeThatWaits(t *testing.T) {
	r := newRW(t, 40)
	rwEdit(r, func(d []admission.Device) []admission.Device {
		for i := 0; i < 4; i++ {
			d[i].Addresses = addrOf(i, 9)
		}
		return d
	})
	res := r.sync(t)
	if len(res.Held) != 4 || len(res.HeldSources) != 4 || res.HeldSources["d-00"] != "a" || res.HeldSources["d-03"] != "a" {
		t.Fatalf("%d held, sources %v", len(res.Held), res.HeldSources)
	}
}

// A device that joins its entry because its change waits never went: it is in no count of the hour, so seven others that lose their address
// pass, while the seven that wait are still there.
func TestADeviceThatJoinsItsEntryIsNotCountedInTheHour(t *testing.T) {
	r := newRW(t, 80)
	rwEdit(r, func(d []admission.Device) []admission.Device {
		for i := 0; i < 3; i++ {
			d[i].Addresses = addrOf(i, 9)
		}
		for i := 10; i < 17; i++ { // seven lose their login, and so get another key: ten changes, over the limit of three
			d[i].Attributes = map[string]string{"site": "lab", "tag": "t"}
		}
		return d
	})
	if res := r.sync(t); len(res.HeldRemovals) != 7 || len(res.Held) != 3 {
		t.Fatalf("%s", rwWaits(res))
	}
	rwEdit(r, func(d []admission.Device) []admission.Device {
		for i := 20; i < 27; i++ {
			d[i].Addresses = nil
		}
		return d
	})
	r.later(5 * time.Minute)
	if res := r.sync(t); len(res.HeldRemovals) != 7 || rwNoAddress(r) != 7 {
		t.Fatalf("the seven that wait are not gone, so seven others pass: %s, %d without an address", rwWaits(res), rwNoAddress(r))
	}
}

// A change that waits only because another device has its address is no change of the hour.
func TestAChangeHeldByAClaimIsNotCountedAsAChangeOfTheHour(t *testing.T) {
	r := newRW(t, 40)
	rwEdit(r, func(d []admission.Device) []admission.Device {
		d[19].Attributes = map[string]string{"site": "core", "tag": "t"}
		d[19].Addresses = d[18].Addresses
		return slices.Delete(d, 14, 19) // five go and wait; d-19 takes the address of d-18
	})
	if res := r.sync(t); len(res.HeldRemovals) != 5 || len(res.Held) != 1 {
		t.Fatalf("%s", rwWaits(res))
	}
	for _, c := range r.s.changes.Changed {
		if c.Device == "d-19" {
			t.Fatalf("a change held for another's address is counted in the hour: %+v", r.s.changes.Changed)
		}
	}
}

// What the entry of a device that waits with its change says of why, at a limit of 0 and in the first hour without a record.
func TestTheWordsOfAChangeThatWaitsWithAnEntryNameLimitZeroAndTheMissingRecord(t *testing.T) {
	for name, want := range map[string]string{"limit": "port49 holds back every such change (safety.max_connection_changes: 0)",
		"record": "port49 has no record of the last hour"} {
		r := newRW(t, 40)
		if name == "limit" {
			r.s.MaxConnectionChanges = 0
		} else {
			if err := os.Remove(filepath.Join(r.s.State.Dir, changesName)); err != nil {
				t.Fatal(err)
			}
			src := r.s.Sources
			r.restart(t)
			r.s.Sources = src
			r.s.MaxRemovedPercent = 100 // with a limit, every removal waits in that hour: with none, only its change does
		}
		rwEdit(r, func(d []admission.Device) []admission.Device {
			d[5].Attributes = map[string]string{"site": "lab", "tag": "t"}
			return d
		})
		r.later(time.Minute)
		res := r.sync(t)
		if e := rwEntry(t, res, "d-05"); !strings.Contains(e.Held, want) {
			t.Errorf("%s: %q", name, e.Held)
		}
	}
}

// The hour's numbers stand once in the text of a device that went over the limit, at the sync that sets it waiting and at every later one.
func TestTheHoursNumbersStandOnceInTheTextOfADeviceOverTheLimit(t *testing.T) {
	r := newRW(t, 40)
	rwEdit(r, func(d []admission.Device) []admission.Device { return d[:30] })
	for i := 0; i < 3; i++ {
		r.later(10 * time.Minute)
		res := r.sync(t)
		if len(res.HeldRemovals) != 10 {
			t.Fatalf("sync %d: %s", i+1, rwWaits(res))
		}
		if n := strings.Count(res.HeldRemovals[0].Why[0], "would be gone within an hour"); n != 1 {
			t.Fatalf("sync %d: the numbers stand %d times: %q", i+1, n, res.HeldRemovals[0].Why[0])
		}
	}
}

// The losses' half of the hour: seven devices lose a tag and pass (7 of 80); those and three more then lose their site too and wait; seven
// others losing a tag are 14 in the hour, so they wait.
func TestDevicesThatLostAnAttributeAndNowWaitStillCountInTheHour(t *testing.T) {
	r := newRW(t, 80)
	lostTag := func() (n int) {
		for _, d := range r.s.Current().Inv.Devices {
			if d.Name != "d-90" && d.Attributes["tag"] == "" {
				n++
			}
		}
		return
	}
	edit := func(from, to int, f func(d *admission.Device)) {
		rwEdit(r, func(d []admission.Device) []admission.Device {
			for i := from; i < to; i++ {
				f(&d[i])
			}
			return d
		})
		r.later(5 * time.Minute)
	}
	edit(0, 7, func(d *admission.Device) { delete(d.Attributes, "tag") })
	if res := r.sync(t); len(res.HeldRemovals) != 0 || lostTag() != 7 {
		t.Fatalf("seven of 80 pass: %s, %d without a tag", rwWaits(res), lostTag())
	}
	edit(0, 10, func(d *admission.Device) { d.Attributes["site"] = "" })
	if res := r.sync(t); len(res.HeldRemovals) != 10 {
		t.Fatalf("ten lose their site and wait: %s", rwWaits(res))
	}
	edit(10, 17, func(d *admission.Device) { delete(d.Attributes, "tag") })
	res := r.sync(t)
	if lostTag() != 7 || len(res.HeldRemovals) != 17 {
		t.Fatalf("seven more would be 14 of 80 in an hour: %d wait, %d without a tag\n%s", len(res.HeldRemovals), lostTag(), rwWaits(res))
	}
}

// The hour's numbers beside entries that wait with their change count each device once: nine removed beside two that wait for a key change.
func TestTheHoursLineCountsTheDevicesThatWaitedWithAChangeOnce(t *testing.T) {
	r := newRW(t, 80)
	rwEdit(r, func(d []admission.Device) []admission.Device {
		for i := 0; i < 3; i++ {
			d[i].Addresses = addrOf(i, 9)
		}
		d[5].Attributes["site"], d[6].Attributes["site"] = "lab", "lab"
		return d
	})
	for k := 0; k < 3; k++ {
		if res := r.sync(t); len(res.HeldRemovals) != 2 {
			t.Fatalf("sync %d: %s", k+1, rwWaits(res))
		}
		r.later(10 * time.Minute)
	}
	rwEdit(r, func(d []admission.Device) []admission.Device { return d[:71] }) // nine removed: over the limit of 8
	res := r.sync(t)
	if h := res.RemovalHours["a"]; h.Would != 9 {
		t.Fatalf("nine are removed, and the two that wait are not counted: %+v", h)
	}
}
