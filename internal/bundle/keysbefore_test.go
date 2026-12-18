package bundle

import (
	"testing"
	"time"
)

// sw1 goes from room to core, and 20 hours later to far. Each step can be undone for 24 hours.
func TestEachKeyOfTheLastDayMayComeBack(t *testing.T) {
	policyText := bySite + "  far: {current: {version: 1, secret_ref: env:FAR}}\n"
	on := func(group string) string { return moveGroup(policyText, group) }
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t20, t25 := t0.Add(20*time.Hour), t0.Add(25*time.Hour)
	room, core, far := sites(t, on("room"), "sw1=room"), sites(t, on("core"), "sw1=room"), sites(t, on("far"), "sw1=room")

	var b KeysBefore
	b = b.After(ConnectionChanges(room, core, t0), BeforeOf(room, true), core, t0)
	b = b.After(ConnectionChanges(core, far, t20), BeforeOf(core, true), far, t20)
	free := func(b KeysBefore, at time.Time, to string) bool {
		target := sites(t, on(to), "sw1=room")
		back, rest := b.WaysBack(ConnectionChanges(far, target, at), target, at)
		if len(back)+len(rest) != 1 {
			t.Fatalf("to %s: %v, %v", to, back, rest)
		}
		return len(back) == 1
	}
	for _, c := range []struct {
		at   time.Time
		to   string
		free bool
	}{{t20, "core", true}, {t20, "room", true}, {t20, "next", true}, {t25, "core", true}, {t25, "room", false}} {
		if got := free(b, c.at, c.to); got != c.free {
			t.Errorf("at %s to %s: free is %t, want %t", c.at, c.to, got, c.free)
		}
	}
	// Back on core, the step to far needs leave again, and the one to room is still open.
	b = b.After(ConnectionChanges(far, core, t20), BeforeOf(far, true), core, t20)
	if len(b["sw1"]) != 1 || b["sw1"][0].Connection != "key room" {
		t.Errorf("after the undo: %+v", b)
	}
	// Taken while the clock was a year ahead, it is no way back.
	ahead := KeysBefore{}.After(ConnectionChanges(room, core, t0), BeforeOf(room, true), core, t0.AddDate(1, 0, 0))
	if back, _ := ahead.WaysBack(ConnectionChanges(core, room, t0), room, t0); len(back) != 0 {
		t.Errorf("a clock that was ahead opens the way back: %+v", ahead)
	}
	if b = b.After(nil, Before{}, core, t25); len(b) != 0 {
		t.Errorf("not forgotten: %+v", b)
	}
}
