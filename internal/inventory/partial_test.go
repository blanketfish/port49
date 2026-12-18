package inventory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/plainwords"
)

// without is b's devices with spine-07, the stolen one, removed.
func without() admission.Inventory {
	return admission.Inventory{Devices: slices.Delete(spines(10).Devices, 6, 7)}
}

// The case of #167: a stolen device is taken out of one source while the other is down. The order of the sources doesn't matter.
func TestASyncGoesOnWithoutASourceThatFails(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		rig := newUnreadRig(t)
		if reversed {
			slices.Reverse(rig.s.Sources)
		}
		rig.later(12 * time.Minute)
		rig.src.err, rig.b.inv = errors.New("a is down"), without()
		res := rig.sync(t)
		if res.Outcome != OutcomePublished || rig.has("spine-07") || !rig.has("leaf-10") || rig.failing() != 1 {
			t.Fatalf("%+v, failing %v", res, rig.failing())
		}
		if len(res.Unread) != 1 || res.Unread[0].Source != "a" || res.Unread[0].Devices != 10 {
			t.Fatalf("%+v", res.Unread)
		}
		line := res.Unread[0].Message
		for _, part := range []string{"source a can't be read (a is down)", "at 2026-12-18T05:00:00Z, 12 minutes ago: 10 devices",
			"such as a stolen one, is still in port49", "until a answers"} {
			if !strings.Contains(line, part) {
				t.Errorf("want %q in: %s", part, line)
			}
		}
		if words := plainwords.Find(line); len(words) > 0 {
			t.Errorf("says %q", words)
		}
		if len(rig.s.Current().Doc.UnreadSources) != 0 {
			t.Errorf("the document names %v: port49d refuses such a one after a restore", rig.s.Current().Doc.UnreadSources)
		}

		// Said once, whether the next failure is met by a full sync, the source's own or a retry.
		rig.sync(t)
		rig.s.Sync(context.Background(), "schedule", "a")
		rig.later(5 * time.Minute)
		rig.s.Retry(context.Background())
		rig.sync(t)
		if n := strings.Count(rig.out.String(), "a is down"); n != 1 {
			t.Errorf("said %d times:\n%s", n, rig.out)
		}
		rig.src.err = nil
		if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.Unread) != 0 || rig.failing() != 0 {
			t.Errorf("a answers: %+v, failing %v", res, rig.failing())
		}
	}
}

// One source uses up the time. The next one isn't asked, and that is no failure of it. The second sync reads it first.
func TestASourceThatUsesUpTheTimeIsReadLastTheNextTime(t *testing.T) {
	rig := newUnreadRig(t)
	a := &waitSource{memSource: rig.src, hangs: true}
	rig.s.Sources[0] = a
	rig.b.inv, rig.b.reads = without(), 0
	rig.s.Timeout = 10 * time.Millisecond
	res := rig.sync(t)
	if res.Outcome != OutcomeFailed || !rig.has("spine-07") || rig.b.reads != 0 {
		t.Fatalf("%+v, b read %d times", res, rig.b.reads)
	}
	if _, bad := rig.s.failing["b"]; bad || testutil.ToFloat64(rig.s.Metrics.SourceErrors.WithLabelValues("b")) != 0 {
		t.Error("b wasn't asked, and counts as failed")
	}
	if !strings.HasSuffix(res.Reason, "source b was not read, because a used up sync_timeout (10ms). Run `port49 inventory sync` again: it reads b first") {
		t.Error(res.Reason)
	}

	rig.s.Timeout, a.hangs, rig.src.err = time.Hour, false, errors.New("a is down")
	var order []string
	rig.src.took = func() { order = append(order, "a") }
	rig.b.took = func() { order = append(order, "b") }
	if res := rig.sync(t); res.Outcome != OutcomePublished || rig.has("spine-07") || !slices.Equal(order, []string{"b", "a"}) {
		t.Fatalf("read %v: %+v", order, res)
	}
}

// A source that answers just over the time didn't fail, but the one after it wasn't asked. That one is first the next time.
func TestASourceThatWasNotAskedIsReadFirst(t *testing.T) {
	rig := newUnreadRig(t)
	rig.b.inv, rig.b.reads = without(), 0
	ctx, over := context.WithCancel(context.Background())
	rig.src.took = over
	rig.s.mu.Lock()
	res := rig.s.sync(ctx, context.Background(), "api", nil, nil)
	rig.s.mu.Unlock()
	if res.Outcome != OutcomeUnchanged || rig.b.reads != 0 || len(rig.s.failing) != 0 || len(res.Unread) != 1 {
		t.Fatalf("%+v, b read %d times", res, rig.b.reads)
	}
	var order []string
	rig.src.took = func() { order = append(order, "a") }
	rig.b.took = func() { order = append(order, "b") }
	if rig.sync(t); !slices.Equal(order, []string{"b", "a"}) || rig.has("spine-07") {
		t.Fatalf("read %v", order)
	}
	if order = nil; len(rig.s.unasked) != 0 {
		t.Error("b counts as not asked for good")
	}
	if rig.sync(t); !slices.Equal(order, []string{"a", "b"}) {
		t.Errorf("then read %v", order)
	}
}

// The time runs out after one source answered: the sync goes on, names the one it didn't ask, and the retry reads that one.
func TestASourceThatWasNotAskedIsNamedAndReadSoon(t *testing.T) {
	rig := newUnreadRig(t)
	c := &memSource{name: "c", inv: admission.Inventory{Devices: devices(1).Devices}}
	c.inv.Devices[0].Name, c.inv.Devices[0].Addresses = "edge-01", spines(11).Devices[10].Addresses
	rig.s.Sources = append(rig.s.Sources, c)
	rig.sync(t)
	rig.b.inv = without()
	rig.s.Sources = []Source{rig.b, rig.src, c}
	c.reads, rig.s.Timeout = 0, time.Second
	rig.later(6 * time.Minute)
	// The sync's time ends while a is read, however slow this machine is.
	ctx, over := context.WithCancel(context.Background())
	rig.src.err, rig.src.took = errors.New("a is down"), over
	rig.s.mu.Lock()
	res := rig.s.sync(ctx, context.Background(), "api", nil, nil)
	rig.s.mu.Unlock()
	if res.Outcome != OutcomePublished || rig.has("spine-07") || c.reads != 0 || len(res.Unread) != 2 {
		t.Fatalf("%+v, c read %d times", res, c.reads)
	}
	for _, part := range []string{"source c was not read, because a used up sync_timeout (1s)", "The next sync reads c first"} {
		if !strings.Contains(res.Unread[1].Message, part) {
			t.Errorf("want %q in: %s", part, res.Unread[1].Message)
		}
	}
	rig.s.Retry(context.Background())
	if c.reads != 1 {
		t.Errorf("the retry read c %d times", c.reads)
	}
}

// With no answer at all there is nothing to judge, so the sync fails as a scheduled one does.
func TestASyncWithNoAnswerAtAllFails(t *testing.T) {
	rig := newUnreadRig(t)
	good := testutil.ToFloat64(rig.s.Metrics.LastGood)
	rig.later(time.Hour)
	rig.src.err, rig.b.err = errors.New("a is down"), errors.New("b is down")
	res := rig.sync(t)
	if res.Outcome != OutcomeFailed || res.Reason != "source a: a is down; source b: b is down" || rig.s.unsourced ||
		testutil.ToFloat64(rig.s.Metrics.LastGood) != good {
		t.Fatalf("%+v", res)
	}
	rig.src.reads, rig.b.reads = 0, 0
	rig.later(5 * time.Minute)
	if rig.s.Retry(context.Background()); rig.src.reads != 1 || rig.b.reads != 1 {
		t.Errorf("the retry read a %d times and b %d times", rig.src.reads, rig.b.reads)
	}
}

// The rules for what may be published stay: the removal limit and the held changes.
func TestASyncWithoutASourceKeepsTheLimits(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.err = errors.New("a is down")
	for i := range 4 {
		rig.b.inv.Devices[i].Attributes = map[string]string{"site": "core"}
	}
	res := rig.sync(t)
	if len(res.Held) != 4 || rig.device(t, "spine-01").Attributes["site"] != "room" {
		t.Fatalf("%+v", res)
	}
	if res := rig.allow(t, res.HeldID); res.Outcome != OutcomeFailed || rig.device(t, "spine-01").Attributes["site"] != "room" {
		t.Fatalf("allowed without a's answer: %+v", res)
	}
	rig.b.inv = admission.Inventory{Devices: spines(10).Devices[:5]}
	if res := rig.sync(t); res.Outcome != OutcomeRefused || !rig.has("spine-10") || len(res.Unread) != 1 {
		t.Fatalf("%+v", res)
	}
}

// A device that moved out of the source that is down is in both. The refusal says how to let the other changes through.
func TestAMovedDeviceIsRefusedWithTheWayOut(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.err = errors.New("a is down")
	rig.b.inv.Devices = append(spines(10).Devices, at("room", 7).Devices[6])
	const way = "Source a can't be read, so its devices are the ones from before. If leaf-07 moved to b, take it out of b again until a answers"
	if res := rig.sync(t); res.Outcome != OutcomeRefused || !strings.Contains(res.Reason, way) {
		t.Fatalf("%+v", res)
	}
	slices.Reverse(rig.s.Sources)
	if res := rig.sync(t); !strings.Contains(res.Reason, way) {
		t.Fatalf("with b first: %+v", res)
	}
	rig.src.err = nil
	if res := rig.sync(t); res.Outcome != OutcomeRefused || strings.Contains(res.Reason, "can't be read") {
		t.Fatalf("a answers: %+v", res)
	}
}

// A dry run needs every source, and must not say that a sync would fail where it would go on.
func TestADryRunSaysThatASyncGoesOn(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.err = errors.New("a is down")
	res := rig.s.Preview(context.Background())
	if res.Outcome != OutcomeFailed || !strings.Contains(res.Reason, "A sync goes on with the sources that answer") {
		t.Fatalf("%+v", res)
	}
	rig.s.Sources = append(rig.s.Sources, &memSource{name: "c", err: errors.New("c is down")})
	rig.src.err = nil
	if res := rig.s.Preview(context.Background()); !strings.Contains(res.Reason, "so nothing was done") {
		t.Fatalf("a sync waits for c: %+v", res)
	}
}

// A shutdown after one source failed is quiet, and what it met is said by the next sync.
func TestAShutdownAfterAFailureIsQuiet(t *testing.T) {
	rig := newUnreadRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	rig.src.err = errors.New("a is down")
	rig.b.err, rig.b.took = context.Canceled, cancel
	if res := rig.s.Sync(ctx, "schedule"); res.Outcome != OutcomeFailed || rig.out.Len() != 0 || rig.failing() != 0 || len(rig.s.failing) != 0 {
		t.Fatalf("%+v %s", res, rig.out)
	}
	rig.b.err, rig.b.took = nil, nil
	if rig.sync(t); strings.Count(rig.out.String(), "a is down") != 1 {
		t.Errorf("the next sync says: %s", rig.out)
	}
}
