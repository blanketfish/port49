package inventory

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/plainwords"
)

// unreadRig has the sources a, of leaf-01 to leaf-10, and b, of spine-01 to spine-10, both read and published.
type unreadRig struct {
	*holdRig
	b *memSource
}

func newUnreadRig(t *testing.T) *unreadRig {
	t.Helper()
	rig := &unreadRig{holdRig: newHoldRig(t, 10), b: &memSource{name: "b", inv: spines(10)}}
	rig.s.Sources = append(rig.s.Sources, rig.b)
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v", res)
	}
	rig.out.Reset()
	return rig
}

func spines(n int) admission.Inventory {
	inv := at("room", n)
	for i := range inv.Devices {
		inv.Devices[i].Name = fmt.Sprintf("spine-%02d", i+1)
		inv.Devices[i].Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 1, 0, byte(i + 1)})}
	}
	return inv
}

// again restarts the service, with d passed since.
func (r *unreadRig) again(t *testing.T, d time.Duration) {
	t.Helper()
	sources := r.s.Sources
	r.later(d)
	r.restart(t)
	r.s.Sources = sources
	r.out.Reset()
}

func (r *unreadRig) has(name string) bool {
	return slices.ContainsFunc(r.s.Current().Inv.Devices, func(d admission.Device) bool { return d.Name == name })
}

func (r *unreadRig) failing() float64 { return testutil.ToFloat64(r.s.Metrics.SyncFailing) }

func (r *unreadRig) record(t *testing.T, name, body string) {
	t.Helper()
	path := filepath.Join(r.s.State.Dir, name)
	var err error
	if body == "" {
		err = os.Remove(path)
	} else {
		err = os.WriteFile(path, []byte(body), 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// The case of #155: NetBox is down at a restart, and a stolen device is removed from the other source.
func TestAfterARestartAnUnreadSourceDoesNotHoldTheOthers(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.err = errors.New("a is down")
	rig.b.inv = admission.Inventory{Devices: slices.Delete(spines(10).Devices, 6, 7)}
	rig.again(t, 2*time.Hour)
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || rig.has("spine-07") || !rig.has("leaf-10") || rig.failing() != 1 {
		t.Fatalf("%+v, failing %v", res, rig.failing())
	}
	if len(res.Unread) != 1 || res.Unread[0].Source != "a" || res.Unread[0].Devices != 10 {
		t.Fatalf("%+v", res.Unread)
	}
	out := rig.out.String()
	for _, part := range []string{"source a can't be read (a is down)", "its 10 devices", "2026-12-18T05:00:00Z, 2 hours ago",
		"such as a stolen one, is still in port49", "until a answers", "from 2026-12-19T05:00:00Z on, a restart would hold back every source"} {
		if !strings.Contains(out, part) {
			t.Errorf("want %q in:\n%s", part, out)
		}
	}
	if words := plainwords.Find(out[strings.Index(out, "source a can't"):]); len(words) > 0 {
		t.Errorf("says %q", words)
	}

	// The answer replaces the devices, and is said.
	rig.out.Reset()
	rig.src.err, rig.src.inv = nil, at("room", 11)
	if res := rig.s.Sync(context.Background(), "schedule", "a"); res.Outcome != OutcomePublished || !rig.has("leaf-11") ||
		len(res.Unread) != 0 || rig.failing() != 0 || !strings.Contains(rig.out.String(), "source a can be read again") {
		t.Fatalf("%+v %s", res, rig.out)
	}
}

// The 24 hours are judged once, at the start: they may run out while the service runs, and the clock may move.
func TestTheLimitIsJudgedOnlyAtTheStart(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.err = errors.New("a is down")
	rig.again(t, 23*time.Hour)
	for i, d := range []time.Duration{0, 5 * time.Hour, 72 * time.Hour, -200 * time.Hour, 400 * time.Hour} {
		rig.later(d)
		rig.b.inv = spines(11 + i)
		if res := rig.s.Sync(context.Background(), "schedule", "b"); res.Outcome != OutcomePublished || !rig.has("leaf-01") {
			t.Fatalf("after %s: %+v", d, res)
		}
	}
	// A second restart, with the last good read too long ago, holds everything: a source that is filled in keeps its time.
	rig.again(t, time.Minute)
	rig.b.inv = spines(20)
	res := rig.sync(t)
	if res.Outcome != OutcomeFailed || rig.has("spine-20") || rig.failing() != 1 {
		t.Fatalf("%+v", res)
	}
	for _, part := range []string{"source a: a is down", "more than 24 hours before this start (2026-12-18T05:00:00Z)",
		"changes from the other sources wait for it too, removals included", "its 10 devices", "wait for your approval"} {
		if !strings.Contains(res.Reason, part) {
			t.Errorf("want %q in:\n%s", part, res.Reason)
		}
	}
	if words := plainwords.Find(res.Reason); len(words) > 0 {
		t.Errorf("says %q", words)
	}
}

// Three restarts in an outage of 25 hours don't add up to more than 24.
func TestRestartsDoNotRenewTheLimit(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.err = errors.New("a is down")
	for i, want := range []string{OutcomeUnchanged, OutcomeUnchanged, OutcomeFailed} {
		rig.again(t, []time.Duration{10 * time.Hour, 10 * time.Hour, 5 * time.Hour}[i])
		if res := rig.sync(t); res.Outcome != want {
			t.Fatalf("restart %d: %+v", i+1, res)
		}
	}
}

func TestWhatIsNeverFilledIn(t *testing.T) {
	stamp := func(s string) string { return `{"sources":{"a":"` + s + `","b":"` + s + `"}}` }
	for name, c := range map[string]struct {
		file, body string
		fills      bool
		says       string
	}{
		"no record":                    {readsName, "", false, "It isn't known when it was last read"},
		"a damaged record":             {readsName, "{", false, "It isn't known when it was last read"},
		"a read in the future":         {readsName, stamp("2026-12-18T07:06:00Z"), false, "in the future (2026-12-18T07:06:00Z), so check this host's clock"},
		"a clock that was corrected":   {readsName, stamp("2026-12-18T07:04:00Z"), true, ""},
		"exactly 24 hours":             {readsName, stamp("2026-12-17T07:00:00Z"), false, "more than 24 hours"},
		"just under 24 hours":          {readsName, stamp("2026-12-17T07:00:01Z"), true, ""},
		"no list of held changes":      {changesName, "", false, "connection_changes.json in state_dir is missing or damaged"},
		"a held list that isn't there": {changesName, `{"held":["leaf-01"],"held_id":"0123456789abcdef","shown":[]}`, false, "missing or damaged"},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newUnreadRig(t)
			rig.src.err = errors.New("a is down")
			rig.record(t, c.file, c.body)
			rig.again(t, 2*time.Hour) // 07:00
			rig.b.inv = spines(11)
			res := rig.sync(t)
			if rig.has("spine-11") != c.fills || !strings.Contains(res.Reason, c.says) {
				t.Errorf("%+v", res)
			}
		})
	}
}

// A source without published devices must be read once, and one that left the config gives nothing.
func TestASourceWithNothingPublishedIsNotFilledIn(t *testing.T) {
	rig := newUnreadRig(t)
	c := &memSource{name: "c", err: errors.New("c is down")}
	rig.s.Sources = append(rig.s.Sources, c)
	rig.again(t, time.Hour)
	if res := rig.sync(t); res.Outcome != OutcomeFailed || !strings.Contains(res.Reason, "port49 has no device of it yet") {
		t.Fatalf("%+v", res)
	}
	rig.s.Sources = []Source{rig.b, &memSource{name: "d", inv: admission.Inventory{}}}
	rig.again(t, time.Hour)
	// Its devices are removals now, and wait for approval: nothing is lost, and nothing is filled in from a source that isn't there.
	if res := rig.sync(t); len(res.HeldRemovals) != 10 || res.HeldRemovals[0].Source != "a" {
		t.Fatalf("%+v", res)
	}
}

func TestHeldDevicesStayHeldWhileTheirSourceIsUnread(t *testing.T) {
	rig := newUnreadRig(t)
	rig.set("core", "leaf-01", "leaf-02", "leaf-03", "leaf-04")
	first := rig.sync(t)
	if len(first.Held) != 4 {
		t.Fatalf("%+v", first)
	}
	// Two of them are undone, so three or fewer are left, which the limit alone would let through.
	rig.set("room", "leaf-03", "leaf-04")
	before := rig.sync(t)
	rig.src.err = errors.New("a is down")
	rig.again(t, 2*time.Hour)
	res := rig.sync(t)
	if res.HeldID != before.HeldID || len(res.Held) != 2 || testutil.ToFloat64(rig.s.Metrics.DevicesHeld) != 2 {
		t.Fatalf("want %s and 2 devices: %+v", before.HeldID, res)
	}
	// A new change in the other source is held beside them.
	rig.b.inv.Devices[0].Attributes = map[string]string{"site": "core"}
	if res := rig.s.Sync(context.Background(), "schedule", "b"); len(res.Held) != 3 || rig.device(t, "spine-01").Attributes["site"] != "room" {
		t.Fatalf("%+v", res.Held)
	}
	rig.later(48 * time.Hour)
	rig.sync(t)
	rig.src.err = nil
	if res := rig.sync(t); len(res.Held) != 3 || rig.device(t, "leaf-01").Attributes["site"] != "room" {
		t.Fatalf("the answer lets changes through: %+v", res.Held)
	}
}

func TestAllowAndDryRunNeedEverySource(t *testing.T) {
	rig := newUnreadRig(t)
	rig.set("core", "leaf-01", "leaf-02", "leaf-03", "leaf-04")
	id := rig.sync(t).HeldID
	rig.src.err = errors.New("a is down")
	rig.again(t, time.Hour)
	rig.sync(t)
	seq := rig.s.Current().Doc.Sequence
	for needs, res := range map[string]Result{"This needs": rig.allow(t, id), "A dry run needs": rig.s.Preview(context.Background())} {
		if res.Outcome != OutcomeFailed || !strings.Contains(res.Reason, "source a: a is down. "+needs+" an answer from every source") {
			t.Errorf("%+v", res)
		}
	}
	if rig.s.Current().Doc.Sequence != seq || rig.device(t, "leaf-01").Attributes["site"] != "room" {
		t.Error("it published")
	}
}

func TestTheLineIsSaidOnceADay(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.err = errors.New("a is down")
	rig.again(t, time.Hour)
	said := func() int { return strings.Count(rig.out.String(), "source a can't be read") }
	for range 23 {
		rig.sync(t)
		rig.later(time.Hour)
	}
	if said() != 1 {
		t.Fatalf("said %d times in 23 hours", said())
	}
	rig.later(time.Hour)
	if rig.sync(t); said() != 2 || !strings.Contains(rig.out.String(), "a restart would now hold back every source") {
		t.Fatalf("said %d times after a day:\n%s", said(), rig.out)
	}
	rig.src.err = errors.New("a refuses the token")
	if rig.sync(t); said() != 3 {
		t.Fatalf("another failure: said %d times", said())
	}
}

// Two at once: each has its line and its retry, and the gauge falls when both work.
func TestTwoUnreadSourcesAreReadAgainOneByOne(t *testing.T) {
	rig := newUnreadRig(t)
	c := &memSource{name: "c", inv: admission.Inventory{Devices: []admission.Device{{Name: "edge-01", Platform: "arista_eos",
		Addresses: []netip.Addr{netip.MustParseAddr("10.2.0.1")}, Transport: admission.TransportTCP}}}}
	rig.s.Sources = append(rig.s.Sources, c)
	rig.sync(t)
	rig.src.err, rig.b.err = errors.New("a is down"), errors.New("b is down")
	rig.again(t, time.Hour)
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.Unread) != 2 || rig.failing() != 1 ||
		strings.Count(rig.out.String(), "can't be read (") != 2 {
		t.Fatalf("%+v\n%s", res, rig.out)
	}
	rig.src.reads, rig.b.reads, c.reads = 0, 0, 0
	retries := testutil.ToFloat64(rig.s.Metrics.Syncs.WithLabelValues("retry", OutcomeUnchanged))
	rig.later(5 * time.Minute)
	rig.s.Retry(context.Background())
	if n := testutil.ToFloat64(rig.s.Metrics.Syncs.WithLabelValues("retry", OutcomeUnchanged)) - retries; n != 2 ||
		rig.src.reads != 1 || rig.b.reads != 1 || c.reads != 0 {
		t.Fatalf("%v syncs; reads: a %d, b %d, c %d", n, rig.src.reads, rig.b.reads, c.reads)
	}
	rig.src.err = nil
	if rig.s.Sync(context.Background(), "schedule", "a"); rig.failing() != 1 {
		t.Fatal("b is still down, and the gauge is 0")
	}
	rig.b.err = nil
	if rig.s.Sync(context.Background(), "schedule", "b"); rig.failing() != 0 {
		t.Fatal("both work, and the gauge is 1")
	}
}

// What a sync read of a source with removals that wait is not what is published of it, so its time isn't kept.
func TestARefusedSyncKeepsNoTime(t *testing.T) {
	rig := newUnreadRig(t)
	rig.later(20 * time.Hour)
	rig.src.inv = at("room", 3)
	if res := rig.sync(t); len(res.HeldRemovals) != 7 {
		t.Fatalf("%+v", res)
	}
	rig.src.err = errors.New("a is down")
	rig.again(t, 5*time.Hour)
	if res := rig.sync(t); res.Outcome != OutcomeFailed || !strings.Contains(res.Reason, "2026-12-18T05:00:00Z") {
		t.Fatalf("%+v", res)
	}
}

// With no source read, the time of the last good sync must not move.
func TestASyncThatReadNothingIsNoGoodSync(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.err, rig.b.err = errors.New("a is down"), errors.New("b is down")
	rig.again(t, time.Hour)
	if rig.sync(t); testutil.ToFloat64(rig.s.Metrics.LastGood) != 0 {
		t.Error("it moved")
	}
	rig.b.err = nil
	if rig.sync(t); testutil.ToFloat64(rig.s.Metrics.LastGood) != float64(rig.now.Unix()) {
		t.Error("b was read, and it didn't move")
	}
}

func TestARecordThatCannotBeWrittenFailsNoSync(t *testing.T) {
	rig := newUnreadRig(t)
	rig.record(t, readsName, "")
	if err := os.Mkdir(filepath.Join(rig.s.State.Dir, readsName), 0o700); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		rig.later(time.Minute)
		if res := rig.sync(t); res.Outcome != OutcomeUnchanged {
			t.Fatalf("%+v", res)
		}
	}
	if n := strings.Count(rig.out.String(), "can't save when it last read its sources"); n != 1 {
		t.Errorf("said %d times:\n%s", n, rig.out)
	}
}

// A shutdown during the read is no failure of the source, so nothing is filled in for it.
func TestAShutdownFillsNothingIn(t *testing.T) {
	rig := newUnreadRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	rig.src.err, rig.src.took = context.Canceled, cancel
	rig.again(t, time.Hour)
	if res := rig.s.Sync(ctx, "schedule"); res.Outcome != OutcomeFailed || rig.out.Len() != 0 || rig.failing() != 0 {
		t.Fatalf("%+v %s", res, rig.out)
	}
}

// waitSource answers at once while its sync has time, and hangs until it has none when told to.
type waitSource struct {
	*memSource
	hangs bool
}

func (w *waitSource) Fetch(ctx context.Context) (admission.Inventory, error) {
	if w.hangs {
		<-ctx.Done()
	}
	if ctx.Err() != nil {
		return admission.Inventory{}, ctx.Err()
	}
	return w.memSource.Fetch(ctx)
}

// A source that hangs uses up the first sync's time, so the next one is filled in too. The retry reads that one by itself.
func TestASourceThatHangsDoesNotKeepTheNextOneUnread(t *testing.T) {
	rig := newUnreadRig(t)
	rig.s.Sources = []Source{&waitSource{memSource: rig.src, hangs: true}, &waitSource{memSource: rig.b}}
	rig.again(t, time.Hour)
	rig.s.Timeout = time.Second
	rig.b.inv = spines(11)
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.Unread) != 2 {
		t.Fatalf("%+v", res)
	}
	rig.later(5 * time.Minute)
	rig.s.Retry(context.Background())
	if !rig.has("spine-11") || !rig.has("leaf-01") || rig.failing() != 1 {
		t.Fatalf("b was not read: %s", rig.out)
	}
}

// The document names a source that is filled in, and only then. Filling in alone publishes nothing, but the source's answer does
// once it was named, since port49d may refuse the document that names it.
func TestTheDocumentNamesTheUnreadSources(t *testing.T) {
	rig := newUnreadRig(t)
	named := func() []string { return rig.s.Current().Doc.UnreadSources }
	rig.src.err = errors.New("a is down")
	rig.again(t, time.Hour)
	seq := rig.s.Current().Doc.Sequence
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(named()) != 0 {
		t.Fatalf("%+v names %v", res, named())
	}
	rig.b.inv = spines(11)
	if res := rig.sync(t); res.Sequence != seq+1 || !slices.Equal(named(), []string{"a"}) {
		t.Fatalf("%+v names %v", res, named())
	}
	// Another restart, and nothing changes while a is still down.
	rig.again(t, time.Hour)
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || !slices.Equal(named(), []string{"a"}) {
		t.Fatalf("%+v names %v", res, named())
	}
	rig.src.err = nil
	if res := rig.s.Sync(context.Background(), "schedule", "a"); res.Outcome != OutcomePublished || res.Sequence != seq+2 || len(named()) != 0 {
		t.Fatalf("%+v names %v", res, named())
	}
	if strings.Contains(string(rig.s.Current().Raw), "unread_sources") {
		t.Error("the field is there with no source in it")
	}
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged {
		t.Fatalf("%+v", res)
	}
}

// With a new signing key and one source down, the inventory is signed again with the others' answers, and names that source, so
// that port49d refuses it after a restore.
func TestARotatedKeyNamesTheUnreadSource(t *testing.T) {
	rig := newUnreadRig(t)
	old, sources := rig.s, rig.s.Sources
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rig.s = rig.syncer(key)
	rig.s.VerifyKeys, rig.s.Now, rig.s.Sources = rig.pubs(), old.Now, sources
	rig.later(time.Hour)
	if err := rig.s.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	seq := rig.s.Current().Doc.Sequence
	rig.src.err = errors.New("a is down")
	if res := rig.sync(t); res.Sequence != seq+1 || !slices.Equal(rig.s.Current().Doc.UnreadSources, []string{"a"}) {
		t.Fatalf("%+v names %v", res, rig.s.Current().Doc.UnreadSources)
	}
	rig.src.err = nil
	if res := rig.sync(t); res.Sequence != seq+2 || len(rig.s.Current().Doc.UnreadSources) != 0 {
		t.Fatalf("%+v names %v", res, rig.s.Current().Doc.UnreadSources)
	}
}
