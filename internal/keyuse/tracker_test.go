package keyuse

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

var t0 = time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)

var addr = netip.MustParseAddr("192.0.2.1")

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fake is a store.KeyUses that records its calls and can block or fail.
type fake struct {
	mu        sync.Mutex
	calls     []string
	uses      []store.KeyUse // every use put, in order
	reporters []store.KeyReporter
	failUses  bool
	failDrops int // the next n version drops fail
	failStop  bool
	inPut     chan struct{} // closed-by-send when a put has begun, if set
	hold      chan struct{} // a put waits for this, if set
	onPut     func()
}

var errFake = errors.New("fake store down")

func (f *fake) log(s string) {
	f.mu.Lock()
	f.calls = append(f.calls, s)
	f.mu.Unlock()
}

func (f *fake) PutKeyUses(_ context.Context, us []store.KeyUse) error {
	f.mu.Lock()
	inPut, hold, onPut, fail := f.inPut, f.hold, f.onPut, f.failUses
	f.mu.Unlock()
	if inPut != nil {
		select {
		case inPut <- struct{}{}:
		default:
		}
	}
	if hold != nil {
		<-hold
	}
	if onPut != nil {
		onPut()
	}
	if fail {
		f.log("uses-failed")
		return errFake
	}
	f.mu.Lock()
	f.calls = append(f.calls, fmt.Sprintf("uses:%d", len(us)))
	f.uses = append(f.uses, us...)
	f.mu.Unlock()
	return nil
}

func (f *fake) PutKeyReporter(_ context.Context, r store.KeyReporter) (*store.KeyReporter, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "reporter")
	var replaced *store.KeyReporter
	if n := len(f.reporters); n > 0 {
		old := f.reporters[n-1]
		replaced = &old
	}
	f.reporters = append(f.reporters, r)
	return replaced, nil
}

func (f *fake) DropKeyVersion(_ context.Context, keyRef string, version int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failDrops > 0 {
		f.failDrops--
		f.calls = append(f.calls, fmt.Sprintf("drop-failed:%s/%d", keyRef, version))
		return errFake
	}
	f.calls = append(f.calls, fmt.Sprintf("drop:%s/%d", keyRef, version))
	return nil
}

func (f *fake) DropKeyUses(context.Context) error { return nil }
func (f *fake) KeyUses(context.Context) ([]store.KeyUse, []store.KeyReporter, error) {
	return nil, nil, nil
}
func (f *fake) PruneKeyUses(context.Context, time.Time, time.Time) (int, error) { return 0, nil }

func (f *fake) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fake) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls, f.uses, f.reporters = nil, nil, nil
}

func setup() (*Tracker, *fake, *clock) {
	c := &clock{t: t0}
	return New("aaa-1", c.now), &fake{}, c
}

func TestMarkNeverWaitsForTheStore(t *testing.T) {
	tr, f, _ := setup()
	f.inPut = make(chan struct{}, 1)
	f.hold = make(chan struct{})
	var release sync.Once
	free := func() { release.Do(func() { close(f.hold) }) }
	t.Cleanup(free)
	tr.Mark("leaf-01", "prod", 2, addr)
	done := make(chan error)
	go func() { done <- tr.Save(context.Background(), f) }()
	<-f.inPut // the put is now blocked inside the store
	marked := make(chan struct{})
	go func() {
		for i := range 10000 {
			tr.Mark(fmt.Sprintf("dev-%d", i%50), "prod", 2, addr)
		}
		close(marked)
	}()
	select {
	case <-marked:
	case <-time.After(5 * time.Second):
		t.Fatal("Mark waited for a blocked store")
	}
	free()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestAVersionChangeIsSavedAtTheNextPass(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 2, addr)
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	c.add(30 * time.Second)
	tr.Mark("leaf-01", "prod", 3, addr)
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if len(f.uses) != 2 || f.uses[1].Version != 3 || f.uses[1].Device != "leaf-01" || f.uses[1].Server != "aaa-1" || f.uses[1].Addr != addr {
		t.Fatalf("want version 3 saved at the next pass, got %+v", f.uses)
	}
}

func TestTheSameVersionIsSavedEveryTenMinutes(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 2, addr)
	tr.Save(context.Background(), f) // saved at t0
	c.add(time.Minute)
	tr.Mark("leaf-01", "prod", 2, addr)
	tr.Save(context.Background(), f)
	if len(f.uses) != 1 {
		t.Fatalf("a use of the same version one minute later must wait: %+v", f.uses)
	}
	c.add(RefreshEvery - time.Minute)
	tr.Mark("leaf-01", "prod", 2, addr)
	tr.Save(context.Background(), f)
	if len(f.uses) != 2 || !f.uses[1].At.Equal(t0.Add(RefreshEvery)) {
		t.Fatalf("want the use saved ten minutes after the last save: %+v", f.uses)
	}
}

func TestAUseHeldBackIsSavedWithoutANewOne(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 2, addr)
	tr.Save(context.Background(), f)
	c.add(time.Minute)
	tr.Mark("leaf-01", "prod", 2, addr) // the last packet before a quiet time
	held := c.now()
	c.add(RefreshEvery)
	tr.Save(context.Background(), f)
	if len(f.uses) != 2 || !f.uses[1].At.Equal(held) {
		t.Fatalf("the held-back use never got there: %+v", f.uses)
	}
	c.add(RefreshEvery)
	tr.Save(context.Background(), f)
	if len(f.uses) != 2 {
		t.Fatalf("a use already saved was saved again: %+v", f.uses)
	}
}

func TestTheReportIsLastAndOnlyAfterEveryUse(t *testing.T) {
	tr, f, _ := setup()
	tr.Mark("leaf-01", "prod", 2, addr)
	f.failUses = true
	if err := tr.Save(context.Background(), f); err == nil {
		t.Fatal("a failed put must be an error")
	}
	if len(f.reporters) != 0 {
		t.Fatalf("a report was written after a use failed: %v", f.callList())
	}
	f.mu.Lock()
	f.failUses = false
	f.mu.Unlock()
	f.reset()
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	want := []string{"uses:1", "reporter"}
	if got := f.callList(); !slices.Equal(got, want) {
		t.Fatalf("the use must come again and the report last: %v", got)
	}
}

func TestTheReportsTimeIsFromBeforeThePass(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 2, addr)
	f.onPut = func() {
		c.add(5 * time.Second)
		tr.Mark("leaf-02", "prod", 2, addr) // not covered by this pass
	}
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	f.onPut = nil
	if len(f.reporters) != 1 || !f.reporters[0].At.Equal(t0) {
		t.Fatalf("the report must say when the pass began: %+v", f.reporters)
	}
	if f.reporters[0].Server != "aaa-1" || !f.reporters[0].Started.Equal(t0) {
		t.Fatalf("server or start wrong: %+v", f.reporters[0])
	}
	f.reset()
	c.add(30 * time.Second)
	tr.Save(context.Background(), f)
	if len(f.uses) != 1 || f.uses[0].Device != "leaf-02" {
		t.Fatalf("the mark made during the put was lost: %+v", f.uses)
	}
}

func TestAWithdrawnVersionIsDroppedAndForgotten(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 1, addr)
	tr.Save(context.Background(), f)
	f.reset()
	tr.Withdraw("prod", 1)
	f.failDrops = 1
	if err := tr.Save(context.Background(), f); err == nil {
		t.Fatal("a failed drop must be an error")
	}
	if len(f.reporters) != 0 {
		t.Fatal("a report was written with a drop outstanding")
	}
	c.add(RefreshEvery + time.Minute)
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	var drops int
	for _, c := range f.callList() {
		if c == "drop:prod/1" {
			drops++
		}
	}
	if drops != 1 || len(f.uses) != 0 {
		t.Fatalf("want one drop that worked and no use of the withdrawn version: %v %+v", f.callList(), f.uses)
	}
}

func TestStopSavesAndThenMarksTheReportStopped(t *testing.T) {
	tr, f, _ := setup()
	tr.Mark("leaf-01", "prod", 2, addr)
	if err := tr.Stop(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	want := []string{"uses:1", "reporter"}
	if got := f.callList(); !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if len(f.reporters) != 1 || !f.reporters[0].Stopped {
		t.Fatalf("the last report must say it stopped: %+v", f.reporters)
	}
}

func TestStopLeavesTheReportRunningWhenTheSaveFails(t *testing.T) {
	tr, f, _ := setup()
	tr.Mark("leaf-01", "prod", 2, addr)
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	tr.Mark("leaf-02", "prod", 2, addr)
	f.mu.Lock()
	f.failUses = true
	f.mu.Unlock()
	if err := tr.Stop(context.Background(), f); err == nil {
		t.Fatal("want the save's error")
	}
	for _, r := range f.reporters {
		if r.Stopped {
			t.Fatalf("a stop that failed to save marked the report stopped: %+v", f.reporters)
		}
	}
}

func TestSavePutsInChunksOf128(t *testing.T) {
	tr, f, _ := setup()
	for i := range 130 {
		tr.Mark(fmt.Sprintf("dev-%d", i), "prod", 2, addr)
	}
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	want := []string{"uses:128", "uses:2", "reporter"}
	if got := f.callList(); !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestRunSavesAndSaysTheFailureOnceAndTheRecovery(t *testing.T) {
	tr, f, _ := setup()
	tr.every = 5 * time.Millisecond
	f.failUses = true
	tr.Mark("leaf-01", "prod", 2, addr)
	var mu sync.Mutex
	var said []error
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		tr.Run(ctx, f, time.Second, func(err error) { mu.Lock(); said = append(said, err); mu.Unlock() })
		close(done)
	}()
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(said) >= 1
	})
	time.Sleep(30 * time.Millisecond) // several failed passes
	f.mu.Lock()
	f.failUses = false
	f.mu.Unlock()
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(said) >= 2
	})
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(said) != 2 || !errors.Is(said[0], errFake) || said[1] != nil {
		t.Fatalf("want the failure once, then nil: %v", said)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 400 {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("did not happen in time")
}

func TestMarksAndSavesTogether(t *testing.T) {
	tr, f, c := setup()
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 2000 {
				tr.Mark(fmt.Sprintf("dev-%d", i%40), "prod", 2+g%2, addr)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 50 {
			c.add(time.Minute)
			tr.Save(context.Background(), f)
		}
	}()
	wg.Wait()
}

func TestRunGoesOnFromASpellThatTheFirstSaveBegan(t *testing.T) {
	tr, f, _ := setup()
	tr.every = 5 * time.Millisecond
	tr.Mark("leaf-01", "prod", 2, addr)
	f.failUses = true
	if err := tr.Save(context.Background(), f); err == nil { // the save before the listeners open
		t.Fatal("want the failure")
	}
	f.mu.Lock()
	f.failUses = false
	f.mu.Unlock()
	var mu sync.Mutex
	var said []error
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		tr.Run(ctx, f, time.Second, func(err error) { mu.Lock(); said = append(said, err); mu.Unlock() })
		close(done)
	}()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(said) >= 1 })
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(said) != 1 || said[0] != nil {
		t.Fatalf("want only the recovery, got %v", said)
	}
}

// The first use is the first packet this process saw, and it is sent again
// with every later put: a pass that failed, or a second pass, never moves it.
func TestTheFirstUseStaysTheFirstAcrossPassesThatFailAndThatWork(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 3, addr) // first at t0
	f.failUses = true
	if err := tr.Save(context.Background(), f); err == nil {
		t.Fatal("want the failure")
	}
	c.add(time.Minute)
	tr.Mark("leaf-01", "prod", 3, addr)
	f.mu.Lock()
	f.failUses = false
	f.mu.Unlock()
	c.add(30 * time.Second)
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	c.add(RefreshEvery)
	tr.Mark("leaf-01", "prod", 3, addr)
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if len(f.uses) != 2 {
		t.Fatalf("%+v", f.uses)
	}
	for _, u := range f.uses {
		if !u.First.Equal(t0) {
			t.Fatalf("a put carried first %v, want %v: %+v", u.First, t0, f.uses)
		}
	}
	if !f.uses[0].At.Equal(t0.Add(time.Minute)) || !f.uses[1].At.After(f.uses[0].At) {
		t.Fatalf("the last use must follow the puts: %+v", f.uses)
	}
}

// A device that is a pair, one member on each version, is two entries: the
// last packet of the pass no longer hides the other (review probe 2).
func TestTwoAddressesOfOneDeviceAreTwoEntries(t *testing.T) {
	tr, f, _ := setup()
	other := netip.MustParseAddr("192.0.2.2")
	tr.Mark("fw", "prod", 2, addr)
	tr.Mark("fw", "prod", 3, other)
	if err := tr.Save(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if len(f.uses) != 2 {
		t.Fatalf("want a use for each address: %+v", f.uses)
	}
	got := map[netip.Addr]int{}
	for _, u := range f.uses {
		got[u.Addr] = u.Version
	}
	if got[addr] != 2 || got[other] != 3 {
		t.Fatalf("%v", got)
	}
}

// A version that is taken out and declared again starts with a first use of
// its own.
func TestAWithdrawnVersionDeclaredAgainHasANewFirstUse(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 3, addr)
	tr.Save(context.Background(), f)
	tr.Withdraw("prod", 3)
	c.add(time.Hour)
	tr.Mark("leaf-01", "prod", 3, addr)
	tr.Save(context.Background(), f)
	last := f.uses[len(f.uses)-1]
	if !last.First.Equal(t0.Add(time.Hour)) {
		t.Fatalf("the new version 3 has first %v: %+v", last.First, last)
	}
}

// What bounds the map: one entry for each device, key, version and address,
// and an entry that was stored and unused for Forget is dropped.
func TestAnEntryUnusedForNinetyDaysIsDropped(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 2, addr)
	tr.Mark("leaf-01", "prod", 2, addr)
	tr.Mark("leaf-01", "prod", 3, addr)
	tr.Save(context.Background(), f)
	tr.mu.Lock()
	n := len(tr.latest)
	tr.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d entries for one device on two versions", n)
	}
	c.add(Forget + time.Hour)
	tr.Save(context.Background(), f)
	tr.mu.Lock()
	n, m := len(tr.latest), len(tr.last)
	tr.mu.Unlock()
	if n != 0 || m != 0 {
		t.Fatalf("%d and %d entries left", n, m)
	}
}

// Each store call has the time, not the pass: a pass of many chunks, each
// slower than the time of the pass would be, still finishes.
func TestEachStoreCallHasItsOwnTimeNotThePass(t *testing.T) {
	tr, _, _ := setup()
	for i := range 640 { // ten chunks
		tr.Mark(fmt.Sprintf("dev-%d", i), "prod", 2, addr)
	}
	s := &slowPuts{fake: &fake{}, each: 20 * time.Millisecond}
	tr.perCall = 100 * time.Millisecond // all ten take 200 ms, over it, each takes a fifth
	if err := tr.Save(context.Background(), s); err != nil {
		t.Fatalf("a pass of ten calls of 20 ms with 100 ms for a call: %v", err)
	}
	if len(s.fake.uses) != 640 {
		t.Fatalf("%d uses", len(s.fake.uses))
	}
	// and a call over its time is the error
	tr2, _, _ := setup()
	tr2.Mark("leaf-01", "prod", 2, addr)
	tr2.perCall = 5 * time.Millisecond
	if err := tr2.Save(context.Background(), s); err == nil {
		t.Fatal("a call over its time must fail")
	}
}

type slowPuts struct {
	*fake
	each time.Duration
}

func (s *slowPuts) PutKeyUses(ctx context.Context, us []store.KeyUse) error {
	select {
	case <-time.After(s.each):
		return s.fake.PutKeyUses(ctx, us)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// A device that changes version is written at the next pass, not after ten
// minutes, and one that stays on its version is not.
func TestAChangeOfVersionForADeviceAndAddressIsWrittenAtOnce(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 3, addr)
	tr.Mark("leaf-01", "prod", 2, addr)
	tr.Save(context.Background(), f) // both new entries
	f.reset()
	c.add(time.Minute)
	tr.Mark("leaf-01", "prod", 3, addr) // back: another version than the last marked
	tr.Save(context.Background(), f)
	if len(f.uses) != 1 || f.uses[0].Version != 3 {
		t.Fatalf("a device that goes back and forth must be written within a pass: %+v", f.uses)
	}
	f.reset()
	c.add(time.Minute)
	tr.Mark("leaf-01", "prod", 3, addr) // the same again
	tr.Save(context.Background(), f)
	if len(f.uses) != 0 {
		t.Fatalf("a steady device must wait for the refresh: %+v", f.uses)
	}
}

// A clean stop writes the latest use of every entry, even one written a minute ago:
// nothing will write it after.
func TestStopWritesTheLatestUseEvenJustAfterAPass(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 2, addr)
	tr.Save(context.Background(), f)
	f.reset()
	c.add(5 * time.Minute)
	tr.Mark("leaf-01", "prod", 2, addr)
	c.add(time.Minute)
	if err := tr.Stop(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if len(f.uses) != 1 || !f.uses[0].At.Equal(c.now().Add(-time.Minute)) {
		t.Fatalf("the last use must be written at the stop: %+v", f.uses)
	}
}

// A stop that runs out of time says how many uses it left, writes the ones whose
// version changed first, and does not mark the record stopped.
func TestAStopThatRunsOutOfTimeSaysHowManyAreLeftAndWritesTheChangedVersionsFirst(t *testing.T) {
	tr, f, c := setup()
	for i := range 300 {
		tr.Mark(fmt.Sprintf("leaf-%03d", i), "prod", 2, addr)
	}
	tr.Save(context.Background(), f) // every entry is written once
	f.reset()
	c.add(time.Minute)
	for i := range 300 {
		tr.Mark(fmt.Sprintf("leaf-%03d", i), "prod", 2, addr) // used again: not due for 10 minutes, but a stop writes it
	}
	tr.Mark("leaf-299", "prod", 3, addr) // a version that changed
	f.onPut = func() {
		f.mu.Lock()
		f.failUses = true
		f.mu.Unlock()
	}
	err := tr.Stop(context.Background(), f)
	var nw *NotWritten
	if !errors.As(err, &nw) || nw.Left != 301-128 {
		t.Fatalf("want 173 left after one batch of 128, got %v", err)
	}
	if len(f.uses) != 128 || f.uses[0].Device != "leaf-299" || len(f.reporters) != 0 {
		t.Fatalf("one batch of 128 was written, the changed version first, and the record must not be marked stopped: %d uses, %d reports", len(f.uses), len(f.reporters))
	}
}

func TestAStopWritesTheChangedVersionFirst(t *testing.T) {
	tr, f, c := setup()
	for i := range 200 {
		tr.Mark(fmt.Sprintf("leaf-%03d", i), "prod", 2, addr)
	}
	tr.Save(context.Background(), f)
	f.reset()
	c.add(time.Minute)
	for i := range 200 {
		tr.Mark(fmt.Sprintf("leaf-%03d", i), "prod", 2, addr)
	}
	tr.Mark("leaf-000", "prod", 3, addr) // the oldest device by name, changed version: urgent
	if err := tr.Stop(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if len(f.uses) < 1 || f.uses[0].Device != "leaf-000" || f.uses[0].Version != 3 {
		t.Fatalf("the use whose version changed must be written first: %v", f.uses[0].Device)
	}
}

// A use that was stored late, after a failed spell, is more than RefreshEvery behind the
// next one: the next pass writes the newer time, not ten minutes later.
func TestAUseStoredLateIsWrittenAgainAtOnceWhenAnotherCameSince(t *testing.T) {
	tr, f, c := setup()
	tr.Mark("leaf-01", "prod", 2, addr)
	f.failUses = true
	for range 24 { // twelve minutes of failed passes
		c.add(30 * time.Second)
		_ = tr.Save(context.Background(), f)
	}
	f.failUses = false
	_ = tr.Save(context.Background(), f) // stored with the use of twelve minutes ago
	f.reset()
	c.add(10 * time.Second)
	tr.Mark("leaf-01", "prod", 2, addr)
	c.add(20 * time.Second)
	_ = tr.Save(context.Background(), f)
	if len(f.uses) != 1 || f.uses[0].At.Before(c.now().Add(-time.Minute)) {
		t.Fatalf("the newer use must be written at the next pass: %+v", f.uses)
	}
}

// twin is a second port49d with the same name, started later.
func twin(c *clock) *Tracker { return New("aaa-1", c.now) }

func doubledOf(f *fake) time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reporters[len(f.reporters)-1].Doubled
}

func TestTwoPort49dWithOneNameAreMarkedAfterTwoPassesInARow(t *testing.T) {
	a, f, c := setup()
	ctx := context.Background()
	_ = a.Save(ctx, f)
	c.add(time.Minute)
	b := twin(c)
	told := 0
	b.OnDoubled(func(string) { told++ })
	for range 4 { // each replaces the other's record, which is newer than its own start
		c.add(30 * time.Second)
		_ = a.Save(ctx, f)
		c.add(time.Second)
		_ = b.Save(ctx, f)
	}
	if doubledOf(f).IsZero() {
		t.Fatalf("no mark after the two kept replacing each other: %+v", f.reporters)
	}
	if told != 1 {
		t.Fatalf("OnDoubled called %d times, want 1", told)
	}
}

func TestOneDeadTwinStillLeavesTheMark(t *testing.T) {
	a, f, c := setup()
	ctx := context.Background()
	_ = a.Save(ctx, f)
	c.add(time.Minute)
	b := twin(c)
	for range 3 {
		c.add(30 * time.Second)
		_ = a.Save(ctx, f)
		c.add(time.Second)
		_ = b.Save(ctx, f)
	}
	for range 120 { // a dies; b writes for an hour
		c.add(30 * time.Second)
		_ = b.Save(ctx, f)
	}
	if got := doubledOf(f); got.IsZero() || c.now().Sub(got) > time.Hour {
		t.Fatalf("mark = %v at %v, want one that b kept", got, c.now())
	}
}

func TestARestartACrashAndAShortOverlapNeverMark(t *testing.T) {
	ctx := context.Background()
	t.Run("restart", func(t *testing.T) {
		a, f, c := setup()
		_ = a.Save(ctx, f)
		c.add(30 * time.Second)
		_ = a.Save(ctx, f)
		_ = a.Stop(ctx, f)
		c.add(5 * time.Second)
		b := twin(c)
		for range 5 {
			_ = b.Save(ctx, f)
			c.add(30 * time.Second)
		}
		if !doubledOf(f).IsZero() {
			t.Fatal("a clean restart set the mark")
		}
	})
	t.Run("crash", func(t *testing.T) {
		a, f, c := setup()
		_ = a.Save(ctx, f)
		c.add(30 * time.Second)
		_ = a.Save(ctx, f)
		c.add(10 * time.Minute) // a died; b starts
		b := twin(c)
		for range 5 {
			_ = b.Save(ctx, f)
			c.add(30 * time.Second)
		}
		if !doubledOf(f).IsZero() {
			t.Fatal("a crash and a restart set the mark")
		}
	})
	t.Run("overlap", func(t *testing.T) {
		a, f, c := setup()
		_ = a.Save(ctx, f)
		c.add(30 * time.Second)
		b := twin(c)
		told := 0
		b.OnDoubled(func(string) { told++ })
		_ = b.Save(ctx, f) // b's first pass
		c.add(5 * time.Second)
		_ = a.Stop(ctx, f) // a's last write, after b started
		for range 5 {
			c.add(30 * time.Second)
			_ = b.Save(ctx, f)
		}
		if !doubledOf(f).IsZero() || told != 0 {
			t.Fatalf("a short overlap set the mark (told %d)", told)
		}
	})
}

func TestARestartAfterTheMarkKeepsTheMarkUntilItsDayIsOut(t *testing.T) {
	a, f, c := setup()
	ctx := context.Background()
	_ = a.Save(ctx, f)
	c.add(time.Minute)
	b := twin(c)
	for range 3 {
		c.add(30 * time.Second)
		_ = a.Save(ctx, f)
		c.add(time.Second)
		_ = b.Save(ctx, f)
	}
	marked := doubledOf(f)
	if marked.IsZero() {
		t.Fatal("no mark to keep")
	}
	c.add(10 * time.Minute) // both gone; one comes back alone
	r := twin(c)
	_ = r.Save(ctx, f)
	_ = r.Save(ctx, f)
	if got := doubledOf(f); !got.Equal(marked) {
		t.Fatalf("mark = %v after a restart, want %v kept", got, marked)
	}
}
