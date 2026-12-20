package inventory

import (
	"context"
	"sync"
	"testing"
	"time"
)

type fires struct {
	mu sync.Mutex
	at []time.Time
}

func (f *fires) fire(context.Context, string) {
	f.mu.Lock()
	f.at = append(f.at, time.Now())
	f.mu.Unlock()
}
func (f *fires) n() int              { f.mu.Lock(); defer f.mu.Unlock(); return len(f.at) }
func (f *fires) get(i int) time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.at[i] }

// wait waits until there are n syncs. Nothing but a lost one can take it that long.
func (f *fires) wait(t *testing.T, n int) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); f.n() < n; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d syncs, want %d", f.n(), n)
		}
	}
}

func runDebouncer(t *testing.T, d *Debouncer) func() {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	d.Run(ctx, &wg)
	return func() { cancel(); wg.Wait() }
}

// Decision 31: a burst is one sync.
func TestABurstOfDeliveriesIsOneSync(t *testing.T) {
	var f fires
	d := NewDebouncer([]string{"nb"}, 50*time.Millisecond, time.Hour, f.fire)
	stop := runDebouncer(t, d)
	start := time.Now()
	for i := 0; i < 5; i++ {
		d.Notify("nb")
		time.Sleep(2 * time.Millisecond)
	}
	f.wait(t, 1)
	if took := f.get(0).Sub(start); took < 50*time.Millisecond {
		t.Fatalf("the sync came %s after the first delivery, so the rest of the burst would wait a whole gap", took)
	}
	time.Sleep(100 * time.Millisecond) // a second one would come now
	stop()
	if f.n() != 1 {
		t.Fatalf("%d syncs", f.n())
	}
}

// Decision 31: a flood costs one sync per gap.
func TestAFloodIsOneSyncPerGap(t *testing.T) {
	const gap = 100 * time.Millisecond
	var f fires
	d := NewDebouncer([]string{"nb"}, 5*time.Millisecond, gap, f.fire)
	stop := runDebouncer(t, d)
	start := time.Now()
	for end := start.Add(30 * time.Second); f.n() < 4 && time.Now().Before(end); time.Sleep(time.Millisecond) {
		d.Notify("nb")
	}
	stop()
	if f.n() < 4 {
		t.Fatalf("%d syncs in 30s with a %s gap", f.n(), gap)
	}
	// From the start, not from the sync before: one noted late on a slow machine would make the next look early.
	for i := range f.at {
		if took := f.at[i].Sub(start); took < time.Duration(i)*gap {
			t.Fatalf("sync %d came %s after the start, with a %s gap", i+1, took, gap)
		}
	}
}

// A delivery during a sync brings exactly one more after it: the change it
// announces may have come after the sync read the source.
func TestADeliveryDuringASyncBringsOneMore(t *testing.T) {
	release, started := make(chan struct{}), make(chan struct{}, 4)
	var f fires
	d := NewDebouncer([]string{"nb"}, time.Millisecond, time.Millisecond, func(ctx context.Context, s string) {
		f.fire(ctx, s)
		started <- struct{}{}
		<-release
	})
	stop := runDebouncer(t, d)
	d.Notify("nb")
	<-started
	d.Notify("nb")
	d.Notify("nb")
	d.Notify("nb")
	release <- struct{}{}
	<-started
	release <- struct{}{}
	time.Sleep(50 * time.Millisecond)
	stop()
	if f.n() != 2 {
		t.Fatalf("%d syncs", f.n())
	}
}

// Decision 31: a delivery inside the gap, then silence, is one more sync, no
// sooner than gap after the last began: a change is never lost to the window.
func TestADeliveryInsideTheGapIsSyncedAfterIt(t *testing.T) {
	var f fires
	fired := make(chan struct{}, 4)
	d := NewDebouncer([]string{"nb"}, time.Millisecond, 200*time.Millisecond, func(ctx context.Context, s string) {
		f.fire(ctx, s)
		fired <- struct{}{}
	})
	stop := runDebouncer(t, d)
	defer stop()
	start := time.Now()
	d.Notify("nb")
	<-fired
	time.Sleep(20 * time.Millisecond)
	d.Notify("nb")
	select {
	case <-fired:
	case <-time.After(5 * time.Second):
		t.Fatal("a delivery inside the gap was lost")
	}
	if g := f.get(1).Sub(start); g < 200*time.Millisecond { // from the start: the first may be noted late
		t.Fatalf("the second sync came %v after the start", g)
	}
	select {
	case <-fired:
		t.Fatal("a third sync")
	case <-time.After(400 * time.Millisecond):
	}
}

func TestAnUnknownSourceIsIgnored(t *testing.T) {
	var f fires
	d := NewDebouncer([]string{"nb"}, time.Millisecond, time.Millisecond, f.fire)
	stop := runDebouncer(t, d)
	d.Notify("other")
	time.Sleep(20 * time.Millisecond)
	stop()
	if f.n() != 0 {
		t.Fatalf("%d syncs", f.n())
	}
}

// A sync pending when ctx ends is dropped, not fired, and Run's goroutines
// are joined at once.
func TestAPendingSyncEndsWithCtx(t *testing.T) {
	var f fires
	d := NewDebouncer([]string{"nb", "nautobot"}, time.Hour, time.Hour, f.fire)
	stop := runDebouncer(t, d)
	d.Notify("nb")
	d.Notify("nautobot")
	time.Sleep(10 * time.Millisecond)
	joined := make(chan struct{})
	go func() { stop(); close(joined) }()
	select {
	case <-joined:
	case <-time.After(5 * time.Second):
		t.Fatal("a pending sync held the debouncer past its ctx")
	}
	if f.n() != 0 {
		t.Fatalf("%d syncs", f.n())
	}
}
