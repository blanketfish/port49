package port49d

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/daemon/metrics"
)

func TestAChangedFileNotInUseIsCounted(t *testing.T) {
	m := metrics.New(prometheus.NewRegistry())
	lf := newLiveFiles(m)
	var bad atomic.Bool
	lf.add("broker_https", func(context.Context) bool { return bad.Load() })
	gauge := func() float64 { return testutil.ToFloat64(m.ChangedFileNotInUse.WithLabelValues("broker_https")) }
	if gauge() != 0 {
		t.Fatal("not 0 before any look")
	}
	bad.Store(true)
	lf.look(context.Background())
	if gauge() != 1 {
		t.Fatal("a file that isn't in use is not counted")
	}
	bad.Store(false) // the repair
	lf.look(context.Background())
	if gauge() != 0 {
		t.Fatal("still 1 after the repair")
	}
}

func TestOneLookAtATimeAndRunStopsWithItsContext(t *testing.T) {
	m := metrics.New(prometheus.NewRegistry())
	lf := newLiveFiles(m)
	var in, most, n atomic.Int32
	lf.add("store_client", func(context.Context) bool {
		if c := in.Add(1); c > most.Load() {
			most.Store(c)
		}
		time.Sleep(5 * time.Millisecond)
		in.Add(-1)
		n.Add(1)
		return false
	})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); lf.run(ctx, 2*time.Millisecond) }()
	for range 5 {
		lf.look(ctx) // a SIGHUP in the middle of the ticker's
	}
	cancel()
	wg.Wait()
	// How many of the five looked is chance: one that comes while the file is being looked at is skipped.
	if most.Load() != 1 || n.Load() < 1 {
		t.Fatalf("at most %d looks at once, %d looks", most.Load(), n.Load())
	}
	for deadline := time.Now().Add(10 * time.Second); in.Load() != 0; time.Sleep(time.Millisecond) { // one that was running at the stop ends by itself
		if time.Now().After(deadline) {
			t.Fatal("a look never ended")
		}
	}
	time.Sleep(10 * time.Millisecond)
	before := n.Load()
	time.Sleep(20 * time.Millisecond) // ten intervals
	if n.Load() != before {
		t.Fatalf("it went on looking after its context ended: %d, then %d", before, n.Load())
	}
}
