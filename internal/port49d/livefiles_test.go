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
	if most.Load() != 1 || n.Load() < 5 {
		t.Fatalf("at most %d looks at once, %d looks", most.Load(), n.Load())
	}
}
