package acct

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/logqueue"
)

type stuckLog struct {
	mu      sync.Mutex
	release chan struct{}
	in      chan struct{}
	buf     strings.Builder
}

func (s *stuckLog) Write(p []byte) (int, error) {
	select {
	case s.in <- struct{}{}:
	default:
	}
	<-s.release
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Write(p)
	return len(p), nil
}

func (s *stuckLog) text() string { s.mu.Lock(); defer s.mu.Unlock(); return s.buf.String() }

// With the decision log stalled the spool's drain goes on without holding up its stop, and a record whose write
// was refused is withdrawn, so that once the log is read again each is written once.
func TestTheSpoolDoesNotWriteARefusedRecordTwiceNorHoldUpItsStop(t *testing.T) {
	log := &stuckLog{release: make(chan struct{}), in: make(chan struct{}, 1)}
	b := decision.NewBoundedJSONLines(log, nil, logqueue.Options{Wait: 30 * time.Millisecond})
	sp, err := NewSpool(16, filepath.Join(t.TempDir(), "o.jsonl"), b, metrics.New(prometheus.NewRegistry()))
	if err != nil {
		t.Fatal(err)
	}
	go b.Emit(decision.Record{TS: time.Now(), Event: "held"}) // the write in the log's hands
	<-log.in
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sp.Run(ctx); close(done) }()
	for _, id := range []string{"t1", "t2", "t3"} {
		if err := sp.Offer(decision.Record{TS: time.Now(), Event: "accounting", TaskID: id}); err != nil {
			t.Fatal(err)
		}
	}
	// Several refused passes, then the log is read again while the spool still runs.
	time.Sleep(500 * time.Millisecond)
	close(log.release)
	deadline := time.Now().Add(10 * time.Second)
	for !(strings.Contains(log.text(), `"t3"`) && strings.Contains(log.text(), `"t2"`) && strings.Contains(log.text(), `"t1"`)) {
		if time.Now().After(deadline) {
			t.Fatalf("the records were not written: %q", log.text())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	b.Close(time.Second)
	for _, id := range []string{`"t1"`, `"t2"`, `"t3"`} {
		if n := strings.Count(log.text(), id); n != 1 {
			t.Fatalf("%s written %d times, want once: %q", id, n, log.text())
		}
	}
}

func TestTheSpoolStopsWhileTheLogIsStalled(t *testing.T) {
	log := &stuckLog{release: make(chan struct{}), in: make(chan struct{}, 1)}
	b := decision.NewBoundedJSONLines(log, nil, logqueue.Options{Wait: 30 * time.Millisecond})
	sp, err := NewSpool(16, filepath.Join(t.TempDir(), "o.jsonl"), b, metrics.New(prometheus.NewRegistry()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sp.Run(ctx); close(done) }()
	sp.Offer(decision.Record{TS: time.Now(), Event: "accounting", TaskID: "t1"})
	<-log.in
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the spool's stop waited for a log that is stalled")
	}
	close(log.release)
	b.Close(time.Second)
}
