package broker

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/logqueue"
)

type stuckDecisionLog struct {
	mu      sync.Mutex
	release chan struct{}
	b       strings.Builder
}

func (s *stuckDecisionLog) Write(p []byte) (int, error) {
	<-s.release
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// Tokens issued while the log's reader is stuck: their records are in the log once the reader is back.
func TestMintRecordsAreKeptThroughAStall(t *testing.T) {
	f := newFixture(t, 8)
	s := &stuckDecisionLog{release: make(chan struct{})}
	var dropped atomic.Int64
	b := decision.NewBoundedJSONLines(s, nil, logqueue.Options{Wait: 100 * time.Millisecond,
		Recovered: func(a, k int) { dropped.Store(int64(a + k)) }})
	f.b.Log = b
	for i := range 3 {
		if w := f.post(context.Background(), f.state(f.alice), `{"devices":["leaf1"]}`, fmt.Sprintf("pause-key-00000000000%d", i)); w.Code != 200 {
			t.Fatalf("answered %d", w.Code)
		}
	}
	close(s.release)
	if !b.Close(5 * time.Second) {
		t.Fatal("not flushed")
	}
	time.Sleep(50 * time.Millisecond)
	got := s.b.String()
	mints, blobs := strings.Count(got, `"event":"mint"`), strings.Count(got, `"event":"blob"`)
	t.Logf("3 mints answered 200; the log holds %d mint and %d blob records; the recovery line says %d dropped", mints, blobs, dropped.Load())
	if mints != 3 {
		t.Errorf("%d of 3 mint records are in the log after the reader came back", mints)
	}
}

type pausingDecisionLog struct {
	mu    sync.Mutex
	until time.Time
	b     strings.Builder
}

func (h *pausingDecisionLog) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	time.Sleep(time.Until(h.until))
	return h.b.Write(p)
}

// A log that pauses once, for 1.3 s, and then works: four mints during the pause, the shipped wait.
func TestMintRecordsSurviveAPauseOfTheLogLongerThanTheWait(t *testing.T) {
	for _, bounded := range []bool{true} {
		f := newFixture(t, 8)
		h := &pausingDecisionLog{}
		var sink decision.Sink = decision.NewJSONLines(h)
		if bounded {
			sink = decision.NewBoundedJSONLines(h, nil, logqueue.Options{})
		}
		f.b.Log = sink
		f.post(context.Background(), f.state(f.alice), `{"devices":["leaf1"]}`, "pause-key-00000000000a")
		h.mu.Lock()
		h.until = time.Now().Add(1300 * time.Millisecond)
		h.mu.Unlock()
		var wg sync.WaitGroup
		for i := range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				f.post(context.Background(), f.state(f.alice), `{"devices":["leaf1"]}`, fmt.Sprintf("pause-key-00000000001%d", i))
			}()
		}
		wg.Wait()
		time.Sleep(time.Second)
		h.mu.Lock()
		n := strings.Count(h.b.String(), `"event":"mint"`)
		h.mu.Unlock()
		t.Logf("queue %v: %d of 5 mint records", bounded, n)
		if n != 5 {
			t.Errorf("a pause of 1.3 s lost %d mint records", 5-n)
		}
	}
}
