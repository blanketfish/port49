package main

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type stalledErr struct {
	mu      sync.Mutex
	stopped chan struct{}
	buf     strings.Builder
}

func (s *stalledErr) Write(p []byte) (int, error) {
	<-s.stopped
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.Write(p)
	return len(p), nil
}

func (s *stalledErr) text() string { s.mu.Lock(); defer s.mu.Unlock(); return s.buf.String() }

// With standard error stalled, a line of the service holds its writer for a second at most and the stop ends
// after no write finished for the idle limit; with it read, every line is written, in order, before the flush returns.
func TestAStalledStderrHoldsNoSyncAndNoStop(t *testing.T) {
	sw := &stalledErr{stopped: make(chan struct{})}
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = sw
	flush := boundStderr()
	start := time.Now()
	for i := range 5 {
		fmt.Fprintf(stderr, "sync %d\n", i)
	}
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Fatalf("five lines held their writer for %v", d)
	}
	start = time.Now()
	flush()
	if d := time.Since(start); d > stderrIdle+time.Second || d < stderrIdle-500*time.Millisecond {
		t.Fatalf("the stop took %v", d)
	}
	close(sw.stopped)
}

func TestTheStderrQueueLosesNothingAtAStop(t *testing.T) {
	sw := &stalledErr{stopped: make(chan struct{})}
	close(sw.stopped)
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = sw
	flush := boundStderr()
	for i := range 20 {
		fmt.Fprintf(stderr, "line %d\n", i)
	}
	flush()
	for i := range 20 {
		if !strings.Contains(sw.text(), fmt.Sprintf("line %d\n", i)) {
			t.Fatalf("line %d is missing: %q", i, sw.text())
		}
	}
}
