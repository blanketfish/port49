package port49d

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// stallWriter is a log whose reader can stop: while stopped, Write blocks, as a write to a full pipe does.
type stallWriter struct {
	mu      sync.Mutex
	cond    *sync.Cond
	stopped bool
	buf     strings.Builder
	waiting int           // writes blocked now
	delay   time.Duration // each write takes this long once the reader is back
}

func newStallWriter() *stallWriter {
	s := &stallWriter{}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *stallWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waiting++
	for s.stopped {
		s.cond.Wait()
	}
	s.waiting--
	if s.delay > 0 {
		s.mu.Unlock()
		time.Sleep(s.delay)
		s.mu.Lock()
	}
	s.buf.Write(p)
	return len(p), nil
}

func (s *stallWriter) stop() { s.mu.Lock(); s.stopped = true; s.mu.Unlock() }

func (s *stallWriter) resume() { s.mu.Lock(); s.stopped = false; s.mu.Unlock(); s.cond.Broadcast() }

func (s *stallWriter) text() string { s.mu.Lock(); defer s.mu.Unlock(); return s.buf.String() }

func (s *stallWriter) blocked() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.waiting > 0 }

func waitLogUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func scrapeURL(t *testing.T, url string) (int, string) {
	t.Helper()
	c := http.Client{Timeout: 3 * time.Second}
	r, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

func logMetricValue(body, name string) string {
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + ` (\S+)$`).FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

// A decision log nobody reads (a full pipe under a container runtime, a journald on a hung disk) holds no login
// and does not keep port49d from stopping. Each record the log did not take is counted, /readyz stays 200, and
// what was queued is written in order once the reader returns.
func TestAStalledDecisionLogHoldsNoLoginAndNoStop(t *testing.T) {
	log := newStallWriter()
	var out syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, log
	cfgPath, _ := policyOnlyRun(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	waitFor(t, &out, "port49d: listening on ")
	addr := regexp.MustCompile(`port49d: listening on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())[1]
	metrics := "http://" + regexp.MustCompile(`metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())[1]

	if !answeredFrom(t, addr, leaf1Addr) {
		t.Fatal("no answer while the log is read")
	}
	before := len(log.text())
	log.stop()
	for i := range 3 {
		if !answeredFrom(t, addr, leaf1Addr) { // waits at most 5 s; the answer is due in about 2
			t.Fatalf("login %d got no answer while the log was stalled", i+1)
		}
	}
	_, body := scrapeURL(t, metrics+"/metrics")
	if got := logMetricValue(body, "port49_decision_log_write_failures_total"); got != "0" {
		t.Fatalf("write failures counted: %q; records that are only queued are no failure", got)
	}
	if age, err := strconv.ParseFloat(logMetricValue(body, "port49_decision_log_oldest_unwritten_seconds"), 64); err != nil || age < 1 {
		t.Fatalf("the age of the oldest unwritten record is %q, want 1 s or more", logMetricValue(body, "port49_decision_log_oldest_unwritten_seconds"))
	}
	if code, _ := scrapeURL(t, metrics+"/readyz"); code != 200 {
		t.Fatalf("/readyz is %d while the log is stalled, want 200", code)
	}
	waitFor(t, &out, "the decision log has taken no record for a second")

	// The reader returns before the stop: everything queued is written, in order.
	log.resume()
	waitLogUntil(t, "the three queued records", func() bool { return strings.Count(log.text()[before:], `"event":`) >= 3 })
	waitFor(t, &out, "the decision log is read again")

	// And a stop during a stall ends by itself.
	log.stop()
	if !answeredFrom(t, addr, leaf1Addr) {
		t.Fatal("no answer")
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		if d := time.Since(start); d < 2500*time.Millisecond || d > 8*time.Second {
			t.Fatalf("stopped after %v, want about the 3 s after which the stop gives up on a reader that takes nothing", d)
		}
		if !strings.Contains(out.String(), "record(s) were not written and are lost") {
			t.Fatalf("the stop did not say what it lost: %q", out.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("port49d did not stop while its decision log was stalled")
	}
	log.resume()
}

// A stop waits for the records the log has not yet taken, once its reader is back.
func TestAStopWaitsForTheQueuedDecisionRecords(t *testing.T) {
	log := newStallWriter()
	var out syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, log
	cfgPath, _ := policyOnlyRun(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	waitFor(t, &out, "port49d: listening on ")
	addr := regexp.MustCompile(`port49d: listening on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())[1]
	before := strings.Count(log.text(), `"event":`)
	log.stop()
	for range 2 {
		answeredFrom(t, addr, leaf1Addr)
	}
	log.delay = 100 * time.Millisecond
	log.resume()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(log.text(), `"event":`) - before; n < 2 {
		t.Fatalf("run returned with %d of the 2 queued records written", n)
	}
}

// No line is written straight from a device's path: with standard error stalled, the log package's callers and
// stderr's writers are held for a second at most, and the process ends 3 s after its last write. When the reader
// returns, the lines are written in order, and a stop waits for them.
func TestAStalledProcessLogHoldsNoCallerAndNoStop(t *testing.T) {
	sw := newStallWriter()
	e := stderr
	t.Cleanup(func() { stderr = e; log.SetOutput(e) })
	stderr = sw
	stop := logToStderr()
	sw.stop()
	start := time.Now()
	for i := range 3 {
		log.Printf("conn 192.0.2.1: line %d from a device's path", i)
		fmt.Fprintf(stderr, "port49d: line %d from the server\n", i)
	}
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Fatalf("six lines held their callers for %v", d)
	}
	sw.delay = 50 * time.Millisecond
	sw.resume()
	stop() // waits for the queue
	got := sw.text()
	for i := range 3 {
		for _, want := range []string{fmt.Sprintf("device's path"), fmt.Sprintf("line %d from the server\n", i)} {
			if !strings.Contains(got, want) {
				t.Fatalf("after the stop the log lacks %q: %q", want, got)
			}
		}
	}
	if strings.Index(got, "line 0 from the server") > strings.Index(got, "line 2 from the server") {
		t.Fatalf("the lines are out of order: %q", got)
	}
}

// The stop of a process whose log is stalled for good ends 3 s after the last write finished.
func TestAStalledProcessLogDoesNotHoldUpTheStop(t *testing.T) {
	sw := newStallWriter()
	e := stderr
	t.Cleanup(func() { stderr = e; log.SetOutput(e) })
	stderr = sw
	stop := logToStderr()
	sw.stop()
	log.Printf("a line")
	start := time.Now()
	stop()
	if d := time.Since(start); d < flushIdle-500*time.Millisecond || d > flushIdle+time.Second {
		t.Fatalf("stop took %v, want about %v", d, flushIdle)
	}
	sw.resume()
}

// A normal stop loses no line, and a line said after it (an exit path's last words) is written.
func TestTheProcessLogLosesNothingAtAStop(t *testing.T) {
	var buf syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e; log.SetOutput(e) })
	stderr = &buf
	stop := logToStderr()
	for range 50 {
		log.Printf("a line")
	}
	sayExit("port49d", io.ErrUnexpectedEOF)
	stop()
	if n := strings.Count(buf.String(), "a line\n"); n != 50 {
		t.Fatalf("%d of 50 lines written", n)
	}
	if !strings.Contains(buf.String(), "port49d: unexpected EOF\n") {
		t.Fatalf("the exit line is missing: %q", buf.String())
	}
}
