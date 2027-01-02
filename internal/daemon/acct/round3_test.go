package acct

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/logqueue"
)

func spoolAt(t *testing.T, path string, sink decision.Sink) *Spool {
	t.Helper()
	sp, err := NewSpool(1000, path, sink, metrics.New(prometheus.NewRegistry()))
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

// stopAtLimit offers n accounting records to a slow log, stops with a limit the drain cannot meet, and returns what the log took.
func stopAtLimit(t *testing.T, path string, n int) *slowLog {
	t.Helper()
	old := stopLimit
	stopLimit = time.Second
	t.Cleanup(func() { stopLimit = old })
	w := &slowLog{d: 100 * time.Millisecond}
	b := decision.NewBoundedJSONLines(w, nil, logqueue.Options{Wait: 300 * time.Millisecond})
	sp := spoolAt(t, path, b)
	for i := range n {
		if err := sp.Offer(decision.Record{TS: time.Now(), Event: "accounting", TaskID: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sp.Run(ctx)
	b.Close(2 * time.Second)
	if sp.Remaining() == 0 || w.count("accounting") == 0 {
		t.Fatalf("the stop did not end part way: %d written, %d left", w.count("accounting"), sp.Remaining())
	}
	return w
}

func distinct(text string) (lines, different int) {
	seen := map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, `"event":"accounting"`) {
			lines++
			seen[l] = true
		}
	}
	return lines, len(seen)
}

// A stop that reaches its limit part way through the file keeps only the rest, so the next start does not send again what
// was written.
func TestTheNextStartSendsOnlyWhatTheStopLeft(t *testing.T) {
	path := filepath.Join(t.TempDir(), "o.jsonl")
	w := stopAtLimit(t, path, 30)
	w2 := &slowLog{}
	b2 := decision.NewBoundedJSONLines(w2, nil, logqueue.Options{})
	sp2 := spoolAt(t, path, b2)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sp2.Run(ctx); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for w2.count("accounting")+w.count("accounting") < 30 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	b2.Close(time.Second)
	lines, different := distinct(w.text() + w2.text())
	if lines != 30 || different != 30 {
		t.Fatalf("%d lines, %d different, of 30 records: the next start repeated what the stop wrote", lines, different)
	}
}

// If the rest cannot be written (a full disk), the old file stays as it was, and what is said does not claim otherwise.
func TestAStopThatCannotWriteTheRestKeepsTheOldFileAndSaysSo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "o.jsonl")
	if err := os.Mkdir(path+".draining.new", 0o700); err != nil { // the new file cannot be made, nor this removed
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path+".draining.new", "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	stopAtLimit(t, path, 30)
	raw, err := os.ReadFile(path + ".draining")
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(raw, []byte("\n")); n != 30 {
		t.Fatalf("the old file holds %d records, want all 30", n)
	}
	if !strings.Contains(out.String(), "again at the next start") {
		t.Fatalf("nothing said that the next start sends records again: %q", out.String())
	}
}

// A file left by a crash between the steps is not read as records.
func TestAHalfMadeRestFileIsNotReadAtTheNextStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "o.jsonl")
	if err := os.WriteFile(path+".draining.new", []byte(`{"ts":"2027-01-02T00:00:00.000Z","event":"accounting","task_id":"junk"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := &slowLog{}
	b := decision.NewBoundedJSONLines(w, nil, logqueue.Options{})
	sp := spoolAt(t, path, b)
	if err := sp.Offer(decision.Record{TS: time.Now(), Event: "accounting", TaskID: "real"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sp.Run(ctx); close(done) }()
	time.Sleep(500 * time.Millisecond)
	cancel()
	<-done
	b.Close(time.Second)
	if strings.Contains(w.text(), "junk") || w.count("accounting") != 1 {
		t.Fatalf("read a half-made file: %q", w.text())
	}
}

// A waiting account_gap record does not change the pace of the retries, in either direction.
func TestAWaitingGapRecordDoesNotChangeTheRetryPace(t *testing.T) {
	sp := spoolAt(t, filepath.Join(t.TempDir(), "o.jsonl"), queuedSink{err: logqueue.ErrStalled})
	sp.drop(dropOfferRefused, time.Now())
	sp.drainOnce()
	if !sp.sinkRefused || !sp.sinkQueued {
		t.Fatalf("a gap record queued in the log: refused %v, queued %v; it is waiting, not refused", sp.sinkRefused, sp.sinkQueued)
	}
	sp.sink = queuedSink{err: errors.New("no space left on device")}
	sp.drainOnce()
	if !sp.sinkRefused || sp.sinkQueued {
		t.Fatalf("a gap record the log refused after a pass that queued: refused %v, queued %v; the old pace must not carry over", sp.sinkRefused, sp.sinkQueued)
	}
}
