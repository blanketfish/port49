//go:build lab

package lab

import (
	"testing"
	"time"
)

// fakeClock drives the loops with no waiting.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time        { return c.now }
func (c *fakeClock) Sleep(d time.Duration) { c.now = c.now.Add(d) }

type fakeTry struct {
	fakeClock
	succeedOn int // the try number that succeeds; 0 never
	n         int
}

func (f *fakeTry) Try() bool { f.n++; return f.succeedOn != 0 && f.n == f.succeedOn }

func TestL97ProofLoop(t *testing.T) {
	for _, tc := range []struct {
		name      string
		succeedOn int
		ok        bool
		tries     int
	}{
		{"first try", 1, true, 1},
		{"third try", 3, true, 3},
		{"never", 0, false, 32},
	} {
		f := &fakeTry{fakeClock: fakeClock{now: time.Unix(1000, 0)}, succeedOn: tc.succeedOn}
		ok, tries := l97ProofLoop(f, 5*time.Minute, 10*time.Second)
		if ok != tc.ok || tries != tc.tries {
			t.Errorf("%s: ok=%v tries=%d, want %v %d", tc.name, ok, tries, tc.ok, tc.tries)
		}
	}
}

type fakeCell struct {
	fakeClock
	beforeOK bool
	afterOK  []bool // the after-proof of each pass; the last repeats
	runs     int
	afters   int
	runCost  time.Duration
}

func (f *fakeCell) Before() bool { return f.beforeOK }
func (f *fakeCell) Run()         { f.runs++; f.now = f.now.Add(f.runCost) }
func (f *fakeCell) After() bool {
	i := f.afters
	if i >= len(f.afterOK) {
		i = len(f.afterOK) - 1
	}
	f.afters++
	return f.afterOK[i]
}

func TestL97ProvedCellRun(t *testing.T) {
	start := time.Unix(1000, 0)
	far := start.Add(3 * time.Hour)
	for _, tc := range []struct {
		name     string
		cell     fakeCell
		deadline time.Time
		missing  string
		redos    int
		runs     int
	}{
		{"both proofs first pass", fakeCell{beforeOK: true, afterOK: []bool{true}}, far, "", 0, 1},
		{"after fails once then passes", fakeCell{beforeOK: true, afterOK: []bool{false, true}}, far, "", 1, 2},
		{"after fails every pass", fakeCell{beforeOK: true, afterOK: []bool{false}}, far, "router_not_proved_using_port49", l97MaxRedos, l97MaxRedos + 1},
		{"before fails", fakeCell{beforeOK: false, afterOK: []bool{true}}, far, "router_not_proved_using_port49", 0, 0},
		{"deadline already close", fakeCell{beforeOK: true, afterOK: []bool{true}}, start.Add(10 * time.Minute), "out_of_time", 0, 0},
		{"deadline reached by a redo", fakeCell{beforeOK: true, afterOK: []bool{false}, runCost: 20 * time.Minute}, start.Add(30 * time.Minute), "out_of_time", 1, 1},
	} {
		c := tc.cell
		c.now = start
		r := l97ProvedCellRun(&c, tc.deadline)
		if r.Missing != tc.missing || r.Redos != tc.redos || c.runs != tc.runs {
			t.Errorf("%s: missing=%q redos=%d runs=%d, want %q %d %d", tc.name, r.Missing, r.Redos, c.runs, tc.missing, tc.redos, tc.runs)
		}
	}
	// No deadline (a test run without -timeout) never stops a cell.
	c := fakeCell{fakeClock: fakeClock{now: start}, beforeOK: true, afterOK: []bool{true}}
	if r := l97ProvedCellRun(&c, time.Time{}); r.Missing != "" {
		t.Errorf("zero deadline: %+v", r)
	}
}

func TestL97ProofGate(t *testing.T) {
	var g l97ProofGate
	if g.Blocked("up") {
		t.Fatal("blocked before any failure")
	}
	g.Record("up", false)
	if g.Blocked("up") {
		t.Error("blocked after one failure")
	}
	g.Record("up", false)
	if !g.Blocked("up") || g.Blocked("error") {
		t.Error("two failures in up should block up only")
	}
	g.Clear()
	if g.Blocked("up") {
		t.Error("Clear did not unblock")
	}
	g.Record("up", false)
	g.Record("up", true)
	g.Record("up", false)
	if g.Blocked("up") {
		t.Error("a success between failures should reset the count")
	}
	g.Record("error", false)
	g.Record("up", false)
	if g.Blocked("up") || g.Blocked("error") {
		t.Error("failures in different states are not in a row")
	}
}

func TestL97OutOfTime(t *testing.T) {
	now := time.Unix(1000, 0)
	if l97OutOfTime(now, time.Time{}) {
		t.Error("zero deadline")
	}
	if !l97OutOfTime(now, now.Add(14*time.Minute)) || l97OutOfTime(now, now.Add(16*time.Minute)) {
		t.Error("15 minute margin")
	}
}

func TestL97ProbeRecordsOK(t *testing.T) {
	for _, tc := range []struct {
		state string
		recs  []string
		want  bool
	}{
		{"up", []string{"deny token_not_found"}, true},
		{"up", nil, false},
		{"up", []string{"deny store_unavailable"}, false},
		{"up", []string{"deny token_not_found", "deny store_unavailable"}, false},
		{"up", []string{"deny device_mismatch"}, false},
		{"error", []string{"deny store_unavailable"}, true},
		{"error", []string{"deny token_not_found"}, false},
		{"error", nil, false},
		{"stopped", []string{"deny token_not_found"}, false},
	} {
		if got := l97ProbeRecordsOK(tc.state, tc.recs); got != tc.want {
			t.Errorf("%s %v: got %v want %v", tc.state, tc.recs, got, tc.want)
		}
	}
}

// A change to the daemon, the fault switch or the config drops the saved proof and the give-up: a state that failed twice
// may work after the change.
func TestL97ForgetClearsTheGate(t *testing.T) {
	x := &l96Env{}
	x.routedState, x.routedAt = "up", time.Now()
	x.proofGate.Record("up", false)
	x.proofGate.Record("up", false)
	if !x.proofGate.Blocked("up") {
		t.Fatal("the gate should be shut after two failures")
	}
	x.l97Forget()
	if x.proofGate.Blocked("up") || x.routedState != "" || !x.routedAt.IsZero() {
		t.Fatalf("after a change: blocked %v, saved proof %q", x.proofGate.Blocked("up"), x.routedState)
	}
}
