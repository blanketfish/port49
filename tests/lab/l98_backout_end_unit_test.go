//go:build lab

package lab

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func xbStep(label, result string, level int) l98Step {
	return l98Step{Label: label, Result: result, Level: level}
}

// The SYN count reads the raw capture the run writes (l.capAbs), not the redacted copy's path, which does not exist during a run.
func TestL98XBCountsTheRoutersOpensFromTheLiveCapture(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	raw := l73FakePcap(40000, 49, []l73FakeSeg{
		{true, tcpSYN, 1000, nil, at}, {false, tcpSYN | tcpACK, 5000, nil, at},
		{true, tcpSYN, 2000, nil, at.Add(time.Second)},
	})
	path := filepath.Join(t.TempDir(), "live.pcap")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	flushed := 0
	v := &l98Env{l88Env: &l88Env{l: &lab{capAbs: path, evidencePath: "tests/lab/evidence/does-not-exist-during-a-run.pcap"}}, flushCap: func() bool { flushed++; return true }}
	n, err := v.xbSYNCount()
	if err != nil || n != 2 || flushed != 1 {
		t.Errorf("got %d opens, err %v, flushed %d times", n, err, flushed)
	}
}

// A cell that stopped early keeps what it found: the findings, the refused lines, and the stops already checked.
func TestL98XBRowKeepsWhatAStoppedCellFound(t *testing.T) {
	stops := []l98Stop{{Label: "after command authorization is off"}, {Label: "after accounting is off"}}
	in := stops[0].Label + ", port49d "
	steps := []l98Step{
		xbStep(in+"up, break-glass over SSH, login", "refused", 0), xbStep(in+"up, console, break-glass", "refused", 0),
	}
	o := l98Obs{ID: "XB", Want: 28, Missing: "no_answer_at_after_accounting_is_off", Steps: steps,
		Lines: []l98Line{{N: 1, Verdict: "accepted"}, {N: 2, Text: "no x", Verdict: "refused", Said: "% Invalid input"}}}
	outcome, how, why := l98XBRow(o, stops)
	if outcome != l96NotMeasured || why != o.Missing {
		t.Errorf("%s %s", outcome, why)
	}
	for _, want := range []string{"LOCKED OUT", "The cell stopped early (no_answer_at_after_accounting_is_off)", "1 of 28 lines were accepted", "line 2 (`no x`): % Invalid input", stops[0].Label + ": up: SSH refused, console refused"} {
		if !strings.Contains(how, want) {
			t.Errorf("no %q in %s", want, how)
		}
	}
	if strings.Contains(how, stops[1].Label+":") {
		t.Errorf("a stop the cell never reached is in the row: %s", how)
	}
	table := l98XBLineTable(o)
	if !strings.Contains(table, "2: `no x`: refused: % Invalid input") || !strings.Contains(table, "1: `") {
		t.Errorf("the evidence lacks the lines: %s", table)
	}
}

// A port49 user who gets in at the end typed a token: that is not "no password needed", it is a router that still asks port49.
func TestL98XBPort49UserGettingInIsNotNoPasswordNeeded(t *testing.T) {
	s := xbStep("at the end, port49d up, a port49 user with an unused token over SSH", "in", 15)
	s.Must = true
	p := l98XBProblems(l98Obs{Steps: []l98Step{s}}, nil)
	if len(p) != 1 || !strings.HasPrefix(p[0], "STILL ASKS PORT49: ") || strings.Contains(p[0], "NO PASSWORD NEEDED") {
		t.Errorf("%q", p)
	}
}

// A config that could not be read back is said so, and is not called a config that still names port49.
func TestL98XBNoLongerAsksSaysTheConfigWasNotRead(t *testing.T) {
	got := l98XBNoLongerAsks(false, false, "refused", 0, 0, true)
	if !strings.Contains(got, "could not be read back") || strings.Contains(got, "still names port49") {
		t.Errorf("%s", got)
	}
}

// The log line of a cell says what it did, and an A2b cell's back-out lines are counted.
func TestL98CellLogLineSaysWhatTheCellDid(t *testing.T) {
	o := l98Obs{ID: "A2b", BackOutLines: []l98Line{{N: 1, Verdict: "accepted"}, {N: 2, Verdict: "refused"}}, ReadBack: "all"}
	got := l98CellLogLine(o)
	if got != "cell A2b done: 2 lines typed, 1 refused, config read back: all" {
		t.Errorf("%s", got)
	}
	if got := l98CellLogLine(l98Obs{ID: "XB", Missing: "x"}); !strings.Contains(got, "stopped early: x") || strings.Contains(got, "state ok") {
		t.Errorf("%s", got)
	}
}

// A list written over several lines, or a `group port49` anywhere, is still the router naming port49.
func TestL98XBNamesPort49OnAnyLine(t *testing.T) {
	for _, raw := range []string{
		"aaa new-model\naaa authentication login default local\n aaa accounting exec default start-stop group port49\n",
		"line vty 0 4\n authorization exec default group port49 local\n",
		"tacacs server port49\n",
	} {
		if !l98XBNamesPort49(raw) {
			t.Errorf("not caught: %q", raw)
		}
	}
	if l98XBNamesPort49("aaa new-model\naaa authentication login default local\nline vty 0 4\n login authentication default\n") {
		t.Error("a clean config was flagged")
	}
}

// Findings on the end check come first and fail the test, and "In short" has each once.
func TestL98XBStillAsksPort49IsAFindingAndTheShortLineIsShort(t *testing.T) {
	still, unshown := l98XBEndFindings(true, false, "refused", 2, 0, false)
	if len(still) != 2 || len(unshown) != 1 {
		t.Fatalf("%q %q", still, unshown)
	}
	o := l98Obs{ID: "XB", Want: 28, XBRead: true, XBStill: still,
		Lines: []l98Line{{N: 1, Verdict: "accepted"}, {N: 2, Text: "no x", Verdict: "refused"}}}
	p := l98XBProblems(o, nil)
	if len(p) != 1 || !strings.HasPrefix(p[0], "STILL ASKS PORT49: ") {
		t.Fatalf("%q", p)
	}
	o.XBEnd = "The router still asks port49: the config still names port49 (a server, the group or a list); port49 recorded 2 decisions for the router."
	short := l98XBShort(o, "OBSERVED", "", nil)
	if strings.Contains(short, "The router still asks port49") {
		t.Errorf("the end verdict repeats the finding: %s", short)
	}
	if strings.Count(short, "STILL ASKS PORT49") != 1 || !strings.Contains(short, "1 of 28 lines were accepted; the router refused line 2 (`no x`).") || len(short) > 700 {
		t.Errorf("%d: %s", len(short), short)
	}
}

// A count is not made from a file that did not grow after the probe, nor from a capture with no connection from the router at all;
// a capture with earlier connections and no new ones counts, and is clean.
func TestL98XBCountIsAnErrorWhenItCouldNotWork(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	write := func(segs []l73FakeSeg) string {
		path := filepath.Join(t.TempDir(), "live.pcap")
		if err := os.WriteFile(path, l73FakePcap(40000, 49, segs), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	env := func(path string, grew bool) *l98Env {
		return &l98Env{l88Env: &l88Env{l: &lab{capAbs: path}}, flushCap: func() bool { return grew }}
	}
	withSYN := write([]l73FakeSeg{{true, tcpSYN, 1000, nil, at}})
	if _, err := env(withSYN, false).xbSYNCount(); err == nil || !strings.Contains(err.Error(), "did not grow") {
		t.Errorf("a file that did not grow: %v", err)
	}
	none := write([]l73FakeSeg{{false, tcpSYN | tcpACK, 5000, nil, at}})
	if _, err := env(none, true).xbSYNCount(); err == nil || !strings.Contains(err.Error(), "no connection from the router") {
		t.Errorf("a capture with no connection: %v", err)
	}
	// Earlier connections, none new between two counts: clean.
	v := env(withSYN, true)
	before, err1 := v.xbSYNCount()
	after, err2 := v.xbSYNCount()
	if err1 != nil || err2 != nil || before != 1 || after-before != 0 {
		t.Errorf("%d %d %v %v", before, after, err1, err2)
	}
	if got := l98XBNoLongerAsks(true, true, "refused", 0, after-before, err1 == nil && err2 == nil); !strings.HasPrefix(got, "The router no longer asks port49:") {
		t.Errorf("%s", got)
	}
	if got := l98XBNoLongerAsks(true, true, "refused", 0, 0, false); !strings.Contains(got, "could not be counted") {
		t.Errorf("%s", got)
	}
}
