//go:build lab

package lab

import (
	"os"
	"strings"
	"testing"
)

func xbRun(t *testing.T, sel string, refuse ...string) (*l98Env, *l98Obs, string) {
	t.Helper()
	v, r := fakeStopEnv(t, sel)
	r.refuseLines = refuse
	v.cellXB()
	o := v.cell("XB")
	if o == nil {
		t.Fatalf("no cell XB; facts: %s", strings.Join(v.n.facts, "\n"))
	}
	if o.Missing != "" {
		t.Fatalf("XB stopped: %s\nfacts:\n%s", o.Missing, strings.Join(v.n.facts, "\n"))
	}
	outcome, how, why := l98XBRow(*o, v.xbStops)
	if outcome != "OBSERVED" || why != "" {
		t.Fatalf("%s %s", outcome, why)
	}
	return v, o, how
}

// The IOS XE whole back-out played from start to end on a fake router, on both images: the file goes in, the first block is typed
// with the router out of the inventory (the fake refuses a break-glass session's configuration lines once the file is in, with the
// router in), the rest block by block, break-glass logs in again after each block in each state, and the finished row says no
// lockout, no password-less way in, and that the router no longer asks port49.
func TestL98FakePlaysTheIOSXEWholeBackOut(t *testing.T) {
	for _, sel := range []string{"iosxe", "iosxe1718"} {
		t.Run(sel, func(t *testing.T) {
			v, o, how := xbRun(t, sel)
			if bad := l98XBProblems(*o, v.xbStops); len(bad) > 0 {
				t.Errorf("findings on a router that behaves: %q", bad)
			}
			for _, want := range []string{
				"28 of 28 lines were accepted",
				"These blocks were typed with the router out of the inventory, in a new break-glass session, as an operator would (the router was put back for the checks): after command authorization is off",
				"At the end the config shows `aaa new-model`, the two `local` lists",
				"The router no longer asks port49:",
				"port49d up, a port49 user with an unused token over SSH, login: refused",
			} {
				if !strings.Contains(how, want) {
					t.Errorf("no %q in\n%s", want, how)
				}
			}
			for _, st := range v.xbStops {
				if !strings.Contains(how, st.Label+": up: SSH ") {
					t.Errorf("no result for the stop %q:\n%s", st.Label, how)
				}
			}
			// The console arrives at level 1 once the console block is off: `enable` was tried there.
			found := false
			for _, s := range o.Steps {
				if strings.Contains(s.Label, "after the console block is off, port49d up, console, break-glass, `enable` with the right secret") && s.Result == "in" && s.Level == 15 {
					found = true
				}
			}
			if !found {
				t.Errorf("no `enable` on the console at the stop after the console block:\n%s", how)
			}
			// Every line is in the evidence, numbered from 1.
			if len(o.Lines) != 28 || o.Lines[0].N != 1 || o.Lines[27].N != 28 {
				t.Errorf("%d lines in the evidence", len(o.Lines))
			}
		})
	}
}

// A line the router refuses does not end the cell: the paste goes on with the next line and the next block, the row names the
// line and the router's words, and the config read back says what is left.
func TestL98FakeXBGoesOnAfterARefusedLine(t *testing.T) {
	v, o, how := xbRun(t, "iosxe1718", "no privilege exec level 7 clear counters")
	for _, want := range []string{"27 of 28 lines were accepted", "line 5 (`no privilege exec level 7 clear counters`): % Invalid input detected at '^' marker.", "(the paste went on)", "At the end the config still shows: privilege exec level 7 clear counters"} {
		if !strings.Contains(how, want) {
			t.Errorf("no %q in\n%s", want, how)
		}
	}
	if len(o.Lines) != 28 || o.Lines[len(o.Lines)-1].Verdict != "accepted" {
		t.Errorf("the paste did not go on: %d lines, last %q", len(o.Lines), o.Lines[len(o.Lines)-1].Verdict)
	}
	if len(v.xbStops) != 8 {
		t.Errorf("%d stops", len(v.xbStops))
	}
}

// With the router in the inventory and the file in, port49 refuses the break-glass session's configuration lines: the fake plays
// that, so a cell that types the first block there ends with every line refused.
func TestL98FakeRefusesConfigLinesWithTheRouterInTheInventory(t *testing.T) {
	v, _ := fakeStopEnv(t, "iosxe1718")
	if !v.fresh(true) {
		t.Fatalf("no router: %s", v.halted)
	}
	c, err := v.open()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !v.emptyStart(c) || !v.config(c) {
		t.Fatal("router not ready")
	}
	file := v.base("file")
	v.paste(c, v.dLines, &file)
	if len(file.refused()) > 0 {
		t.Fatalf("the file itself was refused: %+v", file.refused())
	}
	lines, _, err := l98IOSXEBackOut(v.lines)
	if err != nil {
		t.Fatal(err)
	}
	if !v.config(c) {
		t.Fatal("no configuration mode")
	}
	blk := v.base("blk")
	v.paste(c, lines[:5], &blk)
	if len(blk.refused()) != 5 || !l98PortRefused(blk.Lines) {
		t.Errorf("%d of 5 lines refused with port49 records: %+v", len(blk.refused()), blk.Lines)
	}
}

// The worst thing the back-out could find: once the console block is off the console asks for nothing again. The fake plays it, and
// the cell must say NO PASSWORD NEEDED, first, naming the stop and that the console asked for nothing.
func TestL98FakeXBFindsTheConsoleOpeningByItselfAfterTheConsoleBlock(t *testing.T) {
	v, r := fakeStopEnv(t, "iosxe1718")
	r.openAfterConsoleBlock = true
	v.cellXB()
	o := v.cell("XB")
	if o == nil || o.Missing != "" {
		t.Fatalf("XB did not finish: %+v; facts: %s", o, strings.Join(v.n.facts, "\n"))
	}
	bad := l98XBProblems(*o, v.xbStops)
	if len(bad) == 0 || !strings.HasPrefix(bad[0], "NO PASSWORD NEEDED: ") {
		t.Fatalf("the console that opened by itself was not the first finding: %q", bad)
	}
	joined := strings.Join(bad, "\n")
	if !strings.Contains(joined, "after the console block is off") || !strings.Contains(joined, "console") {
		t.Errorf("the finding does not name the stop and the console: %s", joined)
	}
	_, how, _ := l98XBRow(*o, v.xbStops)
	if !strings.HasPrefix(how, "NO PASSWORD NEEDED") {
		t.Errorf("the row does not start with the finding: %s", how)
	}
	// Nothing before the console block is off was open: the finding is not spread over stops where the console asked.
	for _, b := range bad {
		if strings.Contains(b, "after command authorization is off") {
			t.Errorf("a stop before the console block is named: %s", b)
		}
	}
}

// TestL98BackOut has its own note, capture and kept folder and the stop pass no longer runs cell XB; here the whole test body
// (minus the lab) plays on the fake.
func TestL98FakeBackOutAloneWritesItsOwnNote(t *testing.T) {
	v, _ := fakeStopEnvBeforeTheNote(t, "iosxe")
	v.runBackOut()
	if len(v.n.facts) == 0 || !strings.HasPrefix(v.n.facts[0], "In short: cell XB, the whole IOS XE back-out, a proposal and not part of L98. 28 of 28 lines were accepted.") || len(v.n.facts[0]) > 700 {
		t.Fatalf("In short: %v", v.n.facts)
	}
	for _, id := range []string{"S", "O", "R1"} {
		if v.cell(id) != nil {
			t.Errorf("cell %s ran in the back-out test", id)
		}
	}
	if v.cell("XB") == nil {
		t.Error("no cell XB")
	}
	for _, f := range v.n.facts {
		if strings.Contains(f, "Cell S pastes the new order") {
			t.Errorf("the stop pass's cell text is in the back-out note: %.80s", f)
		}
	}
}

// The stop pass does not run XB any more.
func TestL98StopPassDoesNotRunCellXB(t *testing.T) {
	src, err := os.ReadFile("l98_stops_test.go")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(src), "func (v *l98Env) runStopPass()")
	j := strings.Index(string(src), "// l98ResumeCells")
	if i < 0 || j < i || strings.Contains(string(src)[i:j], "cellXB") {
		t.Error("runStopPass still runs cell XB")
	}
}

// A router that connects to port 49 only when someone logs in: nobody logs in during the 60 s wait, so only a count that ends after
// the logins sees it. The row must say the router still asks port49, as a finding, first.
func TestL98FakeXBSeesAConnectionThatOnlyComesAtALogin(t *testing.T) {
	v, r := fakeStopEnv(t, "iosxe1718")
	base := -1
	v.xbSYNs = func() (int, error) { // the first call is the end check's start: what rises after it is the wait and the logins
		r.mu.Lock()
		defer r.mu.Unlock()
		if base < 0 {
			base = r.sshOpens
		}
		return r.sshOpens - base, nil
	}
	v.cellXB()
	o := v.cell("XB")
	if o == nil || o.Missing != "" {
		t.Fatalf("XB did not finish: %+v", o)
	}
	p := l98XBProblems(*o, v.xbStops)
	if len(p) == 0 || !strings.HasPrefix(p[0], "STILL ASKS PORT49: ") || !strings.Contains(p[0], "tried to connect to port 49") {
		t.Errorf("%q", p)
	}
	if !strings.HasPrefix(o.XBEnd, "The router still asks port49:") {
		t.Errorf("%s", o.XBEnd)
	}
}

// Leftover accounting that names port49 is a finding, not a note at the end of the row.
func TestL98FakeXBLeftoverAccountingIsAFinding(t *testing.T) {
	v, r := fakeStopEnv(t, "iosxe1718")
	r.refuseLines = []string{"no aaa accounting exec default start-stop group port49"}
	v.cellXB()
	o := v.cell("XB")
	if o == nil || o.Missing != "" {
		t.Fatalf("XB did not finish: %+v", o)
	}
	p := l98XBProblems(*o, v.xbStops)
	if len(p) == 0 || !strings.HasPrefix(p[0], "STILL ASKS PORT49: ") || !strings.Contains(p[0], "still names port49") {
		t.Errorf("%q\n%v", p, o.XBLeft)
	}
}
