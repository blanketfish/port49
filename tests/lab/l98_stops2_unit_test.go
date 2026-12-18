package lab

import (
	"fmt"
	"strings"
	"testing"
)

// A paste that stops inside a block (stop 3 is inside `line con 0`) goes on only after the block's first line is typed
// again: the checks leave the session at the top of the configuration, where an indented line is invalid.
func TestL98BlockHead(t *testing.T) {
	d, err := l98OrderDFor(l98Rendered(t, "cisco_iosxe"))
	if err != nil {
		t.Fatal(err)
	}
	stops, err := l98DStopPoints(d)
	if err != nil {
		t.Fatal(err)
	}
	// Stop 3 (index 2) is after `login authentication CONSOLE`, inside `line con 0`.
	head, ok := l98BlockHead(d, stops[2].After)
	if !ok || head != "line con 0" {
		t.Errorf("the block to go on in after stop 3 is %q, %v", head, ok)
	}
	// A line that starts a block or a command needs no head.
	if head, ok := l98BlockHead(d, stops[0].After); ok {
		t.Errorf("after `aaa new-model` a head %q was asked for", head)
	}
	if _, ok := l98BlockHead(d, len(d)); ok {
		t.Error("after the last line a head was asked for")
	}
}

// The session is played at the level of configuration modes: after each stop's checks the session is at the top, and the
// next segment is the block's head (when the next line is indented) and then the lines. Every indented line must land in the
// block it belongs to, for each stopping plan and each file, in the new order and in the rejected one.
func TestL98ResumeSegmentsPlayInTheirBlocks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ref   string
		build func(t *testing.T, ref string) ([]string, []l98Stop)
	}{
		{"IOS XE, new order", "cisco_iosxe", func(t *testing.T, ref string) ([]string, []l98Stop) {
			d, _ := l98OrderDFor(l98Rendered(t, ref))
			s, err := l98DStopPoints(d)
			if err != nil {
				t.Fatal(err)
			}
			return d, s
		}},
		{"IOS XE, the rejected order", "cisco_iosxe", func(t *testing.T, ref string) ([]string, []l98Stop) {
			o, _ := l98OrderOldFor(l98Rendered(t, ref))
			s, err := l98OldStop(o)
			if err != nil {
				t.Fatal(err)
			}
			return o, []l98Stop{s}
		}},
		{"EOS, new order", "arista_eos", func(t *testing.T, ref string) ([]string, []l98Stop) {
			d, _ := l98OrderDFor(l98Rendered(t, ref))
			s, err := l98EOSStopPoints(d)
			if err != nil {
				t.Fatal(err)
			}
			return d, s
		}},
		{"EOS, the rejected order", "arista_eos", func(t *testing.T, ref string) ([]string, []l98Stop) {
			o, _ := l98OrderOldFor(l98Rendered(t, ref))
			s, err := l98OldStop(o)
			if err != nil {
				t.Fatal(err)
			}
			return o, []l98Stop{s}
		}},
	} {
		lines, stops := tc.build(t, tc.ref)
		segs := l98Segments(lines, stops)
		if err := l98PlayModes(segs); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		// Every line is typed once, in order, apart from the heads typed again.
		var flat []string
		for i, seg := range segs {
			if i > 0 {
				if head, ok := l98BlockHead(lines, stops[i-1].After); ok {
					if seg[0] != head {
						t.Errorf("%s: segment %d does not begin with the block's head %q: %q", tc.name, i, head, seg[0])
					}
					seg = seg[1:]
				}
			}
			flat = append(flat, seg...)
		}
		if strings.Join(flat, "\n") != strings.Join(lines[:stops[len(stops)-1].After], "\n") {
			t.Errorf("%s: the segments are not the lines in order", tc.name)
		}
	}
	// The played session catches an indented line typed at the top of the configuration.
	if err := l98PlayModes([][]string{{"aaa new-model", "line con 0", " login authentication CONSOLE"}, {" authorization exec CONSOLE"}}); err == nil {
		t.Error("an indented line at the top of the configuration was accepted")
	}
	if err := l98PlayModes([][]string{{"line con 0", " login authentication CONSOLE"}, {"line con 0", " authorization exec CONSOLE"}}); err != nil {
		t.Errorf("a block opened again was refused: %v", err)
	}
}

// The ERROR summary names the cell and counts only the stops where ERROR was tried.
func TestL98ErrorConsoleSummaryNamesTheCellAndTheStopsTried(t *testing.T) {
	in := func(stop string) l98Step {
		return l98Step{Label: "after " + stop + ", port49d answering ERROR, console, break-glass", Result: "in", Level: 15, Proved: true}
	}
	got := l98ErrorConsoleSummaryFor("S", []l98Step{in("the default login list"), in("the enable line")})
	if !strings.Contains(got, "in cell S") || !strings.Contains(got, "2 of the 2 stops where ERROR was tried") {
		t.Errorf("%q", got)
	}
}

// The grade: an accepted wrong secret or password is a FAIL whatever else went wrong, and a check whose state port49's records
// did not show is "not measured" in its row without voiding the cell.
func TestGradeL98ProbeMustFirstAndPerStepNotMeasured(t *testing.T) {
	bad := l98Step{Label: "after the enable line, port49d stopped, break-glass over SSH, `enable` with a wrong secret", Result: "in", Level: 15, Must: true}
	o := l98Obs{ID: "S", Steps: []l98Step{bad}, Missing: "paste_failed_before_x"}
	if c := gradeL98Probe(o, l96Cell{}); c.Outcome != "FAIL" {
		t.Errorf("an accepted wrong secret with the paste failed later: %+v", c)
	}
	// The same step, whose state was not shown, still fails: what the switch did is what it did.
	hidden := bad
	hidden.Result, hidden.Seen = "not measured", "in"
	if c := gradeL98Probe(l98Obs{ID: "S", Steps: []l98Step{hidden}}, l96Cell{}); c.Outcome != "FAIL" {
		t.Errorf("an accepted wrong secret whose state was not shown: %+v", c)
	}
	ok := l98Step{Label: "x, break-glass over SSH, login", Result: "in", Level: 15}
	nm := l98Step{Label: "y, break-glass over SSH, login", Result: "not measured", Seen: "refused", Need: "port49_error"}
	c := gradeL98Probe(l98Obs{ID: "S", Steps: []l98Step{ok, nm}}, l96Cell{})
	if c.Outcome != "OBSERVED" || !strings.Contains(c.How, "1 of them not measured") {
		t.Errorf("%+v", c)
	}
	// A cell that stopped says so, and a cell with no check at all is not measured.
	if c := gradeL98Probe(l98Obs{ID: "S", Steps: []l98Step{ok}, Missing: "paste_failed_before_x"}, l96Cell{}); c.Outcome != l96NotMeasured {
		t.Errorf("%+v", c)
	}
	if c := gradeL98Probe(l98Obs{ID: "S"}, l96Cell{}); c.Outcome != l96NotMeasured {
		t.Errorf("%+v", c)
	}
}

// "In short" says what no wrong password or secret did only when the cells that tried them were observed.
func TestL98StopsInShort(t *testing.T) {
	all := l98StopsInShortInput{S: "OBSERVED", O: "OBSERVED", ErrorConsole: "With port49d answering ERROR, break-glass on the console was in at level 15 in cell S at 4 of the 4 stops where ERROR was tried.", Resume: []string{"R1 (after the default login list): the whole file went in again as a port49 user over SSH."}}
	got := l98StopsInShort(all)
	if !strings.Contains(got, "no wrong console password") || !strings.Contains(got, "4 of the 4 stops") || !strings.Contains(got, "R1") {
		t.Errorf("%q", got)
	}
	notS := all
	notS.S = "NOT MEASURED"
	if got := l98StopsInShort(notS); strings.Contains(got, "no wrong console password") || !strings.Contains(got, "not shown") {
		t.Errorf("%q", got)
	}
	fail := all
	fail.O = "FAIL"
	if got := l98StopsInShort(fail); !strings.Contains(got, "gave a session or level 15") {
		t.Errorf("%q", got)
	}
	// A resume cell that was not measured is never said to have pasted the file again.
	nm := all
	nm.Resume = []string{"R2 (after the enable line): not measured (paste_failed)."}
	if got := l98StopsInShort(nm); strings.Contains(got, "pasted") || !strings.Contains(got, "R2") {
		t.Errorf("%q", got)
	}
}

// A check whose state was not shown is "not measured", never printed as in or refused; what the switch did is kept for the
// FAIL rule; a step that needs no state, or that was shown, or that could not be read, is left alone.
func TestL98MarkUnprovedStep(t *testing.T) {
	s := l98Step{Label: "x", Result: "refused", Need: "port49_error"}
	l98MarkUnprovedStep(&s)
	if s.Result != "not measured" || s.Seen != "refused" || !strings.Contains(s.Note, "store_unavailable") {
		t.Errorf("%+v", s)
	}
	if got := l98StepWords(s); strings.HasPrefix(got, "refused") || !strings.HasPrefix(got, "not measured") {
		t.Errorf("%q", got)
	}
	for _, keep := range []l98Step{
		{Result: "in", Need: "port49_up", Proved: true}, {Result: "in"}, {Result: "unknown", Need: "stopped"},
	} {
		k := keep
		l98MarkUnprovedStep(&k)
		if k != keep {
			t.Errorf("%+v became %+v", keep, k)
		}
	}
}

// A resume attempt says the level it arrived at, whether `enable` raised it, and what it read back.
func TestL98ResumeWordsSayArrivalAndReadBack(t *testing.T) {
	a := l98Attempt{Who: "break-glass over SSH", In: true, Arrived: 1, Level: 15, Raised: true, Lines: 12, ReadBack: "all", Typed: true}
	if !a.Finished() {
		t.Error("a whole file read back as all there is finished")
	}
	got := l98ResumeWords([]l98Attempt{a})
	for _, want := range []string{"arrived at level 1", "`enable` with the router's own secret raised it to 15", "the running config shows every line"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	for _, rb := range []string{"", "missing", "unread"} {
		b := a
		b.ReadBack = rb
		if b.Finished() {
			t.Errorf("a read back of %q finished", rb)
		}
	}
	if got := l98ResumeWords([]l98Attempt{{Who: "x", In: true, Arrived: 15, Level: 15, Lines: 12, ReadBack: "missing", Typed: true}}); !strings.Contains(got, "not every line is in the running config") {
		t.Errorf("%q", got)
	}
}

// The order of the tries: break-glass over SSH, then the port49 user ahead of the console in R2 and R4 (the file tells people
// to paste with a port49 login), the console first in R1 and R3; the router taken out of the inventory is always last.
func TestL98ResumeOrder(t *testing.T) {
	for n, want := range map[int][]string{
		1: {"break-glass over SSH", "break-glass on the console", "a port49 user over SSH", "break-glass over SSH with the router taken out of the inventory"},
		2: {"break-glass over SSH", "a port49 user over SSH", "break-glass on the console", "break-glass over SSH with the router taken out of the inventory"},
		3: {"break-glass over SSH", "break-glass on the console", "a port49 user over SSH", "break-glass over SSH with the router taken out of the inventory"},
		4: {"break-glass over SSH", "a port49 user over SSH", "break-glass on the console", "break-glass over SSH with the router taken out of the inventory"},
	} {
		if got := l98ResumeOrder(n); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("R%d: %v", n, got)
		}
	}
	_ = fmt.Sprint
}

// A resume cell is graded by its tries: a wrong secret accepted is a FAIL first, a cell that stopped or tried nothing is not
// measured, anything else is observed and says what the tries did.
func TestL98GradeResume(t *testing.T) {
	fin := l98Attempt{Who: "a port49 user over SSH", In: true, Arrived: 15, Level: 15, Lines: 12, ReadBack: "all", Typed: true}
	o := l98Obs{ID: "R1", Resume: []l98Attempt{{Who: "break-glass over SSH", Why: "refused at login"}, fin}, ResumeStop: "after the enable line"}
	if c := l98GradeResume(o); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "a port49 user over SSH: in at level 15; the whole file went in") {
		t.Errorf("%+v", c)
	}
	o.Missing = "paste_failed_before_x"
	if c := l98GradeResume(o); c.Outcome != l96NotMeasured || c.Why != "paste_failed_before_x" {
		t.Errorf("%+v", c)
	}
	o.Steps = []l98Step{{Label: "x, console, wrong password", Result: "in", Level: 15, Must: true}}
	if c := l98GradeResume(o); c.Outcome != "FAIL" {
		t.Errorf("%+v", c)
	}
	if c := l98GradeResume(l98Obs{ID: "R1"}); c.Outcome != l96NotMeasured {
		t.Errorf("%+v", c)
	}
}

// After a whole file went in again, what an operator needs: with port49d up, who gets in and at what level; with it stopped,
// whether break-glass gets in over SSH. A check whose state was not shown is said so, not given a result.
func TestL98AfterWords(t *testing.T) {
	steps := []l98Step{
		{Label: "after the enable line, port49d up, port49 user over SSH, login", Result: "in", Level: 15, Proved: true},
		{Label: "after the enable line, port49d up, break-glass over SSH, login", Result: "refused", Proved: true},
		{Label: "after the enable line, port49d up, console, break-glass", Result: "in", Level: 15, Proved: true},
		{Label: "after the enable line, port49d stopped, break-glass over SSH, login", Result: "in", Level: 15, Proved: true},
	}
	got := l98AfterWords(steps)
	for _, want := range []string{"with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console in at level 15", "with port49d stopped: break-glass over SSH in at level 15"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	steps[1] = l98Step{Label: steps[1].Label, Result: "not measured", Seen: "refused"}
	if got := l98AfterWords(steps); !strings.Contains(got, "break-glass over SSH not measured") || strings.Contains(got, "break-glass over SSH refused") {
		t.Errorf("%q", got)
	}
	if got := l98AfterWords(nil); got != "" {
		t.Errorf("%q", got)
	}
}
