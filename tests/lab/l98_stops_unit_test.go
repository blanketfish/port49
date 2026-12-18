package lab

import (
	"slices"
	"strings"
	"testing"
)

// The old position of the enable line, for the one comparison cell: before the default login and exec lists, as order D
// had it. The same lines as the new order, only that block moved.
func TestL98OldOrderPutsTheEnableLineBeforeTheDefaultLists(t *testing.T) {
	for _, ref := range []string{"cisco_iosxe", "arista_eos"} {
		lines := l98Rendered(t, ref)
		nw, err := l98OrderDFor(lines)
		if err != nil {
			t.Fatal(err)
		}
		old, err := l98OrderOldFor(lines)
		if err != nil {
			t.Fatal(err)
		}
		if len(old) != len(nw) {
			t.Fatalf("%s: %d lines in the old order, %d in the new", ref, len(old), len(nw))
		}
		at := func(ls []string, p string) int {
			for i, ln := range ls {
				if strings.HasPrefix(ln, p) {
					return i
				}
			}
			return -1
		}
		if !(at(old, "aaa authentication enable default") < at(old, "aaa authentication login default")) {
			t.Errorf("%s: the old order has the enable line after the default login list", ref)
		}
		if !(at(nw, "aaa authentication enable default") > at(nw, "aaa authorization exec default")) {
			t.Errorf("%s: the new order has the enable line before the default exec list", ref)
		}
		a, b := slices.Clone(old), slices.Clone(nw)
		slices.Sort(a)
		slices.Sort(b)
		if !slices.Equal(a, b) {
			t.Errorf("%s: the two orders are not the same lines", ref)
		}
		stop, err := l98OldStop(old)
		if err != nil || !strings.HasPrefix(old[stop.After-1], "aaa authentication enable default") || !strings.Contains(stop.Label, "old") {
			t.Errorf("%s: %+v %v", ref, stop, err)
		}
	}
	if _, err := l98OldStop([]string{"aaa new-model"}); err == nil {
		t.Error("a file with no enable line was accepted")
	}
}

// The four stops of the short EOS pass, in the new order: after the default login list, after the default exec list, after
// the enable line, and with the last line (`commands all`, the one that turns command authorization on) still pending.
func TestL98EOSStopPoints(t *testing.T) {
	d, err := l98OrderDFor(l98Rendered(t, "arista_eos"))
	if err != nil {
		t.Fatal(err)
	}
	stops, err := l98EOSStopPoints(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(stops) != 4 {
		t.Fatalf("%d stops: %+v", len(stops), stops)
	}
	for i, want := range []string{"aaa authentication login default", "aaa authorization exec default", "aaa authentication enable default"} {
		if got := d[stops[i].After-1]; !strings.HasPrefix(got, want) {
			t.Errorf("stop %d is after %q, want a line starting %q", i, got, want)
		}
	}
	if stops[3].After != len(d)-1 || !strings.HasPrefix(d[len(d)-1], "aaa authorization commands all default") {
		t.Errorf("the last stop is after line %d of %d, and the last line is %q", stops[3].After, len(d), d[len(d)-1])
	}
	for i := 1; i < len(stops); i++ {
		if stops[i].After <= stops[i-1].After {
			t.Errorf("stops are not in order: %+v", stops)
		}
	}
	for _, s := range stops {
		if strings.Contains(s.Label, "stop ") || strings.Contains(s.Label, "L9") {
			t.Errorf("a label with a number the note does not explain: %q", s.Label)
		}
	}
	if _, err := l98EOSStopPoints([]string{"aaa new-model"}); err == nil {
		t.Error("a file with none of the lines was accepted")
	}
}

// Before the default login list is in, no port49d state matters to a login: only up and stopped are tried. From the list on,
// port49d answering ERROR is tried too.
func TestL98StatesFor(t *testing.T) {
	for i, want := range [][]string{{"up", "stopped"}, {"up", "stopped"}, {"up", "stopped"}, {"up", "stopped"}, {"up", "stopped", "error"}, {"up", "stopped", "error"}, {"up", "stopped", "error"}, {"up", "stopped", "error"}} {
		if got := l98StatesFor(i); !slices.Equal(got, want) {
			t.Errorf("stop %d: %v", i, got)
		}
	}
}

// The question that matters most under ERROR: is break-glass on the console in at level 15 at every stop? The summary counts
// it, naming each stop where it was not, and says so when nothing was measured.
func TestL98ErrorConsoleSummary(t *testing.T) {
	in := func(stop string) l98Step {
		return l98Step{Label: "after " + stop + ", port49d answering ERROR, console, break-glass", Result: "in", Level: 15, Need: "port49_error", Proved: true}
	}
	if got := l98ErrorConsoleSummary([]l98Step{in("the default login list"), in("the default exec list")}); !strings.Contains(got, "2 of 2 stops") || !strings.Contains(got, "level 15") {
		t.Errorf("%q", got)
	}
	steps := []l98Step{in("the default login list"), {Label: "after the enable line, port49d answering ERROR, console, break-glass", Result: "in", Level: 1, Proved: true}, {Label: "after the default exec list, port49d answering ERROR, console, break-glass", Result: "refused", Proved: true}}
	got := l98ErrorConsoleSummary(steps)
	if !strings.Contains(got, "1 of 3 stops") || !strings.Contains(got, "after the enable line (in at level 1)") || !strings.Contains(got, "after the default exec list (refused)") {
		t.Errorf("%q", got)
	}
	// An unproved step is not counted as a stop where it was in.
	steps = []l98Step{{Label: "after x, port49d answering ERROR, console, break-glass", Result: "in", Level: 15}}
	if got := l98ErrorConsoleSummary(steps); !strings.Contains(got, "0 of 1 stops") || !strings.Contains(got, "not shown") {
		t.Errorf("%q", got)
	}
	// Other steps and other states are not counted.
	other := []l98Step{{Label: "after x, port49d up, console, break-glass", Result: "in", Level: 15, Proved: true}, {Label: "after x, port49d answering ERROR, console, wrong password", Result: "refused", Proved: true}}
	if got := l98ErrorConsoleSummary(other); !strings.Contains(got, "not tried") {
		t.Errorf("%q", got)
	}
}

// The resume attempts, in the words an operator needs: who logged in, whether the whole file went in again, and the first
// line the router or port49 refused.
func TestL98ResumeWords(t *testing.T) {
	ok := l98Attempt{Who: "break-glass over SSH", In: true, Level: 15, Lines: 12}
	if !ok.Finished() {
		t.Error("a whole file pasted with no refusal is finished")
	}
	for _, bad := range []l98Attempt{
		{Who: "x"}, {Who: "x", In: true, Level: 1, Why: "enable refused"},
		{Who: "x", In: true, Level: 15, Lines: 12, Refused: 1}, {Who: "x", In: true, Level: 15, Lines: 12, NoAnswer: 1}, {Who: "x", In: true, Level: 15},
	} {
		if bad.Finished() {
			t.Errorf("%+v finished", bad)
		}
	}
	got := l98ResumeWords([]l98Attempt{
		{Who: "break-glass over SSH", Why: "refused at login"},
		{Who: "break-glass on the console", In: true, Level: 15, Lines: 40, Refused: 2, First: "aaa authorization commands 15 default group port49 local"},
		{Who: "a port49 user over SSH", In: true, Level: 15, Lines: 40},
	})
	for _, want := range []string{"break-glass over SSH: not in (refused at login)", "break-glass on the console: in at level 15, 2 of 40 lines refused, the first `aaa authorization commands 15 default group port49 local`", "a port49 user over SSH: in at level 15, the whole file went in (40 lines)"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	if got := l98ResumeWords(nil); !strings.Contains(got, "no attempt") {
		t.Errorf("%q", got)
	}
}
