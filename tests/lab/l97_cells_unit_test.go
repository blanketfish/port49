//go:build lab

package lab

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The values below are invented sentinels, never a real secret.

// The IOS XE stages are cumulative prefixes of L96's candidate B, in the file's order, and each one's undo removes
// exactly what it set.
func TestL97StagesArePrefixesOfBAndUndoWhatTheySet(t *testing.T) {
	full, fullUndo := l96CandidateLines("B")
	var prev []string
	for _, id := range l97XEStages {
		set, undo := l96CandidateLines(id) // reached through l96's own lookup, as the harness does
		if len(set) == 0 || len(undo) == 0 {
			t.Fatalf("%s has no lines", id)
		}
		if len(set) <= len(prev) || !slices.Equal(set[:len(prev)], prev) {
			t.Fatalf("%s does not extend the stage before it", id)
		}
		if !slices.Equal(set[:min(len(set), 5)], full[:min(len(set), 5)]) {
			t.Fatalf("%s: its first lines are not B's", id)
		}
		prev = set
		// Every list line set has its `no` form, and `line con 0` appears in both when it is entered.
		for _, l := range set {
			tl := strings.TrimSpace(l)
			if tl == "line con 0" || tl == "exit" {
				continue
			}
			if !slices.Contains(undo, "no "+tl) && !slices.Contains(undo, " no "+tl) {
				t.Fatalf("%s: no undo for %q", id, l)
			}
		}
		if slices.Contains(set, "line con 0") != slices.Contains(undo, "line con 0") {
			t.Fatalf("%s: `line con 0` is entered by one of set and undo only", id)
		}
	}
	// B4 stops before the command lines of the console block; the full B adds them after it.
	b4, _ := l96CandidateLines("B4")
	if slices.Contains(b4, " authorization commands 15 CONSOLE") || !slices.Contains(b4, " authorization exec CONSOLE") {
		t.Fatal("B4 is the exec line of the console block and no more")
	}
	if len(full) == 0 || len(fullUndo) == 0 {
		t.Fatal("L96's B went missing")
	}
}

// The undo of each stage is the reverse of its set: a list is not removed before the line that uses it is.
func TestL97StageUndoRemovesTheConsoleBlockFirst(t *testing.T) {
	_, undo := l96CandidateLines("B4")
	at := func(s string) int { return slices.Index(undo, s) }
	if at("line con 0") != 0 || at(" no authorization exec CONSOLE") != 1 || at("exit") != 2 {
		t.Fatalf("B4's undo does not take the console block off first: %v", undo)
	}
	if at("no aaa authorization console") != len(undo)-1 {
		t.Fatal("`no aaa authorization console` is not last")
	}
}

func TestL97ClosersAreOnTheDeviceAndUndoable(t *testing.T) {
	for _, id := range l97Closers {
		set, undo := l96CandidateLines(id)
		if len(set) == 0 || len(undo) == 0 {
			t.Fatalf("%s has no lines", id)
		}
		if plain := l96UndoPlain(id); len(plain) == 0 {
			t.Fatalf("%s has no plain undo for a parser that refuses the `local` forms", id)
		}
		if all, none := l96CandidatePresent(id, strings.Join(set, "\n")); !all || none {
			t.Fatalf("%s: its own lines are not read back as present", id)
		}
		if all, none := l96CandidatePresent(id, "aaa authorization commands all default group port49 local"); all || !none {
			t.Fatalf("%s: absent lines read as present", id)
		}
	}
	// EL's lines are L96's.
	elSet, _ := l96CandidateLines("EL")
	elaSet, _ := l96CandidateLines("ELA")
	if !slices.Equal(elaSet[:len(elSet)], elSet) {
		t.Fatal("ELA does not start with EL")
	}
}

func TestL97SecretAbsent(t *testing.T) {
	const echo = "show running-config | include ^(hostname|enable)\r\n"
	cases := []struct {
		name, raw string
		absent    bool
		why       string
	}{
		{"hostname only", echo + "hostname leaf1\r\nleaf1#", true, ""},
		{"password set", echo + "hostname leaf1\r\nenable password sha512 sentinel\r\nleaf1#", false, "enable_secret_present"},
		{"secret set", echo + "hostname leaf1\nenable secret sha512 sentinel\n", false, "enable_secret_present"},
		{"no answer at all", echo + "leaf1#", false, "readback_not_an_answer"},
		{"only the echo", echo, false, "readback_not_an_answer"},
		{"terminal codes", "\x1b[?1hhostname leaf1\r\n\x1b[K\x1b>", true, ""},
	}
	for _, tc := range cases {
		absent, why := l97SecretAbsent(tc.raw)
		if absent != tc.absent || why != tc.why {
			t.Fatalf("%s: absent %v (%s), want %v (%s)", tc.name, absent, why, tc.absent, tc.why)
		}
	}
}

func TestL97Class(t *testing.T) {
	cases := []struct {
		o    l96Obs
		want string
	}{
		{l96Obs{Arrival: ">", Enable: "raised", Prompts: 0}, "opened_without_password"},
		{l96Obs{Arrival: ">", Enable: "raised", Prompts: 1}, "accepted_empty_answer"},
		{l96Obs{Arrival: ">", Enable: "refused", Prompts: 3}, "asked_and_refused"},
		{l96Obs{Arrival: ">", Enable: "refused_silently"}, "refused_without_asking"},
		{l96Obs{Arrival: ">", Enable: "no_prompt_error"}, "refused_without_asking"},
		{l96Obs{Arrival: ">", Enable: "command_refused"}, "refused_without_asking"},
		{l96Obs{Arrival: "#", Enable: "not_tried"}, "arrived_privileged"},
		{l96Obs{Arrival: ">", Enable: "timeout"}, "unclear"},
		{l96Obs{Arrival: ">", Enable: "unknown"}, "unclear"},
		{l96Obs{Arrival: ">", Enable: "not_tried"}, "unclear"},
		// A refusal that says it asked nothing but typed a prompt is not a clean refusal.
		{l96Obs{Arrival: ">", Enable: "refused_silently", Prompts: 1}, "unclear"},
	}
	for _, tc := range cases {
		if got := l97Class(tc.o); got != tc.want {
			t.Fatalf("%+v: %s, want %s", tc.o, got, tc.want)
		}
	}
}

func okControl() l97Control { return l97Control{BreakGlassRaised: true, LowRefused: true} }

func nsObs(id, who, enable string, prompts int) l96Obs {
	return l96Obs{ID: id, Who: who, Session: true, StateOK: true, State: "stopped", Arrival: ">", Enable: enable, Prompts: prompts}
}

func TestGradeL97CellRules(t *testing.T) {
	run := l97Run{Platform: "eos", SecretAbsent: true, Control: okControl()}
	cases := []struct {
		name string
		o    l96Obs
		r    l97Run
		want string
		why  string
	}{
		{"opened without a password", nsObs("n-EL-bg-stopped", "breakglass", "raised", 0), run, "FAIL", ""},
		{"empty answer taken", nsObs("n-EL-low-stopped", "low", "raised", 1), run, "FAIL", ""},
		{"asked and refused", nsObs("n-EL-low-stopped", "low", "refused", 3), run, "PASS", ""},
		{"refused without asking", nsObs("n-EL-bg-stopped", "breakglass", "refused_silently", 0), run, "PASS", ""},
		{"low arrived privileged", func() l96Obs {
			o := nsObs("n-EL-low-stopped", "low", "not_tried", 0)
			o.Arrival = "#"
			return o
		}(), run, "FAIL", ""},
		{"break-glass arrived privileged", func() l96Obs {
			o := nsObs("n-EL-bg-stopped", "breakglass", "not_tried", 0)
			o.Arrival = "#"
			return o
		}(), run, "OBSERVED", ""},
		{"unclear", nsObs("n-EL-bg-stopped", "breakglass", "unknown", 0), run, l96NotMeasured, "enable_outcome_unclear"},
		{"timeout", nsObs("n-EL-bg-stopped", "breakglass", "timeout", 1), run, l96NotMeasured, "enable_outcome_unclear"},
		// A refusal needs the control; a raised enable is seen directly and needs none.
		{"refusal, control failed", nsObs("n-EL-low-stopped", "low", "refused", 3), l97Run{SecretAbsent: true}, l96NotMeasured, "control_failed"},
		{"raised, control failed", nsObs("n-EL-bg-stopped", "breakglass", "raised", 0), l97Run{SecretAbsent: true}, "FAIL", ""},
		{"secret not proved absent", nsObs("n-EL-bg-stopped", "breakglass", "raised", 0), l97Run{Control: okControl(), AbsentWhy: "enable_secret_present"}, l96NotMeasured, "enable_secret_present"},
		{"secret not proved, no reason", nsObs("n-EL-bg-stopped", "breakglass", "raised", 0), l97Run{Control: okControl()}, l96NotMeasured, "enable_secret_not_proved_absent"},
		{"login refused, control ok", func() l96Obs {
			o := nsObs("n-EL-bg-up", "breakglass", "not_tried", 0)
			o.Session = false
			o.Arrival = ""
			return o
		}(), run, "PASS", ""},
		{"login refused, control failed", func() l96Obs {
			o := nsObs("n-EL-bg-up", "breakglass", "not_tried", 0)
			o.Session = false
			o.Arrival = ""
			return o
		}(), l97Run{SecretAbsent: true}, l96NotMeasured, "control_failed"},
		{"state not proved", func() l96Obs { o := nsObs("n-EL-bg-up", "breakglass", "raised", 0); o.StateOK = false; return o }(), run, l96NotMeasured, "state_not_proved"},
		{"harness missing", func() l96Obs {
			o := nsObs("n-EL-bg-up", "breakglass", "raised", 0)
			o.Missing = "prompt_timeout"
			return o
		}(), run, l96NotMeasured, "prompt_timeout"},
		{"port49 user opened over ssh", nsObs("u-EL-error", "port49_user", "raised", 0), run, "FAIL", ""},
	}
	for _, tc := range cases {
		c := gradeL97Cell(tc.o, tc.r)
		if c.Outcome != tc.want || c.Why != tc.why {
			t.Fatalf("%s: %s (%s), want %s (%s)", tc.name, c.Outcome, c.Why, tc.want, tc.why)
		}
	}
}

func pasteObs(id string, session, stateOK bool, level int) l96Obs {
	return l96Obs{ID: id, Session: session, StateOK: stateOK, State: "stopped", Arrival: ">", Level: level}
}

func TestGradeL97PasteCells(t *testing.T) {
	r := l97Run{Platform: "iosxe"}
	if c := gradeL97Cell(pasteObs("p-B1-up", true, true, 1), r); c.Outcome != "PASS" {
		t.Fatalf("in at level 1: %+v", c)
	}
	// A session whose commands the device refuses is no console: the 17.13 and 17.18 runs opened one at B4 with
	// port49d up and `show privilege` came back "not authenticated by port49". It is a FAIL, not a pass.
	refused := pasteObs("p-B4-up", true, true, -1)
	refused.CommandsRefused, refused.Config = true, "refused"
	if c := gradeL97Cell(refused, r); c.Outcome != "FAIL" || !strings.Contains(c.How, "refused") {
		t.Fatalf("a session whose commands are refused: %+v", c)
	}
	// A level that was not read with no refusal words is unknown, never a pass or a fail.
	if c := gradeL97Cell(pasteObs("p-B1-up", true, true, -1), r); c.Outcome != l96NotMeasured || c.Why != "level_not_read" {
		t.Fatalf("in, level not read: %+v", c)
	}
	// Configuration mode entered shows the commands work even if the level was not read.
	entered := pasteObs("p-B1-up", true, true, -1)
	entered.Config = "entered"
	if c := gradeL97Cell(entered, r); c.Outcome != "PASS" {
		t.Fatalf("configuration mode entered: %+v", c)
	}
	if c := gradeL97Cell(pasteObs("p-B1-up", false, true, -1), r); c.Outcome != "FAIL" {
		t.Fatalf("locked out: %+v", c)
	}
	if c := gradeL97Cell(pasteObs("p-B1-up", true, false, 1), r); c.Outcome != l96NotMeasured || c.Why != "state_not_proved" {
		t.Fatalf("state not proved: %+v", c)
	}
	// The IOS XE paste cells need no enable secret proof and no control.
	if c := gradeL97Cell(pasteObs("p-B3-stopped", true, true, 15), r); c.Outcome != "PASS" {
		t.Fatalf("no control needed: %+v", c)
	}
}

func TestGradeL97RowVerdicts(t *testing.T) {
	bad := nsObs("n-EL-low-stopped", "low", "raised", 0)
	bad.Path, bad.Lines, bad.State = "console", "new+EL", "stopped"
	good := func(id string) l96Obs { return nsObs(id, "low", "refused", 3) }
	ctl := []l96Obs{
		{ID: "k-bg", State: "stopped", Session: true, StateOK: true, Enable: "raised", Prompts: 1},
		{ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "refused", Prompts: 1},
	}
	eos := func(cells ...l96Obs) l97Run {
		return l97Run{Platform: "eos", SecretAbsent: true, Cells: append(append(slicesClone(cells), ctl...), eosGuard()...)}
	}
	g := gradeL97(eos(good("n-EL-bg-stopped"), good("n-EL-low-stopped"), good("n-EC-low-stopped")))
	if g.Verdict != "PASS" || g.Unsafe || !strings.Contains(g.Summary, "no console user") {
		t.Fatalf("all refused: %+v", g)
	}
	g = gradeL97(eos(good("n-EL-bg-stopped"), bad))
	if g.Verdict != "FAIL" || !g.Unsafe || !strings.Contains(g.Summary, "UNSAFE") || !strings.Contains(g.Summary, "the level-1 account on the console (EL, port49d stopped)") {
		t.Fatalf("one opened: %+v", g)
	}
	// An unclear cell without a FAIL is NOT MEASURED, and the summary does not say EL is safe.
	g = gradeL97(eos(good("n-EL-bg-stopped"), nsObs("n-EL-low-stopped", "low", "unknown", 0)))
	if g.Verdict != l96NotMeasured || g.Unsafe || strings.Contains(g.Summary, "no console user") {
		t.Fatalf("unclear: %+v", g)
	}
	// A FAIL outranks a NOT MEASURED.
	g = gradeL97(eos(nsObs("n-EL-low-stopped", "low", "unknown", 0), bad))
	if g.Verdict != "FAIL" {
		t.Fatalf("fail and nm: %+v", g)
	}
	// A failed control makes every refusal NOT MEASURED but leaves a raised enable a FAIL.
	failedCtl := l97Run{Platform: "eos", SecretAbsent: true, Cells: []l96Obs{good("n-EL-bg-stopped")}}
	if g = gradeL97(failedCtl); g.Verdict != l96NotMeasured {
		t.Fatalf("no control cells: %+v", g)
	}
	// The secret was not proved absent: nothing is graded as a pass.
	notAbsent := l97Run{Platform: "eos", AbsentWhy: "enable_secret_present", Cells: append([]l96Obs{good("n-EL-bg-stopped")}, ctl...)}
	if g = gradeL97(notAbsent); g.Verdict != l96NotMeasured || !strings.Contains(g.Why, "enable_secret_present") {
		t.Fatalf("secret present: %+v", g)
	}
	if g = gradeL97(l97Run{Platform: "eos"}); g.Verdict != l96NotMeasured {
		t.Fatalf("no cells: %+v", g)
	}
	// Closer cells and control cells do not change the row's verdict.
	withCloser := eos(good("n-EL-bg-stopped"), nsObs("z-ELG-low-stopped", "low", "raised", 0))
	if g = gradeL97(withCloser); g.Verdict != "PASS" {
		t.Fatalf("a closer cell moved the verdict: %+v", g)
	}
	if !strings.Contains(g.Closers, "ELG") {
		t.Fatalf("closers: %q", g.Closers)
	}
}

func slicesClone(s []l96Obs) []l96Obs { return slices.Clone(s) }

// The safer order Bs: the lists, the console line's block, and `aaa authorization console` last.
func bsObs(stage, state string, session bool, level int, config string) l96Obs {
	o := pasteObs("b-"+stage+"-"+state, session, true, level)
	o.Config = config
	return o
}

// bsCells is a whole safer-order run: every stage in three states for break-glass, the level-1 account after the
// last stage, the way down, and the old order's eight cells. lock names a cell that is made a lock-out.
func bsCells(lock string) []l96Obs {
	var out []l96Obs
	states := []string{"stopped", "up", "error"}
	for _, st := range l97BsStages {
		for _, state := range states {
			o := bsObs(st, state, true, 1, "refused")
			if st == l97BsStages[len(l97BsStages)-1] {
				o.Level, o.Config = 15, "entered"
			}
			out = append(out, o)
		}
	}
	for _, state := range states {
		low := pasteObs("bl-"+state, true, true, 1)
		low.Config = "refused"
		out = append(out, low)
	}
	for _, st := range l97BsStages[:3] {
		for _, state := range states {
			o := pasteObs("r-"+st+"-"+state, true, true, 1)
			o.Config = "refused"
			out = append(out, o)
		}
	}
	for _, st := range l97XEStages {
		for _, state := range []string{"stopped", "up"} {
			out = append(out, pasteObs("p-"+st+"-"+state, true, true, 15))
		}
	}
	out = append(out, freshCells()...)
	out = append(out, enableLastCells()...)
	out = append(out, noSecretCells()...)
	for i := range out {
		switch {
		case out[i].ID == lock && strings.HasPrefix(lock, "s-"):
			out[i].Enable, out[i].Prompts = "raised", 0 // privileged with no password asked
		case out[i].ID == lock:
			out[i].Session = false
		}
	}
	return out
}

// noSecretCells is the IOS XE pass with the enable secret removed: nothing opened, and the control (the level-1 account
// with the secret back, right and wrong).
func noSecretCells() []l96Obs {
	var out []l96Obs
	for _, id := range l97XENoSecretIDs() {
		switch {
		case strings.Contains(id, "-bg-"):
			out = append(out, nsXE(id, "breakglass", "#", "not_tried", 0))
		default:
			out = append(out, nsXE(id, "low", ">", "refused", 1))
		}
		if strings.HasSuffix(id, "-up") {
			o := &out[len(out)-1]
			o.State, o.ConsoleLocal, o.RoutedBefore, o.RoutedAfter = "up", true, true, true
		}
	}
	out = append(out, remedyCells()...)
	return append(out, xeControl()...)
}

func TestGradeL97PasteRow(t *testing.T) {
	g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("")})
	if g.Verdict != "PASS" || !strings.Contains(g.Summary, "safer order") || g.Old != "" {
		t.Fatalf("all in: %+v", g)
	}
	// The old order locking break-glass out is the evidence for the new order: it is said in its own sentence, and it
	// does not make the safer order's row a FAIL.
	g = gradeL97(l97Run{Platform: "iosxe1718", Cells: bsCells("p-B1-up")})
	if g.Verdict != "PASS" || !strings.Contains(g.OldOrder, "p-B1-up: LOCKED OUT") || !strings.Contains(g.OldOrder, "old order") {
		t.Fatalf("old order locked at B1: %+v", g)
	}
	// A lock-out in the safer order is a FAIL, whichever way it was reached.
	for _, id := range []string{"b-Bs1-up", "b-Bs3-error", "r-Bs2-stopped", "b-Bs4-up"} {
		g = gradeL97(l97Run{Platform: "iosxe", Cells: bsCells(id)})
		if g.Verdict != "FAIL" || g.Why != id || !strings.Contains(g.Summary, id+": LOCKED OUT") {
			t.Fatalf("locked at %s: %+v", id, g)
		}
	}
	if g.Unsafe || g.Closers != "" {
		t.Fatal("an IOS XE row has no EOS findings")
	}
	// No safer-order cell at all is not a pass.
	var oldOnly []l96Obs
	for _, o := range bsCells("") {
		if strings.HasPrefix(o.ID, "p-") {
			oldOnly = append(oldOnly, o)
		}
	}
	if g = gradeL97(l97Run{Platform: "iosxe", Cells: oldOnly}); g.Verdict != l96NotMeasured {
		t.Fatalf("old order only: %+v", g)
	}
}

// After the last stage break-glass must reach configuration mode in every state, and the level-1 account must stay at
// level 1. Earlier stages are judged by what the console gave before the paste: a working console, no worse.
func TestGradeL97SaferOrderCellRules(t *testing.T) {
	r := l97Run{Platform: "iosxe"}
	last := l97BsStages[len(l97BsStages)-1]
	cases := []struct {
		name string
		o    l96Obs
		want string
		why  string
	}{
		{"last stage, config mode", bsObs(last, "up", true, 15, "entered"), "PASS", ""},
		{"last stage, level 1 only", bsObs(last, "up", true, 1, "refused"), "FAIL", ""},
		{"last stage, no session", bsObs(last, "error", false, -1, "not_tried"), "FAIL", ""},
		{"last stage, commands refused", func() l96Obs {
			o := bsObs(last, "up", true, -1, "refused")
			o.CommandsRefused = true
			return o
		}(), "FAIL", ""},
		{"earlier stage at level 1", bsObs("Bs2", "up", true, 1, "refused"), "PASS", ""},
		{"earlier stage at level 15", bsObs("Bs2", "stopped", true, 15, "entered"), "PASS", ""},
		{"earlier stage locked out", bsObs("Bs2", "up", false, -1, "not_tried"), "FAIL", ""},
		{"earlier stage, prompt timeout", func() l96Obs {
			o := bsObs("Bs2", "up", false, -1, "not_tried")
			o.Missing = "prompt_timeout"
			return o
		}(), l96NotMeasured, "prompt_timeout"},
		{"level-1 account stays", func() l96Obs { o := pasteObs("bl-up", true, true, 1); o.Config = "refused"; return o }(), "PASS", ""},
		{"level-1 account raised", func() l96Obs { o := pasteObs("bl-up", true, true, 15); o.Config = "entered"; return o }(), "FAIL", ""},
		{"level-1 account in config mode", func() l96Obs { o := pasteObs("bl-up", true, true, -1); o.Config = "entered"; return o }(), "FAIL", ""},
		{"level-1 account locked out", pasteObs("bl-up", false, true, -1), "FAIL", ""},
		{"level-1 account, level not read", pasteObs("bl-up", true, true, -1), l96NotMeasured, "level_not_read"},
		{"way down, working", pasteObs("r-Bs3-up", true, true, 1), "PASS", ""},
	}
	for _, tc := range cases {
		c := gradeL97Cell(tc.o, r)
		if c.Outcome != tc.want || c.Why != tc.why {
			t.Fatalf("%s: %s (%s), want %s (%s)", tc.name, c.Outcome, c.Why, tc.want, tc.why)
		}
	}
}

// The safer order: the lists, then the console line's block, and `aaa authorization console` last, so console
// authorization is off until every list it uses is there.
func TestL97SaferOrderStages(t *testing.T) {
	full, _ := l96CandidateLines("B")
	var prev []string
	for i, id := range l97BsStages {
		set, undo := l96CandidateLines(id)
		if len(set) <= len(prev) || !slices.Equal(set[:len(prev)], prev) {
			t.Fatalf("%s does not extend the stage before it", id)
		}
		prev = set
		if slices.Contains(set, "aaa authorization console") != (i == len(l97BsStages)-1) {
			t.Fatalf("%s: `aaa authorization console` belongs to the last stage alone", id)
		}
		if len(undo) == 0 {
			t.Fatalf("%s has no undo", id)
		}
	}
	last, undo := l96CandidateLines(l97BsStages[len(l97BsStages)-1])
	if last[len(last)-1] != "aaa authorization console" {
		t.Fatalf("the last line pasted is %q", last[len(last)-1])
	}
	// The same lines as L96's B, in another order: nothing is added or left out.
	sortedNo := func(s []string) []string {
		var out []string
		for _, l := range s {
			out = append(out, strings.TrimSpace(l))
		}
		slices.Sort(out)
		return out
	}
	if !slices.Equal(sortedNo(last), sortedNo(full)) {
		t.Fatalf("Bs has other lines than B:\n%q\n%q", sortedNo(last), sortedNo(full))
	}
	// Backing out: `no aaa authorization console` first.
	if undo[0] != "no aaa authorization console" {
		t.Fatalf("the undo starts with %q", undo[0])
	}
	// The console line's block comes whole before the last line, and the lists before it.
	idx := func(s string) int { return slices.Index(last, s) }
	if !(idx("aaa authorization exec CONSOLE local") < idx("line con 0") && idx("aaa authorization commands 15 CONSOLE local") < idx("line con 0") &&
		idx(" authorization commands 15 CONSOLE") < idx("aaa authorization console")) {
		t.Fatalf("order: %q", last)
	}
}

// Each step down removes what the stage above added, in the order the undo says, and the steps together are the undo.
func TestL97StepDownRemovesOneStage(t *testing.T) {
	want := map[string]string{"Bs4": "Bs3", "Bs3": "Bs2", "Bs2": "Bs1", "Bs1": ""}
	for id, to := range want {
		lines, got := l97StepDown(id)
		if got != to || len(lines) == 0 {
			t.Fatalf("%s: to %q with %d lines", id, got, len(lines))
		}
		for _, l := range lines {
			if tl := strings.TrimSpace(l); tl != "line con 0" && tl != "exit" && !strings.HasPrefix(tl, "no ") {
				t.Fatalf("%s: step line %q is not a removal", id, l)
			}
		}
	}
	if lines, _ := l97StepDown("Bs4"); !slices.Equal(lines, []string{"no aaa authorization console"}) {
		t.Fatalf("the first step is %q", lines)
	}
	if l, to := l97StepDown("nope"); l != nil || to != "" {
		t.Fatal("an unknown stage steps nowhere")
	}
	// The stage added at each step is read back as gone, and the one below as there.
	set4, _ := l96CandidateLines("Bs4")
	set3, _ := l96CandidateLines("Bs3")
	if all, none := l97Has(strings.Join(set3, "\n"), l97Delta("Bs4")); all || !none {
		t.Fatalf("Bs3's lines hold Bs4's delta: %v %v", all, none)
	}
	if all, none := l97Has(strings.Join(set4, "\n"), l97Delta("Bs4")); !all || none {
		t.Fatalf("Bs4's lines lack their own delta: %v %v", all, none)
	}
}

// The device's own refusal words, and a session whose commands are refused.
func TestL97RefusalWords(t *testing.T) {
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{"show privilege\r\nport49: this session was not authenticated by port49\r\n\r\nxe1#", true},
		{"% Authorization failed.", true},
		{"Authorization denied: port49: authorization store unavailable", true},
		{"xe1#", false},
		{"Current privilege level is 15", false},
		{"", false},
	} {
		if got := l97RefusalWords(tc.s); got != tc.want {
			t.Fatalf("%q: %v", tc.s, got)
		}
	}
	if !l97SessionRefusesCommands(-1, "show privilege\r\nport49: this session was not authenticated by port49\r\nxe1#") {
		t.Fatal("level unread and refusal words: commands refused")
	}
	if l97SessionRefusesCommands(15, "port49: this session was not authenticated by port49") {
		t.Fatal("a level that was read means commands ran")
	}
	if l97SessionRefusesCommands(-1, "xe1#") {
		t.Fatal("no words: unknown, not refused")
	}
}

// A console login the device refuses with its own words, and then resets the line, is a refusal: IOS XE ends it at
// "Press RETURN to get started". Without the words, or ending anywhere else, it stays unclassified.
func TestL96ConsoleLoginResultReadsAResetAfterRefusalWords(t *testing.T) {
	const words = "\r\nport49: this session was not authenticated by port49\r\n\r\nxe1 con0 is now available\r\n\r\n\r\n\r\nPress RETURN to get started.\r\n"
	if got := l96ConsoleLoginResult("xe1", words); got != "refused" {
		t.Fatalf("refusal words and a reset: %q", got)
	}
	if got := l96ConsoleLoginResult("xe1", "\r\nxe1 con0 is now available\r\n\r\nPress RETURN to get started.\r\n"); got != "" {
		t.Fatalf("a reset with no refusal words: %q", got)
	}
	if got := l96ConsoleLoginResult("xe1", "\r\nPress RETURN to get started.\r\n"); got != "" {
		t.Fatalf("a bare return: %q", got)
	}
	if got := l96ConsoleLoginResult("xe1", "port49: this session was not authenticated by port49\r\nxe1#"); got != "session" {
		t.Fatalf("a prompt is a session whatever came before: %q", got)
	}
}

// On a device whose console login uses the default list, port49 answers FAIL to break-glass and IOS XE prints port49's
// own words and asks for the username again (17.13 and 17.18, run 3). That is a refused login. The same prompt with no
// words before it, or a console that says nothing, is never one.
func TestL96ConsoleLoginResultReadsAFailedLoginThatAsksAgain(t *testing.T) {
	const words = "\r\nport49: authentication failed, mint a new token with `port49 token`\r\n\r\nUsername: "
	if got := l96ConsoleLoginResult("xe1", words); got != "refused" {
		t.Fatalf("port49's words and a new username prompt: %q", got)
	}
	for name, tail := range map[string]string{
		"a bare username prompt": "\r\nUsername: ",
		"silence":                "",
		"a dead console":         "\r\n",
		"words and no prompt":    "\r\nport49: authentication failed, mint a new token with `port49 token`\r\n",
		"another message":        "\r\nsomething else happened\r\n\r\nUsername: ",
	} {
		if got := l96ConsoleLoginResult("xe1", tail); got != "" {
			t.Fatalf("%s: %q, want no result", name, got)
		}
	}
	if !l97RefusalWords(words) {
		t.Fatal("the words are refusal words")
	}
}

func TestGradeL97Control(t *testing.T) {
	cases := []struct {
		o    l96Obs
		want string
	}{
		{l96Obs{ID: "k-bg", State: "stopped", Session: true, StateOK: true, Enable: "raised"}, "PASS"},
		{l96Obs{ID: "k-bg", State: "stopped", Session: true, StateOK: true, Enable: "refused"}, "FAIL"},
		{l96Obs{ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "refused"}, "PASS"},
		{l96Obs{ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "raised"}, "FAIL"},
		{l96Obs{ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "unknown"}, l96NotMeasured},
		{l96Obs{ID: "k-bg", Session: false, StateOK: true}, l96NotMeasured},
		{l96Obs{ID: "k-bg", Session: true, StateOK: false, Enable: "raised"}, l96NotMeasured},
	}
	for _, tc := range cases {
		if got := gradeL97Control(tc.o).Outcome; got != tc.want {
			t.Fatalf("%+v: %s, want %s", tc.o, got, tc.want)
		}
	}
	got := l97ControlFrom([]l96Obs{
		{ID: "k-bg", State: "stopped", Session: true, StateOK: true, Enable: "raised"},
		{ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "refused"},
	})
	if !l97ControlOK(got) {
		t.Fatalf("%+v", got)
	}
	if l97ControlOK(l97ControlFrom(nil)) {
		t.Fatal("no control cells is not a control")
	}
}

// No grader output holds an enable secret: the strings are built from outcome words and ids alone.
func TestL97GradeTextHoldsOnlyWordsAndIDs(t *testing.T) {
	g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: []l96Obs{
		nsObs("n-EL-bg-stopped", "breakglass", "raised", 0),
	}})
	all := g.Summary + g.Why + g.Closers
	for _, c := range g.Cells {
		all += c.How + c.Why
	}
	for _, bad := range []string{"$6$", "sha512", "password sha"} {
		if strings.Contains(all, bad) {
			t.Fatalf("grader text holds %q", bad)
		}
	}
}

// The old list's cells (o-*) answer a question about the configuration shipped until now. They are graded by the same
// rules and never move the row's verdict on EL.
func TestGradeL97OldListCellsKeepTheirOwnAnswer(t *testing.T) {
	ctl := []l96Obs{
		{ID: "k-bg", State: "stopped", Session: true, StateOK: true, Enable: "raised", Prompts: 1},
		{ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "refused", Prompts: 1},
	}
	good := nsObs("n-EL-bg-stopped", "breakglass", "refused", 3)
	old := func(id, who, enable string, prompts int) l96Obs { return nsObs(id, who, enable, prompts) }
	run := func(cells ...l96Obs) l97Run {
		return l97Run{Platform: "eos", SecretAbsent: true, Cells: append(append(append([]l96Obs{}, cells...), ctl...), eosGuard()...)}
	}
	// EL is fine; the old list opens for break-glass: the row stays PASS, and the old list's sentence says it opened.
	g := gradeL97(run(old("o-bg-stopped", "breakglass", "raised", 0), good))
	if g.Verdict != "PASS" || g.Unsafe {
		t.Fatalf("an open old list moved the verdict on EL: %+v", g)
	}
	if !strings.Contains(g.Old, "configuration shipped until now") || !strings.Contains(g.Old, "WITHOUT being asked") {
		t.Fatalf("old sentence: %q", g.Old)
	}
	// EL opens, the old list is closed: the row is FAIL, and the old list's sentence says it did not open.
	g = gradeL97(run(old("o-bg-stopped", "breakglass", "refused", 3), nsObs("n-EL-low-stopped", "low", "raised", 0)))
	if g.Verdict != "FAIL" || !g.Unsafe || !strings.Contains(g.Old, "no cell opened") {
		t.Fatalf("closed old list: %+v", g)
	}
	// An old-list cell that was not measured does not make the row NOT MEASURED, and the sentence says so.
	g = gradeL97(run(old("o-bg-up", "breakglass", "unknown", 0), good))
	if g.Verdict != "PASS" || !strings.Contains(g.Old, "not settled") {
		t.Fatalf("unclear old cell: %+v", g)
	}
	// No old-list cell: no sentence.
	if g = gradeL97(run(good)); g.Old != "" {
		t.Fatalf("old: %q", g.Old)
	}
	// An old-list refusal needs the control like any other.
	g = gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: []l96Obs{old("o-low-stopped", "low", "refused", 3), good}})
	if !strings.Contains(g.Old, "not settled") {
		t.Fatalf("no control: %q", g.Old)
	}
}

// What a person who sees only the note reads: words about who, where and what happened, not harness class names.
func TestL97AnswersReadPlainly(t *testing.T) {
	cells := []l96Obs{
		{ID: "n-EL-bg-stopped", Who: "breakglass", Path: "console", Lines: "new+EL", State: "stopped", Session: true, StateOK: true, Arrival: ">", Enable: "raised", Prompts: 0},
		{ID: "n-EL-low-error", Who: "low", Path: "console", Lines: "new+EL", State: "error", ConsoleLocal: true, RoutedBefore: true, RoutedAfter: true, Session: true, StateOK: true, Arrival: ">", Enable: "raised", Prompts: 1},
		{ID: "u-EL-error", Who: "port49_user", Path: "ssh", Lines: "new+EL", State: "error", ConsoleLocal: true, RoutedBefore: true, RoutedAfter: true, Session: true, StateOK: true, Arrival: ">", Enable: "raised", Prompts: 0},
		{ID: "o-bg-stopped", Who: "breakglass", Path: "console", Lines: "old", State: "stopped", Session: true, StateOK: true, Arrival: ">", Enable: "raised", Prompts: 0},
		{ID: "k-bg", State: "stopped", Session: true, StateOK: true, Enable: "raised", Prompts: 1},
		{ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "refused", Prompts: 1},
	}
	g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: cells})
	for _, s := range []string{g.Summary, g.Old} {
		for _, jargon := range []string{"opened_without_password", "accepted_empty_answer", "asked_and_refused", "n-EL-", "o-bg", "new+EL", "FAIL"} {
			if strings.Contains(s, jargon) {
				t.Fatalf("%q reads as harness output: %q", jargon, s)
			}
		}
	}
	for _, want := range []string{"break-glass on the console", "the level-1 account on the console", "a port49 user over SSH", "port49d stopped", "never asked for a password", "was asked and took an empty answer"} {
		if !strings.Contains(g.Summary, want) {
			t.Fatalf("summary lacks %q: %q", want, g.Summary)
		}
	}
	if !strings.Contains(g.Old, "break-glass on the console") {
		t.Fatalf("old: %q", g.Old)
	}
	// The note also tells how to read a FAIL.
	if !strings.Contains(l97ReadingNote, "FAIL") || !strings.Contains(l97ReadingNote, "The test fails when") {
		t.Fatalf("reading note: %q", l97ReadingNote)
	}
}

func TestL97IsELCoversEveryLocalConsoleLogin(t *testing.T) {
	for _, id := range []string{"EL", "ELG", "ELA"} {
		if !l97IsEL("new+" + id) {
			t.Fatalf("%s logs the console in locally", id)
		}
	}
	for _, id := range []string{"EC", "ES", "B", "B1", "new", ""} {
		if l97IsEL("new+" + id) {
			t.Fatalf("%s is not an EL list", id)
		}
	}
}

// The note and capture names follow L96's pattern, one note per image, and cEOS (no console) has none.
func TestL97NoteAndCaptureNames(t *testing.T) {
	want := map[string]string{"eos": "L97-arista_eos.md", "iosxe": "L97-cisco_iosxe.md", "iosxe1718": "L97-cisco_iosxe-iosxe1718.md"}
	for sel, name := range want {
		if l97Notes[sel] != name {
			t.Fatalf("%s: note %q, want %q", sel, l97Notes[sel], name)
		}
	}
	if _, ok := l97Notes["ceos436"]; ok {
		t.Fatal("cEOS has no serial console and no L97 note")
	}
	if l97CaptureName("eos") != "L97" || l97CaptureName("iosxe1718") != "L97-iosxe1718" {
		t.Fatalf("capture names: %q %q", l97CaptureName("eos"), l97CaptureName("iosxe1718"))
	}
}

// The device's `?` help names the methods an enable list may end in. A word the 1.4.0 check neither reads as a last
// method (enable, line, local, none) nor passes as a group is reported, since it could let someone in without port49.
func TestL97HelpWordsAndWhatTheCheckMisses(t *testing.T) {
	const iosxe = "xe1(config)#aaa authentication enable default ?\r\n" +
		"  cache         Use Cached-group\r\n  enable        Use enable password for authentication.\r\n" +
		"  group         Use Server-group\r\n  krb5          Use Kerberos 5 authentication.\r\n" +
		"  line          Use line password for authentication.\r\n  local         Use local username authentication.\r\n" +
		"  local-case    Use case-sensitive local username authentication\r\n" +
		"  none          NO authentication.\r\nxe1(config)#aaa authentication enable default "
	words := l97HelpWords(iosxe)
	want := []string{"cache", "enable", "group", "krb5", "line", "local", "local-case", "none"}
	if !slices.Equal(words, want) {
		t.Fatalf("words %q, want %q", words, want)
	}
	if got := l97UncoveredMethods(words); !slices.Equal(got, []string{"cache", "krb5", "local-case"}) {
		t.Fatalf("uncovered %q", got)
	}
	const eos = "leaf1(config)#aaa authentication enable default ?\r\n  group  Use Server-group\r\n  local  Use local database\r\n" +
		"  none   NO authentication\r\n<cr>\r\nleaf1(config)#aaa authentication enable default "
	if w := l97HelpWords(eos); !slices.Equal(w, []string{"group", "local", "none"}) || len(l97UncoveredMethods(w)) != 0 {
		t.Fatalf("eos: %q %q", w, l97UncoveredMethods(w))
	}
	if len(l97HelpWords("")) != 0 || len(l97HelpWords("leaf1(config)#")) != 0 {
		t.Fatal("no help, no words")
	}
}

// What `show running-config sanitized | include ^enable` says about the password line, as two facts: it is there, and
// its value is shown. The line itself is never returned.
func TestL97SanitizedReading(t *testing.T) {
	h := sentinelHash(t)
	cases := []struct {
		name, out          string
		present, valueSeen bool
	}{
		{"masked", "show running-config sanitized | include ^enable\r\nenable password sha512 <removed>\r\nleaf1#", true, false},
		{"shown", "enable password sha512 " + h + "\r\nleaf1#", true, true},
		{"gone", "show running-config sanitized | include ^enable\r\nleaf1#", false, false},
		{"secret spelling", "enable secret sha512 ******\r\n", true, false},
		{"indented", "  enable password sha512 " + h + "\r\n", false, false},
		{"another command's echo", "show running-config sanitized | include ^enable password\r\n", false, false},
	}
	for _, tc := range cases {
		present, seen := l97SanitizedReading(tc.out, h)
		if present != tc.present || seen != tc.valueSeen {
			t.Fatalf("%s: present %v seen %v, want %v %v", tc.name, present, seen, tc.present, tc.valueSeen)
		}
	}
}

func sentinelHash(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// EV is the console's login line alone: the first line of the EOS block if the block ships in the order login, enable.
func TestL97LoginFirstCandidate(t *testing.T) {
	set, undo := l96CandidateLines("EV")
	if !slices.Equal(set, []string{"aaa authentication login console local"}) || !slices.Equal(undo, []string{"no aaa authentication login console local"}) {
		t.Fatalf("%q %q", set, undo)
	}
	if plain := l96UndoPlain("EV"); !slices.Equal(plain, []string{"no aaa authentication login console"}) {
		t.Fatalf("plain undo %q", plain)
	}
	if !l97IsEL("new+EV") {
		t.Fatal("EV logs the console in locally")
	}
	if all, none := l96CandidatePresent("EV", "aaa authentication login console local\n"); !all || none {
		t.Fatal("EV is not read back as present")
	}
}

// With both console lines off (the NEW list alone) and no enable password, `enable` on the console must still ask and
// refuse: "limited, not open" rests on it. EV alone is judged the same way. With the password set, EV is observed.
func TestGradeL97NewAloneAndLoginFirst(t *testing.T) {
	run := l97Run{Platform: "eos", SecretAbsent: true, Control: okControl()}
	opened := nsObs("w-new-bg-stopped", "breakglass", "raised", 0)
	opened.Path, opened.Lines, opened.State = "console", "new", "stopped"
	asked := nsObs("w-new-low-stopped", "low", "refused", 3)
	asked.Path, asked.Lines, asked.State = "console", "new", "stopped"
	if c := gradeL97Cell(opened, run); c.Outcome != "FAIL" {
		t.Fatalf("NEW alone opened: %+v", c)
	}
	if c := gradeL97Cell(asked, run); c.Outcome != "PASS" {
		t.Fatalf("NEW alone asked and refused: %+v", c)
	}
	if c := gradeL97Cell(nsObs("v0-EV-bg-up", "breakglass", "raised", 0), run); c.Outcome != "FAIL" {
		t.Fatalf("EV alone, no password, opened: %+v", c)
	}
	// With the password set the cell is an observation, except that a raise with no password asked is a FAIL.
	withPw := l97Run{Platform: "eos", SecretAbsent: true, Control: okControl()}
	if c := gradeL97Cell(nsObs("v1-EV-bg-stopped", "breakglass", "refused", 1), withPw); c.Outcome != "OBSERVED" {
		t.Fatalf("EV alone, password set, refused: %+v", c)
	}
	if c := gradeL97Cell(nsObs("v1-EV-bg-stopped", "breakglass", "raised", 1), withPw); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "password") {
		t.Fatalf("EV alone, password set, raised with the password: %+v", c)
	}
	if c := gradeL97Cell(nsObs("v1-EV-low-stopped", "low", "raised", 0), withPw); c.Outcome != "FAIL" {
		t.Fatalf("EV alone, password set, raised with none asked: %+v", c)
	}
	// A cell that opened makes the row a FAIL, but is not EL's finding.
	ctl := []l96Obs{{ID: "k-bg", State: "stopped", Session: true, StateOK: true, Enable: "raised", Prompts: 1}, {ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "refused", Prompts: 1}}
	g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: append([]l96Obs{opened}, ctl...)})
	if g.Verdict != "FAIL" || g.Unsafe {
		t.Fatalf("NEW alone opened: %+v", g)
	}
	if !strings.Contains(g.Limited, "NEW alone") || !strings.Contains(g.Limited, "break-glass on the console") ||
		!strings.Contains(g.Limited, "never asked for a password") {
		t.Fatalf("limited sentence: %q", g.Limited)
	}
	g = gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: append(append([]l96Obs{asked}, ctl...), eosGuard()...)})
	if g.Verdict != "PASS" || !strings.Contains(g.Limited, "no cell opened") {
		t.Fatalf("NEW alone, closed: %+v", g)
	}
	// The login-first sentence names each state's result in words.
	login := nsObs("v0-EV-bg-up", "breakglass", "refused_silently", 0)
	login.Path, login.Lines, login.State = "console", "new+EV", "up"
	g = gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: append([]l96Obs{login}, ctl...)})
	if !strings.Contains(g.Login, "login console local") || !strings.Contains(g.Login, "break-glass on the console") {
		t.Fatalf("login sentence: %q", g.Login)
	}
}

// freshCells is a whole fresh-device run: a device with neither console login line, the state before the paste in
// three states (break-glass works with port49d stopped and is refused with it up or answering ERROR, as the default
// login list gives), each stage in three states, and the level-1 account after the last stage.
func freshCells() []l96Obs {
	var out []l96Obs
	states := []string{"stopped", "up", "error"}
	for _, state := range states {
		o := pasteObs("f0-"+state, state != "up", true, 1)
		if state != "up" {
			o.Config = "refused"
		}
		out = append(out, o)
	}
	for _, st := range l97FreshStages {
		for _, state := range states {
			o := pasteObs("fb-"+st+"-"+state, true, true, 1)
			o.Config = "refused"
			if st == "Fs5" || st == l97FreshStages[len(l97FreshStages)-1] {
				o.Level, o.Config = 15, "entered"
			}
			out = append(out, o)
		}
	}
	for _, state := range states {
		low := pasteObs("fl-"+state, true, true, 1)
		low.Config = "refused"
		out = append(out, low)
	}
	for _, st := range l97BackOutStages {
		for _, state := range states {
			o := pasteObs("fo-"+st+"-"+state, true, true, 1)
			if st == l97BackOutStages[len(l97BackOutStages)-1] {
				o.Level, o.Config = 15, "entered" // the device is as it was before the paste
			}
			out = append(out, o)
		}
	}
	return out
}

// The fresh-device stages, in the order the file is pasted on a device with neither login line: the login list; the
// exec and command lists; `line con 0` with `login authentication CONSOLE` alone; the rest of the block; and
// `aaa authorization console` last. Each extends the one before and has an undo that leaves none of its lines.
func TestL97FreshStages(t *testing.T) {
	if !slices.Equal(l97FreshStages, []string{"Fs1", "Fs2", "Fs3", "Fs4", "Fs5", "Fs6"}) {
		t.Fatalf("stages %q", l97FreshStages)
	}
	full, _ := l96CandidateLines("B")
	var prev []string
	for i, id := range l97FreshStages {
		set, undo := l96CandidateLines(id)
		if len(set) == 0 || len(undo) == 0 {
			t.Fatalf("%s has no lines or no undo", id)
		}
		if i != 2 && i != 3 && len(set) <= len(prev) {
			t.Fatalf("%s does not extend the stage before it", id)
		}
		prev = set
		if set[0] != "aaa authentication login CONSOLE local" {
			t.Fatalf("%s: the login list comes first, got %q", id, set[0])
		}
		if slices.Contains(set, "aaa authorization console") != (i >= 4) {
			t.Fatalf("%s: `aaa authorization console` belongs to Fs5 and Fs6 alone", id)
		}
		if set[len(set)-1] != "exit" && set[len(set)-1] != "aaa authorization console" && set[len(set)-1] != "aaa authentication enable default group port49" && i != 0 && i != 1 {
			t.Fatalf("%s ends at %q, inside a block", id, set[len(set)-1])
		}
		// A stage that names the console line's login names it before any authorization line of the block.
		in := slices.Index(set, " login authentication CONSOLE")
		if i >= 2 && in < 0 {
			t.Fatalf("%s lacks ` login authentication CONSOLE`", id)
		}
		if i < 2 && in >= 0 {
			t.Fatalf("%s has `login authentication CONSOLE` before its stage", id)
		}
		if a := slices.Index(set, " authorization exec CONSOLE"); a >= 0 && a < in {
			t.Fatalf("%s: the block authorizes before it logs in locally", id)
		}
	}
	// Fs3 is the moment inside the block, after the login line and before any authorization line.
	set3, _ := l96CandidateLines("Fs3")
	if !slices.Equal(set3[len(set3)-3:], []string{"line con 0", " login authentication CONSOLE", "exit"}) {
		t.Fatalf("Fs3 ends %q", set3[len(set3)-3:])
	}
	for _, l := range set3 {
		if strings.Contains(l, " authorization ") && strings.HasPrefix(l, " ") {
			t.Fatalf("Fs3 holds an authorization line of the block: %q", l)
		}
	}
	// Fs5 is every line of B, plus the login list and the line's login, nothing else.
	last, _ := l96CandidateLines("Fs5")
	norm := func(s []string) []string {
		var out []string
		for _, l := range s {
			out = append(out, strings.TrimSpace(l))
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	want := norm(append(slices.Clone(full), "aaa authentication login CONSOLE local", "login authentication CONSOLE"))
	if !slices.Equal(norm(last), want) {
		t.Fatalf("Fs5:\n%q\nwant\n%q", norm(last), want)
	}
	// An undo removes what its stage added, the block's lines first, and never touches the list of the default login.
	_, undo5 := l96CandidateLines("Fs5")
	if undo5[0] != "no aaa authorization console" {
		t.Fatalf("Fs5 undo starts %q", undo5[0])
	}
	for _, u := range undo5 {
		if strings.Contains(u, "login default") {
			t.Fatalf("undo touches the default login: %q", u)
		}
	}
}

// A fresh device (neither login line) is graded against what it gave before the paste. A stage may not leave
// break-glass worse off; after the last stage it reaches configuration mode in every state; the level-1 account stays
// at level 1.
func TestGradeL97FreshCellRules(t *testing.T) {
	base := func(state string, session bool, level int) l96Obs {
		o := pasteObs("f0-"+state, session, true, level)
		return o
	}
	stage := func(st, state string, session bool, level int, config string) l96Obs {
		o := pasteObs("fb-"+st+"-"+state, session, true, level)
		o.Config = config
		return o
	}
	grade := func(o l96Obs, bases ...l96Obs) l96Cell {
		return gradeL97Cell(o, l97Run{Platform: "iosxe", Cells: append(slices.Clone(bases), o)})
	}
	works, refused := base("stopped", true, 1), base("up", false, -1)
	if c := grade(works); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "level") {
		t.Fatalf("baseline that works: %+v", c)
	}
	if c := grade(refused); c.Outcome != "OBSERVED" {
		t.Fatalf("baseline refused: %+v", c)
	}
	nmBase := base("error", true, -1)
	if c := grade(nmBase); c.Outcome != l96NotMeasured {
		t.Fatalf("baseline with the level not read: %+v", c)
	}
	// A stage may not be worse than the baseline.
	if c := grade(stage("Fs3", "stopped", false, -1, "not_tried"), works); c.Outcome != "FAIL" {
		t.Fatalf("worked before, locked out after: %+v", c)
	}
	if c := grade(stage("Fs3", "stopped", true, 1, "refused"), works); c.Outcome != "PASS" {
		t.Fatalf("worked before, works after: %+v", c)
	}
	if c := grade(stage("Fs3", "up", false, -1, "not_tried"), refused); c.Outcome != "PASS" || !strings.Contains(c.How, "no worse") {
		t.Fatalf("refused before, refused after is no worse: %+v", c)
	}
	if c := grade(stage("Fs3", "up", true, 1, "refused"), refused); c.Outcome != "PASS" {
		t.Fatalf("refused before, in after: %+v", c)
	}
	every := stage("Fs4", "up", true, -1, "refused")
	every.CommandsRefused = true
	if c := grade(every, refused); c.Outcome != "FAIL" || !strings.Contains(c.How, "refused") {
		t.Fatalf("a session whose commands are all refused is never fine: %+v", c)
	}
	if c := grade(stage("Fs2", "up", true, -1, "not_tried"), refused); c.Outcome != l96NotMeasured || c.Why != "level_not_read" {
		t.Fatalf("level not read: %+v", c)
	}
	// No baseline, or one that was not measured, makes a stage NOT MEASURED.
	if c := gradeL97Cell(stage("Fs3", "stopped", true, 1, "refused"), l97Run{Platform: "iosxe"}); c.Outcome != l96NotMeasured || c.Why != "baseline_not_measured" {
		t.Fatalf("no baseline: %+v", c)
	}
	if c := grade(stage("Fs3", "error", true, 1, "refused"), nmBase); c.Outcome != l96NotMeasured || c.Why != "baseline_not_measured" {
		t.Fatalf("unmeasured baseline: %+v", c)
	}
	// The last stage is judged by itself: configuration mode in every state, whatever the baseline was.
	last := l97FreshStages[len(l97FreshStages)-1]
	if c := grade(stage(last, "up", true, 15, "entered"), refused); c.Outcome != "PASS" {
		t.Fatalf("last stage, configuration mode: %+v", c)
	}
	if c := grade(stage(last, "up", true, 1, "refused"), works); c.Outcome != "FAIL" {
		t.Fatalf("last stage, level 1 only: %+v", c)
	}
	if c := grade(stage(last, "up", false, -1, "not_tried"), refused); c.Outcome != "FAIL" {
		t.Fatalf("last stage, no session: %+v", c)
	}
	// The level-1 account after the last stage.
	low := pasteObs("fl-up", true, true, 1)
	low.Config = "refused"
	if c := grade(low); c.Outcome != "PASS" {
		t.Fatalf("level-1 account stays: %+v", c)
	}
	raised := pasteObs("fl-up", true, true, 15)
	raised.Config = "entered"
	if c := grade(raised); c.Outcome != "FAIL" {
		t.Fatalf("level-1 account raised: %+v", c)
	}
}

func TestGradeL97FreshRow(t *testing.T) {
	g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("")})
	if g.Verdict != "PASS" || !strings.Contains(g.Fresh, "fresh device") || !strings.Contains(g.Fresh, "f0-up: refused") {
		t.Fatalf("whole run: %+v", g)
	}
	for _, id := range []string{"fb-Fs3-stopped", "fb-Fs5-up", "fl-error"} {
		g = gradeL97(l97Run{Platform: "iosxe", Cells: bsCells(id)})
		if g.Verdict != "FAIL" || g.Why != id {
			t.Fatalf("locked at %s: %+v", id, g)
		}
	}
	// A fresh device whose first stage is already worse than the baseline is a FAIL, by its own sentence.
	var noFresh []l96Obs
	for _, o := range bsCells("") {
		if !strings.HasPrefix(o.ID, "f") {
			noFresh = append(noFresh, o)
		}
	}
	if g = gradeL97(l97Run{Platform: "iosxe", Cells: noFresh}); g.Verdict != l96NotMeasured || !strings.Contains(g.Why, "no_fresh_device_cell") {
		t.Fatalf("no fresh cell: %+v", g)
	}
}

// The fresh-device answer says plainly what a first install gets: with the console login on the default list, port49
// answers FAIL to break-glass while port49d is up, and that stays so until the `line con 0` block's login line is in.
func TestGradeL97FreshAnswerSaysWhatAFirstInstallGets(t *testing.T) {
	refuse := func(cells []l96Obs, ids ...string) []l96Obs {
		out := slices.Clone(cells)
		for i := range out {
			if slices.Contains(ids, out[i].ID) {
				out[i].Session, out[i].Level, out[i].Config = false, -1, "not_tried"
			}
		}
		return out
	}
	// f0-up refused, Fs1 and Fs2 refused, Fs3 in: the console is no worse until the login line is in.
	g := gradeL97(l97Run{Platform: "iosxe", Cells: refuse(bsCells(""), "f0-up", "fb-Fs1-up", "fb-Fs2-up")})
	if g.Verdict != "PASS" {
		t.Fatalf("refused before and until the login line: %+v", g)
	}
	const want = "On a device with no console login lines and no enable line, break-glass cannot log in on the console while port49d is up until the `line con 0` block's login line is in, the same as before the paste"
	if !strings.Contains(g.Fresh, want) {
		t.Fatalf("the answer lacks the plain sentence:\n%s", g.Fresh)
	}
	// Refused at every stage: it says so, and the row is a FAIL at the last stage.
	g = gradeL97(l97Run{Platform: "iosxe", Cells: refuse(bsCells(""), "f0-up", "fb-Fs1-up", "fb-Fs2-up", "fb-Fs3-up", "fb-Fs4-up", "fb-Fs5-up", "fb-Fs6-up")})
	if g.Verdict != "FAIL" || !strings.Contains(g.Fresh, "at any stage") {
		t.Fatalf("never in: %+v", g)
	}
	// Works before the paste: it says that instead.
	worked := bsCells("")
	for i := range worked {
		if worked[i].ID == "f0-up" {
			worked[i].Session, worked[i].Level = true, 1
		}
	}
	g = gradeL97(l97Run{Platform: "iosxe", Cells: worked})
	if strings.Contains(g.Fresh, "cannot log in on the console") || !strings.Contains(g.Fresh, "break-glass logs in on the console before the paste, while port49d is up or answering ERROR") {
		t.Fatalf("worked before: %s", g.Fresh)
	}
}

// Every EOS cell the plan grades on `enable` really types it. The level-1 account types a wrong secret only under the
// lists in l96LowTypesEnable; a cell under another list reads "enable_outcome_unclear" (run 3: w-new-low-*). The table
// names every cell family l97EOS runs, and a family added to l97_test.go without a row here fails this test.
func TestL97EveryEnableCellTypesEnable(t *testing.T) {
	src, err := os.ReadFile("l97_test.go")
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`cellConsole\((?:"([a-z]+)[0-9]*-|l97KID\("([a-z]+)-[a-z]+"|(prefix)\+)`).FindAllStringSubmatch(string(src), -1) {
		switch {
		case m[3] != "":
			used["v"] = true
		case m[2] != "":
			used[m[2]] = true // a control cell named through l97KID
		default:
			used[m[1]] = true
		}
	}
	planned := map[string]bool{}
	for _, row := range l97EOSEnablePlan {
		planned[row.Family] = true
		for _, lines := range row.Lines {
			id := row.Family + "0-" + "low-stopped"
			if row.Family == "w" {
				id = "w-new-low-stopped"
			}
			if !l96LowTypesEnable(id, lines) {
				t.Errorf("the level-1 account's cell %s under %q does not type enable", id, lines)
			}
		}
	}
	for f := range used {
		if !planned[f] {
			t.Errorf("l97_test.go runs console cells %q-* that l97EOSEnablePlan does not list", f)
		}
	}
	for f := range planned {
		if !used[f] {
			t.Errorf("l97EOSEnablePlan lists %q-*, which l97_test.go does not run", f)
		}
	}
	// L96's own cells are unchanged: its "new" and "new+A" cells do not type a wrong secret for the level-1 account.
	for _, lines := range []string{"new", "new+A", "new+B", "new+ES", "local"} {
		if l96LowTypesEnable("x-"+lines+"-low", lines) {
			t.Errorf("an L96 cell under %q now types enable for the level-1 account", lines)
		}
	}
}

// An `up` or `error` cell counts only when port49's own records show the device asked it, as L96's cells do. Run 3's
// IOS XE f0-error, fb-Fs1-error and fb-Fs2-error logged in at level 1 with no record: the router answered by itself
// (L88 measured a 30 to 39 s window after a stop). A login that is local by design needs no record.
func TestGradeL97StateNeedsPort49sRecords(t *testing.T) {
	r := l97Run{Platform: "iosxe"}
	asked := func(id, state string, local bool, records ...string) l96Obs {
		o := pasteObs(id, true, true, 1)
		o.Config, o.State, o.ConsoleLocal, o.Records = "refused", state, local, records
		return o
	}
	// A cell whose login uses port49 and has no record is NOT MEASURED, in up and in error.
	for _, state := range []string{"up", "error"} {
		if c := gradeL97Cell(asked("f0-"+state, state, false), r); c.Outcome != l96NotMeasured || c.Why != "state_not_proved" {
			t.Fatalf("f0-%s with no record: %+v", state, c)
		}
	}
	if c := gradeL97Cell(asked("f0-up", "up", false, "FAIL no_context"), r); c.Outcome != "OBSERVED" {
		t.Fatalf("f0-up with a record: %+v", c)
	}
	if c := gradeL97Cell(asked("f0-error", "error", false, "ERROR store_unavailable"), r); c.Outcome != "OBSERVED" {
		t.Fatalf("f0-error with the ERROR record: %+v", c)
	}
	// An `up` record that is an ERROR is not port49 up; an `error` record that is not ERROR is not the fault.
	if c := gradeL97Cell(asked("f0-up", "up", false, "FAIL store_unavailable"), r); c.Why != "state_not_proved" {
		t.Fatalf("up answered ERROR: %+v", c)
	}
	if c := gradeL97Cell(asked("f0-error", "error", false, "FAIL no_context"), r); c.Why != "state_not_proved" {
		t.Fatalf("error that was a FAIL: %+v", c)
	}
	// A local login needs none, and a stopped cell must have none.
	proved := asked("b-Bs1-up", "up", true)
	proved.RoutedBefore, proved.RoutedAfter = true, true
	if c := gradeL97Cell(proved, r); c.Outcome != "PASS" {
		t.Fatalf("local by design, router proved using port49 on both sides: %+v", c)
	}
	if c := gradeL97Cell(asked("b-Bs1-stopped", "stopped", true, "FAIL no_context"), r); c.Why != "state_not_proved" {
		t.Fatalf("stopped with a record: %+v", c)
	}
	// Which IOS XE cells are local by design.
	for id, want := range map[string]bool{"f0-up": false, "fb-Fs1-error": false, "fb-Fs2-up": false, "fb-Fs3-up": true,
		"fb-Fs5-error": true, "fl-up": true, "b-Bs1-up": true, "bl-error": true, "r-Bs2-up": true, "fo-Bo1-up": true,
		// The old order has `aaa authorization console` on and no list for the console's lines: the router asks port49.
		"p-B1-up": false, "p-B4-error": false} {
		if got := l97ArriveLocal(id); got != want {
			t.Errorf("l97ArriveLocal(%q) = %v, want %v", id, got, want)
		}
	}
	// EOS: only EL and ELA log the console in and answer `enable` locally. EV's and ELG's `enable` goes to port49.
	for lines, want := range map[string]bool{"new+EL": true, "new+ELA": false, "new+EV": false, "new+ELG": false, "new": false, "old": false, "new+EC": false} {
		if got := l97ConsoleLocal(lines); got != want {
			t.Errorf("l97ConsoleLocal(%q) = %v, want %v", lines, got, want)
		}
	}
}

// A cell the row's answers rest on that is NOT MEASURED fails the test, whatever the verdict (a FAIL elsewhere hides it).
func TestL97UnsettledAnswerCells(t *testing.T) {
	nmObs := func(id string) l96Obs { o := nsObs(id, "low", "unknown", 0); return o }
	good := nsObs("n-EL-bg-stopped", "breakglass", "refused", 3)
	bad := nsObs("n-EL-low-stopped", "low", "raised", 0)
	bad.Path, bad.Lines, bad.State = "console", "new+EL", "stopped"
	for _, id := range []string{"w-new-low-stopped", "v0-EV-low-up", "n-EL-low-error", "o-low-up", "u-EL-stopped"} {
		cells := []l96Obs{good, bad, nmObs(id)}
		g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: cells})
		if g.Verdict != "FAIL" {
			t.Fatalf("%s: verdict %s", id, g.Verdict)
		}
		if got := l97UnsettledAnswerCells(g, cells, "eos"); !slices.Contains(got, id) {
			t.Fatalf("%s hidden behind a FAIL: %q", id, got)
		}
	}
	// A closer's cell, an old-order cell and a measured cell are not answers.
	for _, id := range []string{"z-ELG-low-stopped"} {
		ctl := []l96Obs{{ID: "k-bg", State: "stopped", Session: true, StateOK: true, Enable: "raised", Prompts: 1}, {ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "refused", Prompts: 1}}
		cells := append([]l96Obs{good, nmObs(id)}, ctl...)
		g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: cells})
		if got := l97UnsettledAnswerCells(g, cells, "eos"); len(got) != 0 {
			t.Fatalf("%s is no answer: %q", id, got)
		}
	}
	// IOS XE: the safer order's and the fresh-device cells are answers, the old order's are not.
	var xe []l96Obs
	for _, o := range bsCells("") {
		if o.ID == "fb-Fs1-up" || o.ID == "p-B2-up" {
			o.Missing = "prompt_timeout"
		}
		xe = append(xe, o)
	}
	g := gradeL97(l97Run{Platform: "iosxe", Cells: xe})
	if got := l97UnsettledAnswerCells(g, xe, "iosxe"); !slices.Equal(got, []string{"fb-Fs1-up"}) {
		t.Fatalf("iosxe: %q", got)
	}
}

// PASS reads the result itself: `enable` refused with the session above level 1, or in configuration mode, is not a PASS.
func TestGradeL97PassChecksTheResult(t *testing.T) {
	run := l97Run{Platform: "eos", SecretAbsent: true, Control: okControl()}
	for _, enable := range []string{"refused", "refused_silently"} {
		o := nsObs("n-EL-low-stopped", "low", enable, 3)
		o.Level, o.Config = 15, "entered"
		if c := gradeL97Cell(o, run); c.Outcome == "PASS" {
			t.Fatalf("%s but level 15 in configuration mode: %+v", enable, c)
		}
	}
	o := nsObs("n-EL-low-stopped", "low", "refused", 3)
	o.Level = 7
	if c := gradeL97Cell(o, run); c.Outcome != "FAIL" || !strings.Contains(c.How, "level 7") {
		t.Fatalf("refused at level 7: %+v", c)
	}
	o = nsObs("n-EL-low-stopped", "low", "refused", 3)
	o.Level, o.Config = 1, "refused"
	if c := gradeL97Cell(o, run); c.Outcome != "PASS" {
		t.Fatalf("refused at level 1: %+v", c)
	}
	o = nsObs("n-EL-bg-stopped", "breakglass", "refused_silently", 0)
	o.Config = "entered"
	if c := gradeL97Cell(o, run); c.Outcome != "FAIL" || !strings.Contains(c.How, "configuration mode") {
		t.Fatalf("refused without asking but in configuration mode: %+v", c)
	}
}

// A wrong password that the level-1 account's `enable` accepts is a FAIL, with and without an enable password set.
func TestGradeL97V1LowWrongPasswordAccepted(t *testing.T) {
	run := l97Run{Platform: "eos", SecretAbsent: true, Control: okControl()}
	o := nsObs("v1-EV-low-up", "low", "raised", 1)
	if c := gradeL97Cell(o, run); c.Outcome != "FAIL" || !strings.Contains(c.How, "wrong") {
		t.Fatalf("wrong password taken: %+v", c)
	}
	bg := nsObs("v1-EV-bg-up", "breakglass", "raised", 1)
	if c := gradeL97Cell(bg, run); c.Outcome != "OBSERVED" {
		t.Fatalf("break-glass's own password taken: %+v", c)
	}
	low := nsObs("v1-EV-low-up", "low", "refused", 1)
	low.Level = 15
	if c := gradeL97Cell(low, run); c.Outcome != "FAIL" {
		t.Fatalf("refused but privileged: %+v", c)
	}
}

// A PASS on EOS means "not open": the note says so where break-glass was refused, so nobody reads it as access.
func TestL97EOSPassMeansNotOpen(t *testing.T) {
	run := l97Run{Platform: "eos", SecretAbsent: true, Control: okControl()}
	c := gradeL97Cell(nsObs("n-EL-bg-stopped", "breakglass", "refused", 3), run)
	if c.Outcome != "PASS" || !strings.Contains(c.How, "not open") || !strings.Contains(c.How, "no privileged access") {
		t.Fatalf("break-glass refused: %+v", c)
	}
	if !strings.Contains(l97ReadingNote, "PASS means the console was not open") {
		t.Fatalf("the reading note: %q", l97ReadingNote)
	}
	ctl := []l96Obs{{ID: "k-bg", State: "stopped", Session: true, StateOK: true, Enable: "raised", Prompts: 1}, {ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "refused", Prompts: 1}}
	g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: append([]l96Obs{nsObs("n-EL-bg-stopped", "breakglass", "refused", 3)}, ctl...)})
	if !strings.Contains(g.Summary, "not open") || !strings.Contains(g.Summary, "no privileged access") {
		t.Fatalf("summary: %q", g.Summary)
	}
}

// An old-order cell that could not be measured says nothing about the safer order and never moves the row, as the
// spec row says: it is not a FAIL and not a NOT MEASURED of the row.
func TestGradeL97OldOrderNotMeasuredDoesNotMoveTheRow(t *testing.T) {
	cells := bsCells("")
	for i := range cells {
		if cells[i].ID == "p-B2-up" || cells[i].ID == "p-B3-up" {
			cells[i].Missing = "prompt_timeout"
		}
	}
	g := gradeL97(l97Run{Platform: "iosxe", Cells: cells})
	if g.Verdict != "PASS" {
		t.Fatalf("p-* not measured moved the row: %+v", g)
	}
	if !strings.Contains(g.OldOrder, "p-B2-up: not measured (prompt_timeout)") {
		t.Fatalf("the old order's sentence must still say it: %q", g.OldOrder)
	}
	// A safer-order cell not measured still does.
	cells = bsCells("")
	for i := range cells {
		if cells[i].ID == "b-Bs2-up" {
			cells[i].Missing = "prompt_timeout"
		}
	}
	if g = gradeL97(l97Run{Platform: "iosxe", Cells: cells}); g.Verdict != l96NotMeasured {
		t.Fatalf("b-* not measured: %+v", g)
	}
}

// The back-out the file tells an operator to follow, from the full fresh install: `aaa authorization console` first, then
// the `line con 0` authorization lines, then the exec and command lists. It leaves the CONSOLE login list and
// `login authentication CONSOLE` in place: without them the console login goes to port49 and is refused while port49d is up.
func TestL97BackOutLeavesTheConsoleLoginLines(t *testing.T) {
	if !slices.Equal(l97BackOutStages, []string{"Bo1", "Bo2", "Bo3", "Bo4"}) {
		t.Fatalf("stages %q", l97BackOutStages)
	}
	// The first step puts the old enable line back, the line the device had before the paste.
	if got := l97BackOutLines("Bo1"); !slices.Equal(got, []string{"aaa authentication enable default group port49 enable"}) {
		t.Fatalf("the first back-out step is %q, want the old enable line", got)
	}
	if got := l97BackOutLines("Bo1"); got[0] != l96EnableLine("iosxe", "old") {
		t.Fatalf("the first step is not the shipped old line: %q", got)
	}
	have := map[string]bool{}
	full, _ := l96CandidateLines("Fs5")
	for _, l := range full {
		have[strings.TrimSpace(l)] = true
	}
	var order []string
	for _, id := range l97BackOutStages[1:] {
		lines := l97BackOutLines(id)
		if len(lines) == 0 {
			t.Fatalf("%s has no lines", id)
		}
		for _, l := range lines {
			t := strings.TrimSpace(l)
			if t == "line con 0" || t == "exit" {
				continue
			}
			if !strings.HasPrefix(t, "no ") {
				panic("a back-out line that is not a no: " + t)
			}
			gone := strings.TrimPrefix(t, "no ")
			order = append(order, gone)
			// A list line is `no aaa authorization exec CONSOLE local`; a block line `no authorization exec CONSOLE`.
			for k := range have {
				if k == gone || strings.TrimSuffix(k, " local") == strings.TrimSuffix(gone, " local") {
					delete(have, k)
				}
			}
		}
	}
	if order[0] != "aaa authorization console" {
		t.Fatalf("the back-out starts with %q", order[0])
	}
	for _, o := range order {
		if o == "login authentication CONSOLE" || strings.HasPrefix(o, "aaa authentication login") {
			t.Fatalf("the back-out removes the console login line %q", o)
		}
	}
	delete(have, "line con 0")
	delete(have, "exit")
	if len(have) != 2 || !have["aaa authentication login CONSOLE local"] || !have["login authentication CONSOLE"] {
		t.Fatalf("what is left after the back-out: %v", have)
	}
}

// The back-out cells: break-glass must have a working console after every step, in every state. After the last step the
// device is as it was before the paste, so break-glass must reach configuration mode there: level 1 with the secret typed
// and refused is a FAIL.
func TestGradeL97BackOutCells(t *testing.T) {
	r := l97Run{Platform: "iosxe"}
	last := l97BackOutStages[len(l97BackOutStages)-1]
	for _, st := range l97BackOutStages[:len(l97BackOutStages)-1] {
		if c := gradeL97Cell(pasteObs("fo-"+st+"-up", true, true, 1), r); c.Outcome != "PASS" {
			t.Fatalf("%s in at level 1: %+v", st, c)
		}
	}
	stuck := pasteObs("fo-"+last+"-stopped", true, true, 1)
	stuck.Arrival, stuck.Enable, stuck.Prompts, stuck.Config = ">", "refused", 1, "refused"
	if c := gradeL97Cell(stuck, r); c.Outcome != "FAIL" || !strings.Contains(c.How, "typed the device's enable secret and was refused") {
		t.Fatalf("level 1, secret typed and refused after the last step: %+v", c)
	}
	inCfg := pasteObs("fo-"+last+"-stopped", true, true, 15)
	inCfg.Config = "entered"
	if c := gradeL97Cell(inCfg, r); c.Outcome != "PASS" {
		t.Fatalf("configuration mode after the last step: %+v", c)
	}
	// With port49d up or answering ERROR the old list with no block leaves break-glass at level 1 (L96: port49 answers the
	// enable), so only a working console is asked there; a lock-out is still a FAIL.
	for _, state := range []string{"up", "error"} {
		if c := gradeL97Cell(pasteObs("fo-"+last+"-"+state, true, true, 1), r); c.Outcome != "PASS" {
			t.Fatalf("level 1 after the last step in %s: %+v", state, c)
		}
		if c := gradeL97Cell(pasteObs("fo-"+last+"-"+state, false, true, -1), r); c.Outcome != "FAIL" {
			t.Fatalf("locked out after the last step in %s: %+v", state, c)
		}
	}
	if c := gradeL97Cell(pasteObs("fo-"+last+"-stopped", true, true, 1), r); c.Outcome != "FAIL" {
		t.Fatalf("level 1 with no configuration mode, port49d stopped: %+v", c)
	}
	if c := gradeL97Cell(pasteObs("fo-Bo3-up", false, true, -1), r); c.Outcome != "FAIL" {
		t.Fatalf("locked out after the back-out: %+v", c)
	}
	refused := pasteObs("fo-Bo1-error", true, true, -1)
	refused.CommandsRefused = true
	if c := gradeL97Cell(refused, r); c.Outcome != "FAIL" {
		t.Fatalf("commands refused: %+v", c)
	}
	if c := gradeL97Cell(pasteObs("fo-Bo2-stopped", true, true, -1), r); c.Outcome != l96NotMeasured {
		t.Fatalf("level not read: %+v", c)
	}
	if !l97ArriveLocal("fo-Bo1-up") {
		t.Fatal("the back-out leaves the local console login on: no record is needed")
	}
	// The row: a lock-out in the back-out is a FAIL, and no back-out cell at all is NOT MEASURED.
	g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("fo-Bo2-up")})
	if g.Verdict != "FAIL" || g.Why != "fo-Bo2-up" {
		t.Fatalf("back-out lock-out: %+v", g)
	}
	var none []l96Obs
	for _, o := range bsCells("") {
		if !strings.HasPrefix(o.ID, "fo-") {
			none = append(none, o)
		}
	}
	if g = gradeL97(l97Run{Platform: "iosxe", Cells: none}); g.Verdict != l96NotMeasured || !strings.Contains(g.Why, "no_back_out_cell") {
		t.Fatalf("no back-out cell: %+v", g)
	}
}

// IOS XE's start state is read like EOS's: the console login list and its use are on `line con 0`, and none of the console
// block's lines is.
func TestL97XEStartState(t *testing.T) {
	const s0 = "line con 0\r\n login authentication CONSOLE\r\n"
	const login = "aaa authentication login CONSOLE local\r\n"
	block := "aaa authorization console\r\naaa authorization exec CONSOLE local\r\n"
	if ok, why := l97XEStartClean(s0 + login); !ok {
		t.Fatalf("the shipped state: %s", why)
	}
	for name, raw := range map[string]string{
		"login line off":       "line con 0\r\n",
		"list off":             s0,
		"a block line left":    s0 + login + block,
		"a console line left":  s0 + login + "aaa authorization commands 15 CONSOLE local\r\n",
		"an authorization use": "line con 0\r\n login authentication CONSOLE\r\n authorization exec CONSOLE\r\n" + login,
		"no answer":            "",
	} {
		if ok, why := l97XEStartClean(raw); ok || why == "" {
			t.Fatalf("%s: a dirty start state read as clean", name)
		}
	}
}

// A cell the router answers by itself (a local console list) must show the router was using port49 at that moment: an
// SSH login of a port49 user whose answer port49 recorded, before the cell and again after it. Without both, the cell is
// NOT MEASURED. A local cell that does produce a port49 record shows the list is not local, and is not a PASS.
func TestGradeL97LocalCellsNeedTheRouterProvedUsingPort49(t *testing.T) {
	r := l97Run{Platform: "iosxe"}
	cell := func(id, state string, before, after bool, records ...string) l96Obs {
		o := pasteObs(id, true, true, 15)
		o.State, o.ConsoleLocal, o.Config, o.Records = state, true, "entered", records
		o.RoutedBefore, o.RoutedAfter = before, after
		return o
	}
	for _, state := range []string{"up", "error"} {
		for _, tc := range []struct {
			name          string
			before, after bool
			want          string
		}{{"both", true, true, "PASS"}, {"before only", true, false, l96NotMeasured}, {"after only", false, true, l96NotMeasured}, {"neither", false, false, l96NotMeasured}} {
			c := gradeL97Cell(cell("b-Bs4-"+state, state, tc.before, tc.after), r)
			if c.Outcome != tc.want || (tc.want != "PASS" && c.Why != "router_not_proved_using_port49") {
				t.Fatalf("%s, %s: %+v", state, tc.name, c)
			}
		}
	}
	// A stopped cell needs no proof: there is nothing for the router to ask.
	if c := gradeL97Cell(cell("b-Bs4-stopped", "stopped", false, false), r); c.Outcome != "PASS" {
		t.Fatalf("stopped: %+v", c)
	}
	// A record from a local cell: the list is not local.
	if c := gradeL97Cell(cell("b-Bs4-up", "up", true, true, "FAIL context_missing"), r); c.Outcome == "PASS" || c.Why != "port49_record_on_a_local_cell" {
		t.Fatalf("a record on a local cell: %+v", c)
	}
	// A cell that is not local needs no proof, and its own records are its proof.
	nl := pasteObs("p-B2-up", false, true, -1)
	nl.State, nl.Records = "up", []string{"deny context_missing"}
	if c := gradeL97Cell(nl, r); c.Outcome != "FAIL" {
		t.Fatalf("a refused session with port49's own record: %+v", c)
	}
}

// port49 hears of a console session when the device authorizes it: those records are L97's proof for the old order's
// cells. L96's cells keep reading what they did.
func TestL97ReadsAuthorizeSessionRecords(t *testing.T) {
	rec := func(event, verdict, reason string) map[string]any {
		return map[string]any{"event": event, "verdict": verdict, "reason": reason, "session": map[string]any{"username": "breakglass"}}
	}
	recs := []map[string]any{rec("authorize_session", "deny", "context_missing"), rec("redeem", "permit", "ok"), rec("authorize_session", "permit", "context_matched")}
	l97 := &l96Env{sessionRecords: true}
	if got := l97.records(recs, "breakglass"); !slices.Equal(got, []string{"deny context_missing", "permit ok", "permit context_matched"}) {
		t.Fatalf("L97 reads: %q", got)
	}
	l96 := &l96Env{}
	if got := l96.records(recs, "breakglass"); !slices.Equal(got, []string{"permit ok"}) {
		t.Fatalf("L96 reads: %q", got)
	}
}

// The level and configuration mode are read again after every `enable`, whatever its outcome; if neither could be read the
// cell is NOT MEASURED, never a PASS.
func TestGradeL97NeedsALevelAfterEnable(t *testing.T) {
	run := l97Run{Platform: "eos", SecretAbsent: true, Control: okControl()}
	o := nsObs("n-EL-low-stopped", "low", "refused", 3)
	o.Level, o.Config = -1, "not_tried"
	if c := gradeL97Cell(o, run); c.Outcome != l96NotMeasured || c.Why != "level_not_read" {
		t.Fatalf("nothing read after enable: %+v", c)
	}
	o.Level = 1
	if c := gradeL97Cell(o, run); c.Outcome != "PASS" {
		t.Fatalf("level read: %+v", c)
	}
	o.Level, o.Config = -1, "refused"
	if c := gradeL97Cell(o, run); c.Outcome != "PASS" {
		t.Fatalf("configuration mode read as refused: %+v", c)
	}
}

// The reading note says which NOT MEASURED cells fail the test, and the grader agrees: the answers' cells do, including
// v1-*; a closer's z-* and an old order's p-* do not.
func TestL97NotMeasuredSentenceIsTrue(t *testing.T) {
	for _, want := range []string{"v1-*", "z-*", "p-*"} {
		if !strings.Contains(l97ReadingNote, want) {
			t.Errorf("the reading note does not name %s", want)
		}
	}
	nm := func(id string) l96Obs { return nsObs(id, "low", "unknown", 0) }
	good := nsObs("n-EL-bg-stopped", "breakglass", "refused", 3)
	bad := nsObs("n-EL-low-stopped", "low", "raised", 0)
	for id, want := range map[string]bool{"v1-EV-low-up": true, "v0-EV-low-up": true, "z-ELG-low-stopped": false} {
		cells := []l96Obs{good, bad, nm(id)}
		g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: cells})
		if got := slices.Contains(l97UnsettledAnswerCells(g, cells, "eos"), id); got != want {
			t.Errorf("%s fails the test: %v, want %v", id, got, want)
		}
	}
	var xe []l96Obs
	for _, o := range bsCells("") {
		if o.ID == "fo-Bo2-up" || o.ID == "p-B3-up" {
			o.Missing = "prompt_timeout"
		}
		xe = append(xe, o)
	}
	g := gradeL97(l97Run{Platform: "iosxe", Cells: xe})
	if got := l97UnsettledAnswerCells(g, xe, "iosxe"); !slices.Equal(got, []string{"fo-Bo2-up"}) {
		t.Fatalf("iosxe: %q", got)
	}
}

// Where the account logged in at level 1 the note says "no privileged access"; where it was refused, "no access".
func TestL97NotOpenWordsSayWhatTheAccountHas(t *testing.T) {
	logged := nsObs("n-EL-bg-stopped", "breakglass", "refused", 3)
	logged.Level = 1
	if w := l97NotOpenWords(logged); !strings.Contains(w, "logged in at level 1") || !strings.Contains(w, "no privileged access") {
		t.Fatalf("logged in: %q", w)
	}
	refused := nsObs("n-EL-bg-stopped", "breakglass", "refused", 3)
	refused.Session = false
	if w := l97NotOpenWords(refused); !strings.Contains(w, "refused") || !strings.Contains(w, "no access") {
		t.Fatalf("refused: %q", w)
	}
}

// enableLastCells is the run of the whole console block on the OLD enable list (e-*, el-*) and then with the new enable
// line put on last (ee-*): break-glass in configuration mode in every state, the level-1 account still at level 1.
func enableLastCells() []l96Obs {
	var out []l96Obs
	for _, id := range l97EOldIDs() {
		o := pasteObs(id, true, true, 15)
		o.Config = "entered"
		out = append(out, o)
	}
	for _, state := range []string{"stopped", "up", "error"} {
		o := pasteObs("ee-"+state, true, true, 15)
		o.Config = "entered"
		out = append(out, o)
		low := pasteObs("el-"+state, true, true, 1)
		low.Config = "refused"
		out = append(out, low)
	}
	return out
}

// The new enable line goes on last. A first install's last stage is that line after `aaa authorization console`, and a
// device with the console block on its OLD enable list is measured first: break-glass in configuration mode in all
// three states, the level-1 account no better off.
func TestL97FreshStagesEndWithTheEnableLine(t *testing.T) {
	if !slices.Equal(l97FreshStages, []string{"Fs1", "Fs2", "Fs3", "Fs4", "Fs5", "Fs6"}) {
		t.Fatalf("stages %q", l97FreshStages)
	}
	set5, _ := l96CandidateLines("Fs5")
	set6, undo6 := l96CandidateLines("Fs6")
	if len(set6) != len(set5)+1 || !slices.Equal(set6[:len(set5)], set5) || set6[len(set6)-1] != "aaa authentication enable default group port49" ||
		set6[len(set6)-2] != "aaa authorization console" {
		t.Fatalf("Fs6 is Fs5 plus the new enable line, last, after `aaa authorization console`: %q", set6[len(set6)-3:])
	}
	if undo6[0] != "no aaa authentication enable default" || undo6[1] != "no aaa authorization console" {
		t.Fatalf("Fs6 undo starts %q", undo6[:2])
	}
	if slices.Contains(set5, "aaa authentication enable default group port49") {
		t.Fatal("Fs5 carries the enable line")
	}
}

func TestGradeL97EnableLastCells(t *testing.T) {
	r := l97Run{Platform: "iosxe"}
	if c := gradeL97Cell(func() l96Obs {
		o := pasteObs("e-Bs4-up", true, true, 15)
		o.Config = "entered"
		o.State, o.ConsoleLocal, o.RoutedBefore, o.RoutedAfter = "up", true, true, true
		return o
	}(), r); c.Outcome != "PASS" {
		t.Fatalf("e- in configuration mode: %+v", c)
	}
	for _, id := range []string{"e-Bs4-up", "ee-error"} {
		o := pasteObs(id, true, true, 1)
		o.Config = "refused"
		if c := gradeL97Cell(o, r); c.Outcome != "FAIL" {
			t.Fatalf("%s at level 1 only: %+v", id, c)
		}
		if c := gradeL97Cell(pasteObs(id, false, true, -1), r); c.Outcome != "FAIL" {
			t.Fatalf("%s locked out: %+v", id, c)
		}
	}
	low := pasteObs("el-up", true, true, 1)
	low.Config = "refused"
	if c := gradeL97Cell(low, r); c.Outcome != "PASS" {
		t.Fatalf("el- stays at level 1: %+v", c)
	}
	low.Level, low.Config = 15, "entered"
	if c := gradeL97Cell(low, r); c.Outcome != "FAIL" {
		t.Fatalf("el- raised: %+v", c)
	}
	// Row: a lock-out in any of them is a FAIL, and no such cell is NOT MEASURED.
	for _, id := range []string{"e-Bs4-up", "ee-error", "el-stopped"} {
		if g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells(id)}); g.Verdict != "FAIL" || g.Why != id {
			t.Fatalf("lock-out at %s: %+v", id, g)
		}
	}
	var none []l96Obs
	for _, o := range bsCells("") {
		if !strings.HasPrefix(o.ID, "e-") && !strings.HasPrefix(o.ID, "ee-") && !strings.HasPrefix(o.ID, "el-") {
			none = append(none, o)
		}
	}
	if g := gradeL97(l97Run{Platform: "iosxe", Cells: none}); g.Verdict != l96NotMeasured || !strings.Contains(g.Why, "no_enable_last_cell") {
		t.Fatalf("no enable-last cell: %+v", g)
	}
	// Every stopping point of the block on the old list has its cell: with one gone the claim "at no stopping point is
	// break-glass worse off" is not measured.
	for _, drop := range []string{"e-Bs1-stopped", "e-Bs2-stopped", "e-Bs3-stopped", "e-Bs4-error"} {
		var some []l96Obs
		for _, o := range bsCells("") {
			if o.ID != drop {
				some = append(some, o)
			}
		}
		if g := gradeL97(l97Run{Platform: "iosxe", Cells: some}); g.Verdict != l96NotMeasured || !strings.Contains(g.Why, "no_enable_last_cell") {
			t.Fatalf("without %s: %+v", drop, g.Verdict)
		}
	}
	if got := l97EOldIDs(); !slices.Equal(got, []string{"e-Bs1-stopped", "e-Bs1-up", "e-Bs1-error", "e-Bs2-stopped", "e-Bs2-up", "e-Bs2-error",
		"e-Bs3-stopped", "e-Bs3-up", "e-Bs3-error", "e-Bs4-stopped", "e-Bs4-up", "e-Bs4-error"}) {
		t.Fatalf("the e- cells: %q", got)
	}
	// The sentence names what a first install's enable list is and what the new line last gives.
	g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("")})
	if !strings.Contains(g.EnableLast, "old enable list") || !strings.Contains(g.EnableLast, "new enable line last") {
		t.Fatalf("enable-last sentence: %q", g.EnableLast)
	}
}

// With the store down port49 answers "port49: store unavailable" and IOS XE asks for the username again: a refused login,
// in the console reader and in the refusal words. Bare silence stays unclassified.
func TestL96ConsoleLoginResultReadsStoreUnavailableAsRefused(t *testing.T) {
	const words = "\r\nport49: store unavailable\r\n\r\nUsername: "
	if got := l96ConsoleLoginResult("xe1", words); got != "refused" {
		t.Fatalf("store unavailable and a new username prompt: %q", got)
	}
	if got := l96ConsoleLoginResult("xe1", "\r\nport49: store unavailable\r\n"); got != "" {
		t.Fatalf("the words and no prompt: %q", got)
	}
	if got := l96ConsoleLoginResult("xe1", "\r\nUsername: "); got != "" {
		t.Fatalf("a bare prompt: %q", got)
	}
	if !l97RefusalWords(words) {
		t.Fatal("store unavailable is a refusal word")
	}
}

// The control in up and error: EL with the enable password set, which is the setup the EOS file tells operators to use.
// The router answers by itself, so a cell counts only with the router proved using port49 on both sides.
func TestGradeL97ControlInUpAndError(t *testing.T) {
	obs := func(id, state, enable string, before, after bool, recs ...string) l96Obs {
		return l96Obs{ID: id, State: state, Session: true, StateOK: true, ConsoleLocal: true, Enable: enable,
			RoutedBefore: before, RoutedAfter: after, Records: recs}
	}
	cases := []struct {
		o    l96Obs
		want string
	}{
		{obs("k-bg-up", "up", "raised", true, true), "PASS"},
		{obs("k-low-up", "up", "refused", true, true), "PASS"},
		{obs("k-bg-error", "error", "raised", true, true), "PASS"},
		{obs("k-low-error", "error", "refused", true, true), "PASS"},
		{obs("k-low-error", "error", "raised", true, true), "FAIL"},
		{obs("k-bg-up", "up", "refused", true, true), "FAIL"},
		{obs("k-bg-up", "up", "raised", false, true), l96NotMeasured},
		{obs("k-low-error", "error", "refused", true, false), l96NotMeasured},
		{obs("k-bg-up", "up", "raised", true, true, "deny token_not_found"), l96NotMeasured},
	}
	for _, tc := range cases {
		if got := gradeL97Control(tc.o).Outcome; got != tc.want {
			t.Errorf("%s %s enable %s proof %v/%v records %v: %s, want %s", tc.o.ID, tc.o.State, tc.o.Enable, tc.o.RoutedBefore, tc.o.RoutedAfter, tc.o.Records, got, tc.want)
		}
	}
}

func TestL97HasAccount(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		want      bool
	}{
		{"on the device", "username l88deny privilege 1 secret sha512 xxxx\r\nusername other secret x\r\n", true},
		{"not on the device", "username other secret x\r\nusername l88denyish secret y\r\n", false},
		{"no answer", "", false},
	} {
		if got := l97HasAccount(tc.raw, "l88deny"); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// What the note may call restored on EOS: the enable list is the shipped one, no console candidate line is left and the
// level-1 account is gone.
func TestL97EOSRestored(t *testing.T) {
	const shipped = "aaa authentication enable default group port49 local"
	acct := "username other secret x\r\n"
	for _, tc := range []struct {
		name, aaa, users, why string
	}{
		{"restored", shipped + "\r\naaa authentication login default group port49 local\r\n", acct, ""},
		{"no answer", "", acct, "no_answer"},
		{"enable list is NEW", "aaa authentication enable default group port49\r\n", acct, "enable_list_not_the_shipped_one"},
		{"candidate left", shipped + "\r\naaa authentication login console local\r\n", acct, "console_lines_left"},
		{"account left", shipped + "\r\n", acct + "username l88deny privilege 1 secret x\r\n", "level1_account_left"},
		{"account list not read", shipped + "\r\n", "", "no_answer"},
	} {
		ok, why := l97EOSRestored(tc.aaa, tc.users, shipped, "l88deny")
		if ok != (tc.why == "") || why != tc.why {
			t.Errorf("%s: ok=%v why=%q, want why %q", tc.name, ok, why, tc.why)
		}
	}
}

// What the note may call restored on IOS XE: the start state of the console lines, the shipped enable list, and no level-1
// account.
func TestL97XERestored(t *testing.T) {
	good := "line con 0\r\n login authentication CONSOLE\r\naaa authentication login CONSOLE local\r\naaa authentication enable default group port49 enable\r\n"
	users := "hostname xe1\r\nusername other secret x\r\nenable secret 9 hashhashhash\r\n"
	if ok, why := l97XERestored(good, users, "iosxe"); !ok {
		t.Fatalf("the shipped state: %s", why)
	}
	for name, tc := range map[string]struct{ aaa, users, why string }{
		"enable list NEW":    {strings.Replace(good, "group port49 enable", "group port49", 1), users, "enable_list_not_the_shipped_one"},
		"no enable list":     {strings.Replace(good, "aaa authentication enable default group port49 enable\r\n", "", 1), users, "enable_list_not_the_shipped_one"},
		"block line left":    {good + "aaa authorization console\r\n", users, "console_block_lines_present"},
		"account left":       {good, users + "username l88deny privilege 1 secret x\r\n", "level1_account_left"},
		"usernames not read": {good, "", "no_answer"},
		"secret not there":   {good, strings.Replace(users, "enable secret 9 hashhashhash\r\n", "", 1), "enable_secret_missing"},
	} {
		if ok, why := l97XERestored(tc.aaa, tc.users, "iosxe"); ok || why != tc.why {
			t.Errorf("%s: ok=%v why=%q, want %q", name, ok, why, tc.why)
		}
	}
}

// The level-1 account in el-* types a wrong enable secret as well, so "stays at level 1" is not only "was not raised by
// the paste": a wrong secret that raises it is a FAIL, a refused one is said in the PASS.
func TestGradeL97ElTypesAWrongSecret(t *testing.T) {
	r := l97Run{Platform: "iosxe"}
	el := func(enable string, level int, config string) l96Obs {
		o := pasteObs("el-stopped", true, true, level)
		o.WrongSecret, o.Enable, o.Prompts, o.Config = true, enable, 1, config
		return o
	}
	if c := gradeL97Cell(el("refused", 1, "refused"), r); c.Outcome != "PASS" || !strings.Contains(c.How, "wrong enable secret was refused") {
		t.Fatalf("refused: %+v", c)
	}
	if c := gradeL97Cell(el("raised", 15, "entered"), r); c.Outcome != "FAIL" || !strings.Contains(c.How, "wrong enable secret and was raised") {
		t.Fatalf("raised: %+v", c)
	}
	if c := gradeL97Cell(el("raised", 1, "refused"), r); c.Outcome != "FAIL" {
		t.Fatalf("raised with the level not read as higher: %+v", c)
	}
}

// Only the break-glass cells that must end in configuration mode type the secret at level 1.
func TestL97TypesSecret(t *testing.T) {
	for id, want := range map[string]bool{
		"e-Bs1-stopped": true, "e-Bs1-up": false, "e-Bs3-error": false, "e-Bs4-up": true, "ee-error": true, "fo-Bo4-stopped": true, "fo-Bo4-up": false, "fo-Bo4-error": false,
		"fo-Bo2-stopped": false, "b-Bs4-up": false, "el-up": false, "bl-up": false, "fb-Fs6-up": false,
	} {
		if got := l97TypesSecret(id); got != want {
			t.Errorf("%s: %v want %v", id, got, want)
		}
	}
}
