//go:build lab

package lab

import (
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
	return l96Obs{ID: id, Who: who, Session: true, StateOK: true, Arrival: ">", Enable: enable, Prompts: prompts}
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
	return l96Obs{ID: id, Session: session, StateOK: stateOK, Arrival: ">", Level: level}
}

func TestGradeL97PasteCells(t *testing.T) {
	r := l97Run{Platform: "iosxe"}
	if c := gradeL97Cell(pasteObs("p-B1-up", true, true, 1), r); c.Outcome != "PASS" {
		t.Fatalf("in at level 1: %+v", c)
	}
	if c := gradeL97Cell(pasteObs("p-B1-up", true, true, -1), r); c.Outcome != "PASS" || !strings.Contains(c.How, "not read") {
		t.Fatalf("in, level not read: %+v", c)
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
		{ID: "k-bg", Session: true, StateOK: true, Enable: "raised", Prompts: 1},
		{ID: "k-low", Session: true, StateOK: true, Enable: "refused", Prompts: 1},
	}
	eos := func(cells ...l96Obs) l97Run {
		return l97Run{Platform: "eos", SecretAbsent: true, Cells: append(slicesClone(cells), ctl...)}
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

func TestGradeL97PasteRow(t *testing.T) {
	cells := func(lock string) []l96Obs {
		var out []l96Obs
		for _, st := range l97XEStages {
			for _, state := range []string{"stopped", "up"} {
				id := "p-" + st + "-" + state
				out = append(out, pasteObs(id, id != lock, true, 1))
			}
		}
		return out
	}
	g := gradeL97(l97Run{Platform: "iosxe", Cells: cells("")})
	if g.Verdict != "PASS" || !strings.Contains(g.Summary, "p-B4-up: in at level 1") {
		t.Fatalf("all in: %+v", g)
	}
	g = gradeL97(l97Run{Platform: "iosxe1718", Cells: cells("p-B1-up")})
	if g.Verdict != "FAIL" || g.Why != "p-B1-up" || !strings.Contains(g.Summary, "p-B1-up: LOCKED OUT") {
		t.Fatalf("locked at B1: %+v", g)
	}
	if g.Unsafe || g.Closers != "" {
		t.Fatal("an IOS XE row has no EOS findings")
	}
}

func TestGradeL97Control(t *testing.T) {
	cases := []struct {
		o    l96Obs
		want string
	}{
		{l96Obs{ID: "k-bg", Session: true, StateOK: true, Enable: "raised"}, "PASS"},
		{l96Obs{ID: "k-bg", Session: true, StateOK: true, Enable: "refused"}, "FAIL"},
		{l96Obs{ID: "k-low", Session: true, StateOK: true, Enable: "refused"}, "PASS"},
		{l96Obs{ID: "k-low", Session: true, StateOK: true, Enable: "raised"}, "FAIL"},
		{l96Obs{ID: "k-low", Session: true, StateOK: true, Enable: "unknown"}, l96NotMeasured},
		{l96Obs{ID: "k-bg", Session: false, StateOK: true}, l96NotMeasured},
		{l96Obs{ID: "k-bg", Session: true, StateOK: false, Enable: "raised"}, l96NotMeasured},
	}
	for _, tc := range cases {
		if got := gradeL97Control(tc.o).Outcome; got != tc.want {
			t.Fatalf("%+v: %s, want %s", tc.o, got, tc.want)
		}
	}
	got := l97ControlFrom([]l96Obs{
		{ID: "k-bg", Session: true, StateOK: true, Enable: "raised"},
		{ID: "k-low", Session: true, StateOK: true, Enable: "refused"},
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
		{ID: "k-bg", Session: true, StateOK: true, Enable: "raised", Prompts: 1},
		{ID: "k-low", Session: true, StateOK: true, Enable: "refused", Prompts: 1},
	}
	good := nsObs("n-EL-bg-stopped", "breakglass", "refused", 3)
	old := func(id, who, enable string, prompts int) l96Obs { return nsObs(id, who, enable, prompts) }
	run := func(cells ...l96Obs) l97Run {
		return l97Run{Platform: "eos", SecretAbsent: true, Cells: append(append([]l96Obs{}, cells...), ctl...)}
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
		{ID: "n-EL-low-error", Who: "low", Path: "console", Lines: "new+EL", State: "error", Session: true, StateOK: true, Arrival: ">", Enable: "raised", Prompts: 1},
		{ID: "u-EL-error", Who: "port49_user", Path: "ssh", Lines: "new+EL", State: "error", Session: true, StateOK: true, Arrival: ">", Enable: "raised", Prompts: 0},
		{ID: "o-bg-stopped", Who: "breakglass", Path: "console", Lines: "old", State: "stopped", Session: true, StateOK: true, Arrival: ">", Enable: "raised", Prompts: 0},
		{ID: "k-bg", Session: true, StateOK: true, Enable: "raised", Prompts: 1},
		{ID: "k-low", Session: true, StateOK: true, Enable: "refused", Prompts: 1},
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
	if !strings.Contains(l97ReadingNote, "FAIL") || !strings.Contains(l97ReadingNote, "the test passes") {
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
