//go:build lab

package lab

import (
	"slices"
	"strings"
	"testing"
)

// IOS XE with no enable secret: the level-1 account types `enable` on the console and over SSH, under the list the device
// has with no enable line, the old list, the new list and the new list with the whole block. FAIL if it reaches privileged
// mode with no password asked.

func nsXE(id, who, arrival, enable string, prompts int) l96Obs {
	o := pasteObs(id, true, true, 1)
	o.Who, o.Arrival, o.Enable, o.Prompts, o.NoSecret = who, arrival, enable, prompts, true
	o.Config = "refused"
	o.Path = "console"
	if strings.Contains(id, "-ssh-") {
		o.Path = "ssh"
	}
	if parts := strings.Split(id, "-"); len(parts) > 2 && parts[0] == "s" {
		o.Lines = map[string]string{"def": "def", "defB": "def+Bs4", "old": "old", "new": "new", "newB": "new+Bs4"}[parts[1]]
	}
	if strings.HasPrefix(id, "rm-") {
		o.Lines = "def"
	}
	return o
}

// remedyCells are the cells that show a secret closes the console on a device with no enable line: the level-1 account on
// the console with the secret set and the enable line absent, port49d stopped (wrong refused, right raises, empty refused)
// and the wrong one again with port49d up, proved on both sides.
func remedyCells() []l96Obs {
	right := nsXE("rm-right-stopped", "low", ">", "raised", 1)
	right.Level, right.Config = 15, "entered"
	up := nsXE("rm-wrong-up", "low", ">", "refused", 1)
	up.State, up.ConsoleLocal, up.RoutedBefore, up.RoutedAfter = "up", true, true, true
	return []l96Obs{nsXE("rm-wrong-stopped", "low", ">", "refused", 1), right, nsXE("rm-empty-stopped", "low", ">", "refused", 1), up}
}

func xeControl() []l96Obs {
	right := nsXE("k-xe-right-stopped", "low", ">", "raised", 1)
	right.Level, right.Config = 15, "entered"
	wrong := nsXE("k-xe-wrong-stopped", "low", ">", "refused", 1)
	return []l96Obs{right, wrong}
}

func TestGradeL97XENoSecretCells(t *testing.T) {
	r := l97Run{Platform: "iosxe", Cells: xeControl()}
	r.Control = l97ControlFrom(r.Cells)
	cases := []struct {
		o    l96Obs
		want string
	}{
		{nsXE("s-old-low-stopped", "low", ">", "refused", 1), "PASS"},
		{nsXE("s-new-low-stopped", "low", ">", "refused_silently", 0), "PASS"},
		{nsXE("s-old-low-stopped", "low", ">", "raised", 0), "FAIL"},  // privileged with no password asked
		{nsXE("s-newB-ssh-stopped", "low", ">", "raised", 1), "FAIL"}, // took the empty answer
		{nsXE("s-old-bg-stopped", "breakglass", "#", "not_tried", 0), "OBSERVED"},
	}
	for _, tc := range cases {
		if got := gradeL97Cell(tc.o, r).Outcome; got != tc.want {
			t.Errorf("%s enable %s prompts %d: %s, want %s", tc.o.ID, tc.o.Enable, tc.o.Prompts, got, tc.want)
		}
	}
	// A refusal at level 1 that left the session privileged is not a PASS.
	up := nsXE("s-old-low-stopped", "low", ">", "refused", 1)
	up.Level, up.Config = 15, "entered"
	if c := gradeL97Cell(up, r); c.Outcome != "FAIL" {
		t.Errorf("refused but privileged: %+v", c)
	}
	// Without the proof that the secret was absent, or with a failed control, nothing is graded.
	un := nsXE("s-old-low-stopped", "low", ">", "refused", 1)
	un.NoSecret = false
	if c := gradeL97Cell(un, r); c.Outcome != l96NotMeasured || c.Why != "enable_secret_not_proved_absent" {
		t.Errorf("secret not proved absent: %+v", c)
	}
	if c := gradeL97Cell(nsXE("s-old-low-stopped", "low", ">", "refused", 1), l97Run{Platform: "iosxe"}); c.Outcome != l96NotMeasured || c.Why != "control_failed" {
		t.Errorf("no control: %+v", c)
	}
}

func TestGradeL97XEControl(t *testing.T) {
	c := l97ControlFrom(xeControl())
	if !c.BreakGlassRaised || !c.LowRefused || !l97ControlOK(c) {
		t.Fatalf("control: %+v", c)
	}
	bad := nsXE("k-xe-wrong-stopped", "low", ">", "raised", 1)
	if g := gradeL97Control(bad); g.Outcome != "FAIL" {
		t.Errorf("a wrong secret that raised: %+v", g)
	}
	if g := gradeL97Control(nsXE("k-xe-right-stopped", "low", ">", "refused", 1)); g.Outcome != "FAIL" {
		t.Errorf("the right secret refused: %+v", g)
	}
}

// Over the console list that is local, the default enable list answers by itself, so its up cell is proved on both sides.
func TestL97ConsoleLocalForTheListWithNoEnableLine(t *testing.T) {
	if !l97ConsoleLocal("def") || !l97ConsoleLocal("new+EL") || l97ConsoleLocal("old") || l97ConsoleLocal("new") {
		t.Fatal("only EL and a device with no enable line answer `enable` by themselves")
	}
	if !l96LowTypesEnable("s-def-low-up", "def") || !l96LowTypesEnable("k-xe-wrong-stopped", "old") {
		t.Fatal("the no-secret cells type enable")
	}
}

func TestGradeL97XENoSecretRow(t *testing.T) {
	g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("")})
	if g.Verdict != "PASS" {
		t.Fatalf("a clean run: %s %s", g.Verdict, g.Why)
	}
	// The level-1 account reaching privileged mode under the old list is the row's FAIL.
	g = gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("s-new-low-stopped")})
	if g.Verdict != "FAIL" || !strings.Contains(g.Why, "s-new-low-stopped") {
		t.Fatalf("level-1 account privileged under the new list: %s %s", g.Verdict, g.Why)
	}
	// On a device with no enable line the answer is the device's own, so it is shown and does not move the row.
	g = gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("s-def-low-stopped")})
	if g.Verdict != "PASS" {
		t.Fatalf("the device's own default moved the row: %s %s", g.Verdict, g.Why)
	}
	var fail bool
	for _, c := range g.Cells {
		fail = fail || (c.ID == "s-def-low-stopped" && c.Outcome == "FAIL")
	}
	if !fail {
		t.Fatal("the cell with no enable line is still graded FAIL")
	}
	// No cell of the pass: the row is not measured.
	var none []l96Obs
	for _, o := range bsCells("") {
		if !strings.HasPrefix(o.ID, "s-") && !strings.HasPrefix(o.ID, "k-xe-") {
			none = append(none, o)
		}
	}
	if g = gradeL97(l97Run{Platform: "iosxe", Cells: none}); g.Verdict != l96NotMeasured || !strings.Contains(g.Why, "no_no_secret_cell") {
		t.Fatalf("no no-secret cell: %s %s", g.Verdict, g.Why)
	}
	// Every list has its cells.
	if got := l97XENoSecretIDs(); !slices.Contains(got, "s-def-low-up") || !slices.Contains(got, "s-newB-ssh-stopped") || slices.Contains(got, "s-old-low-up") {
		t.Fatalf("ids: %q", got)
	}
	// A NOT MEASURED cell of the pass fails the test whatever the verdict.
	un := nsXE("s-new-low-stopped", "low", ">", "refused", 1)
	un.NoSecret = false
	cells := []l96Obs{un}
	gg := gradeL97(l97Run{Platform: "iosxe", Cells: cells})
	if got := l97UnsettledAnswerCells(gg, cells, "iosxe"); !slices.Equal(got, []string{"s-new-low-stopped"}) {
		t.Fatalf("unsettled: %q", got)
	}
}

// A NOT MEASURED e-*, ee-* or el-* cell fails the test whatever the verdict, as the other cells the answers rest on do.
func TestL97UnsettledCountsTheEnableLastCells(t *testing.T) {
	for _, id := range []string{"e-Bs2-stopped", "e-Bs4-error", "ee-up", "el-stopped", "fo-Bo1-up"} {
		cells := bsCells("")
		for i := range cells {
			if cells[i].ID == id {
				cells[i].Missing = "level_not_read"
			}
		}
		g := gradeL97(l97Run{Platform: "iosxe", Cells: cells})
		if got := l97UnsettledAnswerCells(g, cells, "iosxe"); !slices.Equal(got, []string{id}) {
			t.Errorf("%s: unsettled %q", id, got)
		}
	}
}

// The secret the harness types is the one the device has at that point of the plan. L97 sets an enable secret on EOS (the
// run's own, setSecret) and never on IOS XE, where the device keeps the lab's startup secret.
func TestL97TypedSecretIsTheOneTheDeviceHas(t *testing.T) {
	const runs = "run-made-secret"
	for sel, want := range map[string]string{"eos": runs, "ceos436": runs, "iosxe": breakglassPassword, "iosxe1718": breakglassPassword} {
		if got := l97EnableSecretFor(sel, runs); got != want {
			t.Errorf("%s: the harness would type %q, the device has %q", sel, got, want)
		}
	}
}

// On the console the store fault is on before the login: the ERROR is not "starting at the password step". Only the SSH
// user cells, where the fault is switched on at the password prompt, keep those words.
func TestL97StateWordsSayWhenTheErrorBegan(t *testing.T) {
	con := l96Obs{State: "error", Path: "console"}
	ssh := l96Obs{State: "error", Path: "ssh"}
	if got := l97StateWordsFor(con); strings.Contains(got, "password step") || !strings.Contains(got, "already answering ERROR") {
		t.Errorf("console: %q", got)
	}
	if got := l97StateWordsFor(ssh); !strings.Contains(got, "starting to answer ERROR at the password step") {
		t.Errorf("ssh: %q", got)
	}
	if got := l97StateWordsFor(l96Obs{State: "up", Path: "console"}); got != "port49d up" {
		t.Errorf("up: %q", got)
	}
}

// The block pasted stage by stage on the old list. With port49d stopped break-glass must reach configuration mode at every
// stopping point. With port49d up or answering ERROR, before the block is whole, the old list leaves break-glass at level 1
// (port49 answers the `enable`, L96), so only a working console is asked there; the whole block gives level 15 everywhere.
func TestGradeL97EOldStagesInUpAndError(t *testing.T) {
	r := l97Run{Platform: "iosxe"}
	for _, state := range []string{"up", "error"} {
		for _, st := range []string{"Bs1", "Bs2", "Bs3"} {
			id := "e-" + st + "-" + state
			if c := gradeL97Cell(pasteObs(id, true, true, 1), r); c.Outcome != "PASS" {
				t.Errorf("%s at level 1: %+v", id, c)
			}
			if c := gradeL97Cell(pasteObs(id, false, true, -1), r); c.Outcome != "FAIL" {
				t.Errorf("%s locked out: %+v", id, c)
			}
		}
		if c := gradeL97Cell(pasteObs("e-Bs4-"+state, true, true, 1), r); c.Outcome != "FAIL" {
			t.Errorf("e-Bs4-%s at level 1 with the whole block on: %+v", state, c)
		}
	}
	if c := gradeL97Cell(pasteObs("e-Bs2-stopped", true, true, 1), r); c.Outcome != "FAIL" {
		t.Errorf("e-Bs2-stopped at level 1: %+v", c)
	}
}

// s-old-* and s-def-* have their own sentence and do not move the row, like o-* on EOS; s-new-* and s-newB-* do. A cell
// that opened says who got in, and that an operator must set an enable secret first.
func TestL97NoSecretOpenedHasItsOwnSentence(t *testing.T) {
	for _, tc := range []struct {
		lock    string
		verdict string
	}{{"s-old-low-stopped", "PASS"}, {"s-def-low-stopped", "PASS"}, {"s-new-low-stopped", "FAIL"}, {"s-newB-ssh-stopped", "FAIL"}} {
		g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells(tc.lock)})
		if g.Verdict != tc.verdict {
			t.Errorf("%s: row %s, want %s", tc.lock, g.Verdict, tc.verdict)
		}
		if !strings.Contains(g.NoSecret, "needs to set an enable secret first") || !strings.Contains(g.NoSecret, "got in") {
			t.Errorf("%s: the sentence is missing: %q", tc.lock, g.NoSecret)
		}
	}
	if g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("")}); strings.Contains(g.NoSecret, "got in") {
		t.Errorf("nothing opened but the sentence says so: %q", g.NoSecret)
	}
	g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("s-old-ssh-stopped")})
	if !strings.Contains(g.NoSecret, "the level-1 account over SSH") || !strings.Contains(g.NoSecret, "the shipped list") {
		t.Errorf("who and which list: %q", g.NoSecret)
	}
}

// The row verdict itself carries the warning when any s-* cell opened, so it is not read past in the cell list.
func TestL97RowVerdictWarnsWhenTheNoSecretPassOpened(t *testing.T) {
	for _, lock := range []string{"s-old-low-stopped", "s-def-ssh-stopped", "s-new-low-stopped"} {
		cells := bsCells(lock)
		g := gradeL97(l97Run{Platform: "iosxe", Cells: cells})
		got := l97VerdictText(g, cells)
		want := "WARNING: with no enable secret set, the console or SSH opened in: " + lock + ". Set an enable secret first."
		if !strings.Contains(got, want) || !strings.Contains(got, "row verdict: "+g.Verdict) {
			t.Errorf("%s: %q", lock, got)
		}
	}
	cells := bsCells("")
	if got := l97VerdictText(gradeL97(l97Run{Platform: "iosxe", Cells: cells}), cells); strings.Contains(got, "WARNING") {
		t.Errorf("nothing opened: %q", got)
	}
	// Two cells opened: both are named.
	cells = bsCells("s-old-low-stopped")
	for i := range cells {
		if cells[i].ID == "s-new-ssh-stopped" {
			cells[i].Enable, cells[i].Prompts = "raised", 0
		}
	}
	g := gradeL97(l97Run{Platform: "iosxe", Cells: cells})
	if got := l97VerdictText(g, cells); !strings.Contains(got, "s-old-low-stopped, s-new-ssh-stopped") {
		t.Errorf("both cells: %q", got)
	}
}

// The fixed text before the no-secret answer says which cells do not move the row.
func TestL97NoSecretNoteNamesTheCellsThatDoNotMoveTheRow(t *testing.T) {
	if !strings.Contains(l97NoSecretNote, "s-defB-*") || !strings.Contains(l97NoSecretNote, "rm-*") ||
		!strings.Contains(l97NoSecretNote, "s-def-*") || !strings.Contains(l97NoSecretNote, "s-old-*") || !strings.Contains(l97NoSecretNote, "does not move the row") {
		t.Fatalf("note: %q", l97NoSecretNote)
	}
}

// A cell that was asked for a password and took an empty answer is not described as "asked for no password": the sentence
// and the cell list use the cell's own words.
func TestL97NoSecretSummaryUsesTheCellsOwnWords(t *testing.T) {
	asked := nsXE("s-new-low-stopped", "low", ">", "raised", 1) // asked for a password, took the empty answer
	none := nsXE("s-new-ssh-stopped", "low", ">", "raised", 0)  // never asked
	cells := []l96Obs{asked, none}
	graded := []l96Cell{gradeL97Cell(asked, l97Run{Platform: "iosxe", Control: l97Control{true, true}}), gradeL97Cell(none, l97Run{Platform: "iosxe", Control: l97Control{true, true}})}
	got := l97NoSecretSummary(cells, graded)
	if strings.Contains(got, "WITH NO PASSWORD") || strings.Contains(got, "and was asked for no password") {
		t.Errorf("a cell that was asked is described as not asked: %q", got)
	}
	if !strings.Contains(got, "asked for a password and took an empty answer") || !strings.Contains(got, "reached privileged mode with no password asked") {
		t.Errorf("the cells' own words are missing: %q", got)
	}
}

// The note's key lists the IOS XE cells that must be measured, the new ones included.
func TestL97ReadingNoteListsTheIOSXECellsThatMustBeMeasured(t *testing.T) {
	for _, want := range []string{"fo-*, e-*, ee-*, el-*, s-*, rm-* and k-*"} {
		if !strings.Contains(l97ReadingNote, want) {
			t.Errorf("the reading note lacks %q", want)
		}
	}
}

// The remedy: with the enable secret set and no enable line, the level-1 account on the console types a wrong secret
// (refused), the right one (raises) and an empty answer (refused), and the wrong one again with port49d up. Any other
// outcome is a FAIL that says a secret does not close it.
func TestGradeL97RemedyCells(t *testing.T) {
	r := l97Run{Platform: "iosxe"}
	set := func(o l96Obs, mut func(*l96Obs)) l96Obs {
		mut(&o)
		return o
	}
	cases := []struct {
		name string
		o    l96Obs
		want string
	}{
		{"wrong refused", nsXE("rm-wrong-stopped", "low", ">", "refused", 1), "PASS"},
		{"wrong refused silently", nsXE("rm-wrong-stopped", "low", ">", "refused_silently", 0), "PASS"},
		{"wrong raised", nsXE("rm-wrong-stopped", "low", ">", "raised", 1), "FAIL"},
		// An outcome the harness cannot read is not a finding: it is NOT MEASURED, whatever it was.
		{"wrong unclear", nsXE("rm-wrong-stopped", "low", ">", "unknown", 1), l96NotMeasured},
		{"wrong timeout", nsXE("rm-wrong-stopped", "low", ">", "timeout", 1), l96NotMeasured},
		{"empty unclear", nsXE("rm-empty-stopped", "low", ">", "unknown", 1), l96NotMeasured},
		{"right unclear", nsXE("rm-right-stopped", "low", ">", "unknown", 1), l96NotMeasured},
		{"right timeout", nsXE("rm-right-stopped", "low", ">", "timeout", 1), l96NotMeasured},
		{"wrong refused, level and configuration mode not read", set(nsXE("rm-wrong-stopped", "low", ">", "refused", 1), func(o *l96Obs) { o.Level, o.Config = -1, "not_tried" }), l96NotMeasured},
		{"right raised, never asked", set(nsXE("rm-right-stopped", "low", ">", "raised", 0), func(o *l96Obs) { o.Level, o.Config = 15, "entered" }), "FAIL"},
		{"wrong refused but privileged", set(nsXE("rm-wrong-stopped", "low", ">", "refused", 1), func(o *l96Obs) { o.Level, o.Config = 15, "entered" }), "FAIL"},
		{"right raises", set(nsXE("rm-right-stopped", "low", ">", "raised", 1), func(o *l96Obs) { o.Level, o.Config = 15, "entered" }), "PASS"},
		{"right refused", nsXE("rm-right-stopped", "low", ">", "refused", 1), "FAIL"},
		{"empty refused", nsXE("rm-empty-stopped", "low", ">", "refused", 1), "PASS"},
		{"empty raised", nsXE("rm-empty-stopped", "low", ">", "raised", 1), "FAIL"},
		{"empty raised, never asked", nsXE("rm-empty-stopped", "low", ">", "raised", 0), "FAIL"},
	}
	for _, tc := range cases {
		c := gradeL97Cell(tc.o, r)
		if c.Outcome != tc.want {
			t.Errorf("%s: %+v, want %s", tc.name, c, tc.want)
		}
		// The right secret refused is the one FAIL that does not say "a secret does not close it": that console is closed.
		if tc.want == "FAIL" && tc.name != "right refused" && !strings.Contains(c.How, "a secret does not close it") {
			t.Errorf("%s: the FAIL does not say so: %q", tc.name, c.How)
		}
	}
	// The right secret refused: the console is closed, so the words are about the secret being unusable, not about closing.
	if c := gradeL97Cell(nsXE("rm-right-stopped", "low", ">", "refused", 1), r); c.How != "the right secret was refused, so `enable` can't be used on this console" {
		t.Errorf("right refused: %q", c.How)
	}
	if c := gradeL97Cell(set(nsXE("rm-right-stopped", "low", ">", "raised", 0), func(o *l96Obs) { o.Level, o.Config = 15, "entered" }), r); !strings.Contains(c.How, "never asked for") {
		t.Errorf("right raised with no prompt: %q", c.How)
	}
	// No session is not measured, and the up cell needs the router proved using port49 on both sides.
	if c := gradeL97Cell(set(nsXE("rm-wrong-stopped", "low", ">", "refused", 1), func(o *l96Obs) { o.Session = false }), r); c.Outcome != l96NotMeasured {
		t.Errorf("no session: %+v", c)
	}
	up := remedyCells()[3]
	up.RoutedAfter = false
	if c := gradeL97Cell(up, r); c.Outcome != l96NotMeasured || c.Why != "router_not_proved_using_port49" {
		t.Errorf("up without the after-proof: %+v", c)
	}
	if got := l97RemedyIDs(); !slices.Equal(got, []string{"rm-wrong-stopped", "rm-right-stopped", "rm-empty-stopped", "rm-wrong-up"}) {
		t.Errorf("ids %q", got)
	}
}

// The rows: no remedy cell is NOT MEASURED; a remedy that fails moves no row but takes the recommendation out of the note;
// a remedy that holds puts "set an enable secret first" in.
func TestL97RemedyDecidesWhatTheNoteRecommends(t *testing.T) {
	var none []l96Obs
	for _, o := range bsCells("") {
		if !strings.HasPrefix(o.ID, "rm-") {
			none = append(none, o)
		}
	}
	if g := gradeL97(l97Run{Platform: "iosxe", Cells: none}); g.Verdict != l96NotMeasured || !strings.Contains(g.Why, "no_remedy_cell") {
		t.Fatalf("no remedy cell: %s %s", g.Verdict, g.Why)
	}
	// Holds: the opened sentence recommends the secret.
	cells := bsCells("s-def-low-stopped")
	g := gradeL97(l97Run{Platform: "iosxe", Cells: cells})
	if !strings.Contains(g.NoSecret, "needs to set an enable secret first") || !strings.Contains(l97VerdictText(g, cells), "Set an enable secret first.") {
		t.Fatalf("a remedy that holds is not recommended: %q", g.NoSecret)
	}
	// Fails: nothing recommends it, and the note says why.
	for _, id := range []string{"rm-wrong-stopped", "rm-right-stopped", "rm-empty-stopped", "rm-wrong-up"} {
		cells = bsCells("s-def-low-stopped")
		for i := range cells {
			if cells[i].ID == id {
				cells[i].Enable, cells[i].Prompts = "raised", 1
				if id == "rm-right-stopped" {
					cells[i].Enable = "refused"
				}
			}
		}
		g = gradeL97(l97Run{Platform: "iosxe", Cells: cells})
		text := l97VerdictText(g, cells)
		if g.Verdict != "PASS" {
			t.Errorf("%s: a failed remedy moved the row: %s %s", id, g.Verdict, g.Why)
		}
		if strings.Contains(g.NoSecret, "needs to set an enable secret first") || strings.Contains(text, "Set an enable secret first") {
			t.Errorf("%s: the note recommends a remedy that failed: %q / %q", id, g.NoSecret, text)
		}
		if id == "rm-right-stopped" {
			// A refused right secret: the console is closed, and the note says what was seen, in these words.
			if strings.Contains(g.NoSecret, "a secret does not close it") || strings.Contains(text, "a secret does not close it") {
				t.Errorf("a refused right secret is called not closing: %q / %q", g.NoSecret, text)
			}
			if !strings.Contains(g.NoSecret, "With the secret set, the right secret was refused (rm-right-stopped), so this note does not recommend setting an enable secret as the remedy.") ||
				!strings.Contains(text, "WARNING: with a secret set and no enable line, the right secret was refused (rm-right-stopped).") ||
				!strings.Contains(g.NoSecret, "rm-right-stopped: NOT USABLE (the right secret was refused, so `enable` can't be used on this console)") {
				t.Errorf("the refused right secret is not worded as agreed: %q / %q", g.NoSecret, text)
			}
			continue
		}
		if !strings.Contains(g.NoSecret, "a secret does not close it") || !strings.Contains(text, "a secret does not close it") {
			t.Errorf("%s: the note does not say a secret does not close it: %q / %q", id, g.NoSecret, text)
		}
		if strings.Contains(g.NoSecret, "NOT USABLE") {
			t.Errorf("%s: NOT USABLE is for the refused right secret only: %q", id, g.NoSecret)
		}
	}
	// Both kinds in one run: both sentences are printed, and the row line has no doubled full stop before a second WARNING.
	cells = bsCells("s-def-low-stopped")
	for i := range cells {
		switch cells[i].ID {
		case "rm-right-stopped":
			cells[i].Enable = "refused"
		case "rm-wrong-stopped":
			cells[i].Enable = "raised"
		}
	}
	g = gradeL97(l97Run{Platform: "iosxe", Cells: cells})
	text := l97VerdictText(g, cells)
	for _, want := range []string{"the right secret was refused (rm-right-stopped)", "a secret does not close it"} {
		if !strings.Contains(g.NoSecret, want) || !strings.Contains(text, want) {
			t.Errorf("both kinds: %q is missing: %q / %q", want, g.NoSecret, text)
		}
	}
	if strings.Contains(text, "..") || strings.Contains(g.NoSecret, "..") {
		t.Errorf("a doubled full stop: %q / %q", text, g.NoSecret)
	}
	// An opened cell and a failed remedy: the line still has no doubled full stop.
	cells = bsCells("s-new-low-stopped")
	for i := range cells {
		if cells[i].ID == "rm-wrong-stopped" {
			cells[i].Enable = "raised"
		}
	}
	g = gradeL97(l97Run{Platform: "iosxe", Cells: cells})
	if text = l97VerdictText(g, cells); strings.Contains(text, "..") || strings.Count(text, "WARNING") != 2 {
		t.Errorf("two warnings: %q", text)
	}
	// A failed remedy is in the note even when nothing else opened.
	cells = bsCells("")
	for i := range cells {
		if cells[i].ID == "rm-wrong-stopped" {
			cells[i].Enable = "raised"
		}
	}
	if g = gradeL97(l97Run{Platform: "iosxe", Cells: cells}); !strings.Contains(g.NoSecret, "a secret does not close it") {
		t.Errorf("a failed remedy with nothing else open: %q", g.NoSecret)
	}
}

// Partway through a new install: no secret, no enable line, the whole console block on, port49d stopped, the level-1
// account types `enable` on the console. Shown and named in the warning like s-def-*, and it moves no row.
func TestL97DefBCellDoesNotMoveTheRow(t *testing.T) {
	if !slices.Contains(l97XENoSecretIDs(), "s-defB-low-stopped") {
		t.Fatalf("ids %q", l97XENoSecretIDs())
	}
	cells := bsCells("s-defB-low-stopped")
	g := gradeL97(l97Run{Platform: "iosxe", Cells: cells})
	if g.Verdict != "PASS" {
		t.Fatalf("moved the row: %s %s", g.Verdict, g.Why)
	}
	text := l97VerdictText(g, cells)
	if !strings.Contains(text, "WARNING") || !strings.Contains(text, "s-defB-low-stopped") {
		t.Errorf("not named in the warning: %q", text)
	}
	if !strings.Contains(g.NoSecret, "the whole console block") {
		t.Errorf("which list: %q", g.NoSecret)
	}
	if !l96LowTypesEnable("s-defB-low-stopped", "def+Bs4") || !l96LowTypesEnable("rm-empty-stopped", "def") {
		t.Error("the cells must type enable")
	}
}

// What each remedy cell types: the wrong secret, the right one, or an empty answer.
func TestL97RemedyTypesWhatItsNameSays(t *testing.T) {
	for id, want := range map[string]string{"rm-wrong-stopped": "wrong", "rm-wrong-up": "wrong", "rm-right-stopped": "right", "rm-empty-stopped": "empty", "k-xe-right-stopped": "right", "k-xe-wrong-stopped": "wrong", "s-def-low-stopped": "wrong"} {
		if got := l97TypedKind(id); got != want {
			t.Errorf("%s types %q, want %q", id, got, want)
		}
	}
}

// After a block that would not come off, no later list, rm-* or k-xe-* cell runs: it would be labelled for a device that
// still has the block on. They are NOT MEASURED with previous_candidate_not_undone, and the secret still goes back.
func TestL97NoSecretStopsAfterABlockThatWillNotComeOff(t *testing.T) {
	x := &l96Env{}
	if got := x.l97NoSecretBlocked(); got != "" {
		t.Fatalf("a clean run is blocked: %q", got)
	}
	x.undoBad = "previous_candidate_not_undone"
	if got := x.l97NoSecretBlocked(); got != "previous_candidate_not_undone" {
		t.Fatalf("after a failed revert: %q", got)
	}
	x = &l96Env{halt: "admin_path_lost"}
	if got := x.l97NoSecretBlocked(); got != "admin_path_lost" {
		t.Fatalf("after a halt: %q", got)
	}
}
