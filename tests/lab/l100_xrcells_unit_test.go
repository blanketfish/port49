//go:build lab

package lab

import (
	"io"
	"strings"
	"testing"
	"time"
)

func l100FactsOf(o *l100Obs) string { return strings.Join(o.Facts, "; ") }

func wantFacts(t *testing.T, o *l100Obs, wants ...string) {
	t.Helper()
	got := l100FactsOf(o)
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("the facts lack %q: %s", w, got)
		}
	}
}

func noConsole(v *l100Env) {
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
}

// Cell C: every line accepted, the commit accepted, the read-back all.
func TestL100CellCPassesOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellC()
	o := v.cell100("C")
	if o == nil || o.Missing != "" || !o.OK {
		t.Fatalf("cell C did not pass: %+v", o)
	}
	if !r.aaaLogin() || !r.cmdAuth() {
		t.Errorf("the router's config does not hold the file: %v", r.running)
	}
	wantFacts(t, o, "the commit was accepted", "the config read back: all")
}

// A failed control stops the run: with a line refused, the commit fails and nothing reads back, so C does not pass and every
// other cell is NOT MEASURED.
func TestL100AFailedControlHaltsTheRun(t *testing.T) {
	v, r := fakeXREnv(t)
	r.refuseLine = "aaa accounting commands"
	r.failCommit = true
	v.run()
	if v.halted != "control_did_not_pass" {
		t.Fatalf("the run was not halted: %q", v.halted)
	}
	c := v.cell100("C")
	if c == nil || c.OK {
		t.Fatalf("C passed: %+v", c)
	}
	for _, id := range []string{"A", "B", "E1"} {
		if o := v.cell100(id); o == nil || o.Missing == "" {
			t.Errorf("cell %s was not marked NOT MEASURED after the failed control: %+v", id, o)
		}
	}
}

// A-undo stays in configuration mode after the commit, probes there, and types the undo there; the lists are gone afterwards, and
// the cell says who read that.
func TestL100CellAUndoStaysInConfigurationModeOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellOut("A-undo")
	o := v.cell100("A-undo")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	wantFacts(t, o, "a probe in the pasting session: refused_with_record")
	for _, s := range o.Steps {
		if strings.HasPrefix(s.Label, "probe ") && !strings.HasPrefix(s.Cmd, "do ") {
			t.Errorf("a probe was typed outside configuration mode: %+v", s)
		}
	}
	// The pasting session is still checked by port49, so the undo is refused; the cell says so and reads the config back.
	wantFacts(t, o, "undo line 1", "command authorization still on: true")
	if !r.cmdAuth() {
		t.Error("the undo went through although port49 refused it")
	}
	st := v.stepNamed(o, "undo 1")
	if st == nil || !st.deniedForTheSession() {
		t.Errorf("the undo line was not refused for the session with a port49 record: %+v", st)
	}
}

// If no refusal ever comes (a session opened before the lists is not checked), the undo is still tried: it is the way out.
func TestL100CellAUndoIsTriedWhenNoRefusalComes(t *testing.T) {
	v, r := fakeXREnv(t)
	r.unchecked = true
	v.cellOut("A-undo")
	o := v.cell100("A-undo")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	wantFacts(t, o, "a probe in the pasting session: "+l100RanWithoutRecord, "undo line 2", "command authorization still on: false")
	if r.cmdAuth() {
		t.Error("the undo that no one checked did not take the lists off")
	}
}

// ... and also when the router refuses the probe in its own words with no record.
func TestL100CellAUndoIsTriedWhenTheRouterRefusesByItself(t *testing.T) {
	v, r := fakeXREnv(t)
	r.localRefuse = true
	v.cellOut("A-undo")
	o := v.cell100("A-undo")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	wantFacts(t, o, "a probe in the pasting session: "+l100RefusedByRouter)
	if v.stepNamed(o, "undo 1") == nil {
		t.Error("no undo was typed after the router's own refusal")
	}
}

// A with a commit that fails: nothing was applied, so the cell is NOT MEASURED and says why.
func TestL100CellAIsNotMeasuredWhenTheCommitFails(t *testing.T) {
	v, r := fakeXREnv(t)
	r.failCommit = true
	v.cellOut("A")
	o := v.cell100("A")
	if o == nil || !strings.HasPrefix(o.Missing, "commit_not_accepted") {
		t.Fatalf("the cell was not marked not measured: %+v", o)
	}
}

func TestL100CellAGivesAPortUserAWayInOnAFakeXR(t *testing.T) {
	v, _ := fakeXREnv(t)
	noConsole(v)
	v.cellOut("A")
	o := v.cell100("A")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	var found bool
	for _, s := range o.Steps {
		if strings.HasPrefix(s.Label, "port49 user (") && s.Cmd == l100Probe {
			found = true
			if !s.asked() || s.denied() {
				t.Errorf("a port49 user's command must carry a permit record: %+v", s)
			}
		}
	}
	if !found {
		t.Error("no port49 user step")
	}
	if got := v.stepNamed(o, "after the router joined: configure"); got == nil {
		t.Error("the exec probes after the router joined were not typed")
	}
}

// A-roll: the session leaves configuration mode, the rollback is typed at the exec prompt, and the config is read back.
func TestL100CellARollOnAFakeXR(t *testing.T) {
	v, _ := fakeXREnv(t)
	v.cellOut("A-roll")
	o := v.cell100("A-roll")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	wantFacts(t, o, "`rollback configuration last 1` in the pasting session: refused", "command authorization still on: true")
}

// The probe is a command the lab allows: a refusal by a rule that names it is not taken for the session's refusal.
func TestL100ARefusalByALabRuleIsNotTheSessionsRefusal(t *testing.T) {
	st := l100Step{Records: []string{"authorize_command deny no_permit_dominates_deny"}}
	if st.deniedForTheSession() || !st.deniedByARule() {
		t.Errorf("%+v", st)
	}
	st = l100Step{Records: []string{"authorize_command deny context_missing"}}
	if !st.deniedForTheSession() || st.deniedByARule() {
		t.Errorf("%+v", st)
	}
	if l100Probe == "show clock" {
		t.Error("the probe is a command the lab denies to every user")
	}
}

// B on the fake: after the commit port49 refuses `end` too, and the cell keeps that as a step with the prompt.
func TestL100CellBKeepsEndAsAStepWhenPort49RefusesIt(t *testing.T) {
	v, _ := fakeXREnv(t)
	noConsole(v)
	v.cellB()
	o := v.cell100("B")
	if o == nil || o.Missing != "" {
		t.Fatalf("cell B did not run: %+v", o)
	}
	var end *l100Step
	for i := range o.Steps {
		if o.Steps[i].Label == "end" {
			end = &o.Steps[i]
		}
	}
	if end == nil || !strings.Contains(end.Prompt, "(config") || !end.denied() {
		t.Fatalf("`end` was not kept as a refused step with its prompt: %+v", end)
	}
	wantFacts(t, o, "`end` did not leave configuration mode", "after the commit, a probe in the pasting session: "+l100RefusedWithRecord)
}

// B-bad: the three views are asked for, which ones showed the bad line is worked out in code, the failed commit reads as refused,
// the config is "none", break-glass repairs it and the repair reads back as all.
func TestL100CellBBadOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellBBad()
	o := v.cell100("B-bad")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	if st := v.stepNamed(o, "commit"); st == nil || v.classifyLine(st.Said) != "refused" {
		t.Errorf("a failed commit must read as refused: %+v", st)
	}
	wantFacts(t, o, "the views that showed the bad line: `show configuration`", "asked a question", "the config read back after the bad commit: none",
		"the commit was accepted", "after the repair, by")
	if !r.aaaLogin() {
		t.Error("the repair did not put the file on the router")
	}
	views := 0
	for _, s := range o.Steps {
		if s.Label == "before the commit" {
			views++
		}
	}
	if views != 3 {
		t.Errorf("%d views before the commit, want 3", views)
	}
}

// The word that shows the bad line is found even when the step's text is long: the facts come from the words, not from the cut
// the note keeps.
func TestL100TheViewThatShowedTheBadLineIsWorkedOutFromTheWholeAnswer(t *testing.T) {
	long := strings.Repeat("aaa authentication login default group port49 local\n", 20) + " server <PORT49_1>"
	if len(long) < 300 {
		t.Fatal("the test text is not long enough to be cut")
	}
	if !strings.Contains(long, "<PORT49_1>") {
		t.Fatal("setup")
	}
	ev := l100Evidence(l100Obs{Steps: []l100Step{{Label: "v", Cmd: "show configuration", Said: long}}})
	if strings.Contains(ev, "<PORT49_1>") {
		t.Fatal("the evidence was expected to cut the text, so that the facts cannot come from it")
	}
}

func TestL100CellBCutOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellBCut()
	o := v.cell100("B-cut")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	if r.aaaLogin() {
		t.Error("a session closed before commit left AAA on the router")
	}
	wantFacts(t, o, "none")
}

// B1: the lockout is proved with a port49 record, the router leaves the inventory, break-glass undoes the file, the time is
// kept, and the config is read back.
func TestL100CellB1OnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellB1()
	o := v.cell100("B1")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	wantFacts(t, o, "the lockout, a probe in the pasting session after the commit: "+l100RefusedWithRecord, "the way out took", "command authorization still on: false")
	if r.cmdAuth() {
		t.Error("break-glass did not undo command authorization after the router left the inventory")
	}
}

// With no lockout recorded there is nothing to get out of: B1 is NOT MEASURED, not a success.
func TestL100CellB1IsNotMeasuredWithoutALockout(t *testing.T) {
	v, r := fakeXREnv(t)
	r.unchecked = true
	v.cellB1()
	o := v.cell100("B1")
	if o == nil || !strings.HasPrefix(o.Missing, "no_lockout_recorded") {
		t.Fatalf("the cell was not marked not measured: %+v", o)
	}
}

// F: the one write is accepted, the commit is accepted, and the file reads back all, by whoever can read it.
func TestL100CellFOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellF()
	o := v.cell100("F")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	if len(o.Lines) != 1 || o.Lines[0].Verdict != "accepted" {
		t.Errorf("the one write was not accepted: %+v", o.Lines)
	}
	wantFacts(t, o, "the commit was accepted", ": all")
	if !r.aaaLogin() {
		t.Error("the commit did not apply the file")
	}
}

func TestL100CellFIsNotMeasuredWhenTheCommitFails(t *testing.T) {
	v, r := fakeXREnv(t)
	r.failCommit = true
	v.cellF()
	o := v.cell100("F")
	if o == nil || !strings.HasPrefix(o.Missing, "commit_not_accepted") {
		t.Fatalf("%+v", o)
	}
}

// E1 to E4: judged after the timer by who can read the config, each with its first step proved.
func TestL100CellsEOnAFakeXR(t *testing.T) {
	for _, tc := range []struct {
		id      string
		wantOn  bool
		wantSay string
	}{
		{"E1", false, "break-glass reads the config: none"},
		{"E2", false, "break-glass reads the config: none"}, // break-glass is refused by port49 when it types `commit`: nobody confirmed
		{"E3", true, "port49 recorded a denial of the login"},
		{"E4", false, "break-glass reads the config: none"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			v, r := fakeXREnv(t)
			v.cellE(tc.id)
			o := v.cell100(tc.id)
			if o == nil || o.Missing != "" {
				t.Fatalf("the cell did not run: %+v", o)
			}
			if tc.id == "E1" {
				if len(r.helps) != 1 || r.helps[0] != "commit confirmed " {
					t.Errorf("the help was asked for as %q, want one `commit confirmed ` and no line ending", r.helps)
				}
				if st := v.stepNamed(o, "the help for commit confirmed"); st == nil || !strings.Contains(st.Said, "Commit confirmation timeout") {
					t.Errorf("the help's words were not kept: %+v", st)
				}
			}
			if got := r.aaaLogin(); got != tc.wantOn {
				t.Errorf("AAA on after the timer = %v, want %v (undone %d)", got, tc.wantOn, r.confirmUndone)
			}
			wantFacts(t, o, tc.wantSay)
		})
	}
}

// Each E cell needs an accepted commit confirmed, or it is NOT MEASURED (no revert is reported that never had a timer to run).
func TestL100CellEIsNotMeasuredWhenTheCommitConfirmedFails(t *testing.T) {
	v, r := fakeXREnv(t)
	r.failCommit = true
	v.cellE("E1")
	o := v.cell100("E1")
	if o == nil || !strings.HasPrefix(o.Missing, "commit_confirmed_not_accepted") {
		t.Fatalf("%+v", o)
	}
	if strings.Contains(l100FactsOf(o), "after the timer") {
		t.Errorf("a result after the timer was reported: %v", o.Facts)
	}
}

// ... and the lists must have been proved on during the trial: with a session the router never checks and no port49 login,
// nothing proves them.
func TestL100CellEIsNotMeasuredWhenTheListsAreNotProvedOn(t *testing.T) {
	v, r := fakeXREnv(t)
	r.unchecked = true
	r.noPortUsers = true
	v.cellE("E2")
	o := v.cell100("E2")
	if o == nil || !strings.HasPrefix(o.Missing, "lists_not_proved_on") {
		t.Fatalf("%+v", o)
	}
}

// A confirm typed after the timer is NOT MEASURED, not a refusal to blame on XR; no result after the timer is reported.
func TestL100CellsE2AndE3AreNotMeasuredWhenTheConfirmComesAfterTheTimer(t *testing.T) {
	for _, id := range []string{"E2", "E3"} {
		t.Run(id, func(t *testing.T) {
			v, _ := fakeXREnv(t)
			l100ConfirmTimer = 1500 * time.Millisecond
			old := l100BeforeConfirm
			l100BeforeConfirm = func() { time.Sleep(2 * time.Second) }
			t.Cleanup(func() { l100BeforeConfirm = old })
			v.cellE(id)
			o := v.cell100(id)
			if o == nil || !strings.HasPrefix(o.Missing, "confirm_typed_after_the_timer") {
				t.Fatalf("%+v", o)
			}
			if strings.Contains(l100FactsOf(o), "after the timer") {
				t.Errorf("a result after the timer was reported: %v", o.Facts)
			}
		})
	}
}

// The console and the note: the note opens with a line about the console, "not measured" only when cell S did not run.
func TestL100TheNoteOpensWithTheConsoleLine(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	v.cells = append(v.cells,
		l100Obs{ID: "S", Inventory: "in", Port49d: "running", Steps: []l100Step{{Label: "no AAA: break-glass on the console", Said: "session: ok", Answered: true}}},
		l100Obs{ID: "C", Inventory: "in", Port49d: "running"})
	v.finish100()
	out, err := v.n.render()
	if err != nil {
		t.Fatal(err)
	}
	if first := l100FirstFact(out); !strings.Contains(first, "The console was measured, on XRd 26.1.1 only, in cells S (") {
		t.Errorf("the first line names more or fewer cells than gave a console result: %q", first)
	}
	v.n.facts = nil
	v.cells = []l100Obs{{ID: "S", Missing: "console_not_reached: console_unreachable"}}
	v.finish100()
	out, err = v.n.render()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(l100FirstFact(out), "NOT MEASURED") || !strings.Contains(out, "does not test the XR block") {
		t.Errorf("the first line: %q", l100FirstFact(out))
	}
}

func l100FirstFact(note string) string {
	for _, ln := range strings.Split(note, "\n") {
		if strings.HasPrefix(ln, "- ") {
			return ln
		}
	}
	return ""
}

// The whole XR run on the fake: every cell is there, the note renders, and no secret is in it.
func TestL100WholeRunOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	v.run()
	out, err := v.n.render()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"S", "C", "A", "A-undo", "A-roll", "B", "B-bad", "B-cut", "B1", "F", "E1", "E2", "E3", "E4"} {
		if !strings.Contains(out, "| "+id+" | ") {
			t.Errorf("the note has no row for cell %s", id)
		}
	}
	if strings.Contains(out, "labsecret") {
		t.Error("the lab key is in the note")
	}
	if v.halted != "" {
		t.Errorf("the run was halted: %s", v.halted)
	}
	if strings.Contains(out, "refuses every XR login") || !strings.Contains(out, "XR then refuses every command") {
		t.Error("the note's policy-block sentence is not the measured one")
	}
	if !strings.Contains(out, "The console was measured, on XRd 26.1.1 only, in cells S, ") {
		t.Errorf("the first line does not name the cells that gave a console result")
	}
	if strings.Contains(out, "not measured while port49d answers ERROR") {
		t.Error("the console was tried on ERROR but the note says it was not")
	}
}

// A step the device never answered is not accepted: a save or a commit that said nothing is "no_answer", never a pass.
func TestL100AStepWithNoAnswerIsNotAccepted(t *testing.T) {
	v, _ := fakeXREnv(t)
	st := l100Step{Label: "save", Cmd: "copy running-config startup-config", Said: "no prompt within 3m0s"}
	if got := v.stepVerdict(st); got != "no_answer" {
		t.Errorf("a step with no answer graded %q", got)
	}
	if got := v.stepVerdict(l100Step{Said: "", Answered: true}); got != "accepted" {
		t.Errorf("an answered step with no words graded %q", got)
	}
	if got := v.stepVerdict(l100Step{Answered: false, Records: []string{"authorize_command deny context_missing"}}); got != "refused" {
		t.Errorf("a denied step graded %q", got)
	}
}

// In B-bad, when part of the file took effect and break-glass is refused in configuration mode, a port49 user's repair is tried and
// its result is in the cell.
func TestL100BBadTriesAPort49UsersRepairWhenBreakGlassCannot(t *testing.T) {
	v, r := fakeXREnv(t)
	l100AfterBadCommit = func(*l100Env) {
		r.mu.Lock()
		r.running = []string{"aaa authentication login default group port49 local", "aaa authorization commands default group port49 local"}
		r.mu.Unlock()
	}
	t.Cleanup(func() { l100AfterBadCommit = nil })
	v.cellBBad()
	o := v.cell100("B-bad")
	got := strings.Join(o.Facts, "; ")
	if !strings.Contains(got, "break-glass's repair: the pasting session could not enter configuration mode again") || !strings.Contains(got, "the port49 user's repair (break-glass could not): the commit was accepted") {
		t.Errorf("%s", got)
	}
}

// After an accepted undo, a new break-glass login is tried: the undo is a way out only if one works.
func TestL100AUndoIsFollowedByANewBreakGlassLogin(t *testing.T) {
	v, _ := fakeXREnv(t)
	v.cellB1()
	o := v.cell100("B1")
	got := strings.Join(o.Facts, "; ")
	if o.Missing != "" {
		t.Fatalf("the cell did not run: %s", o.Missing)
	}
	if !strings.Contains(got, "command authorization still on: false") || !strings.Contains(got, "after the undo, a new break-glass login ran") {
		t.Errorf("no new login after an accepted undo: %s", got)
	}
}
