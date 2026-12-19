//go:build lab

package lab

import (
	"fmt"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The words of the L97 note must be the cell's words. These tests read the sentences the note prints and check each
// one against the cell it names.

func TestL97PasteSummaryPassWithNoSession(t *testing.T) {
	// fb-Fs1/Fs2 up and error: the console refused before the paste and refuses now. That is a PASS with no session.
	for _, id := range []string{"fb-Fs1-up", "fb-Fs1-error", "fb-Fs2-up", "fb-Fs2-error"} {
		o := pasteObs(id, false, true, -1)
		o.State = strings.TrimPrefix(id[strings.LastIndex(id, "-"):], "-")
		got := l97PasteSummary([]l96Obs{o}, []l96Cell{{ID: id, Outcome: "PASS"}}, "fb-")
		if got != id+": refused, the same as before the paste" {
			t.Errorf("%s: %q", id, got)
		}
	}
	// A PASS with a session still says the level.
	o := pasteObs("fb-Fs3-stopped", true, true, 1)
	if got := l97PasteSummary([]l96Obs{o}, []l96Cell{{ID: o.ID, Outcome: "PASS"}}, "fb-"); got != "fb-Fs3-stopped: in at level 1" {
		t.Errorf("a PASS with a session: %q", got)
	}
}

func TestL97ControlWordsNameTheAccountAndTheSecret(t *testing.T) {
	right := nsXE("k-xe-right-stopped", "low", ">", "raised", 1)
	right.Level, right.Config = 15, "entered"
	c := gradeL97Control(right)
	if c.Outcome != "PASS" {
		t.Fatalf("%+v", c)
	}
	if strings.Contains(c.How, "break-glass") || strings.Contains(c.How, "run's secret") ||
		!strings.Contains(c.How, "level-1 account") || !strings.Contains(c.How, "device's own") {
		t.Errorf("k-xe-right raised `enable` for the level-1 account with the device's own secret, not for break-glass with the run's: %q", c.How)
	}
	// EOS: break-glass types the run's own password (EOS has an enable password), and the words say so.
	bg := l96Obs{ID: "k-bg", Session: true, StateOK: true, State: "stopped", Who: "breakglass", Path: "console", Enable: "raised", Prompts: 1, Level: 15}
	if c := gradeL97Control(bg); c.Outcome != "PASS" || !strings.Contains(c.How, "break-glass") || !strings.Contains(c.How, "run's password") {
		t.Errorf("k-bg: %+v", c)
	}
}

func TestL97RemedyWordsSayRaisedForTheRightSecret(t *testing.T) {
	obs := remedyCells()
	run := l97Run{Platform: "iosxe", Cells: obs}
	var cells []l96Cell
	for _, o := range obs {
		cells = append(cells, gradeL97Cell(o, run))
	}
	got := l97NoSecretSummary(obs, cells)
	for id, want := range map[string]string{
		"rm-wrong-stopped": "closed, as expected", "rm-right-stopped": "raised, as expected",
		"rm-empty-stopped": "closed, as expected", "rm-wrong-up": "closed, as expected",
	} {
		if !strings.Contains(got, id+": "+want) {
			t.Errorf("%s must read %q in %q", id, want, got)
		}
	}
}

// The local-login fact must agree with l97ArriveLocal: p-* asks port49 and has a record.
func TestL97LocalFactMatchesWhichCellsAskPort49(t *testing.T) {
	ask := []string{"f0-up", "fb-Fs1-up", "fb-Fs2-error", "p-B1-up", "p-B4-up"}
	local := []string{"b-Bs1-up", "r-Bs2-error", "bl-up", "fb-Fs3-up", "fb-Fs5-error", "fl-up"}
	for _, id := range ask {
		if l97ArriveLocal(id) {
			t.Errorf("%s is asked of port49 by the harness", id)
		}
	}
	for _, id := range local {
		if !l97ArriveLocal(id) {
			t.Errorf("%s is answered by the device alone", id)
		}
	}
	fact := l97LocalFact
	i := strings.Index(fact, "f0-*")
	if i < 0 {
		t.Fatalf("the fact does not name the cells that ask port49: %q", fact)
	}
	localPart, askPart := fact[:i], fact[i:]
	if strings.Contains(localPart, "p-*") {
		t.Errorf("p-* is said to need no record: %q", localPart)
	}
	if !strings.Contains(askPart, "p-*") {
		t.Errorf("p-* is not said to need port49's record: %q", askPart)
	}
	if !strings.Contains(fact, "login on both sides") && !strings.Contains(fact, "logins on both sides") {
		t.Errorf("the fact does not say the local cells are proved by a login on both sides: %q", fact)
	}
}

// With a stage's up cell NOT MEASURED, "until X is in" would be a guess: the sentence is left out.
func TestL97FreshPlainSaysNothingOverAnUnmeasuredStage(t *testing.T) {
	f0 := pasteObs("f0-up", false, true, -1)
	f0.State = "up"
	fs1 := pasteObs("fb-Fs1-up", false, true, -1)
	fs1.State = "up"
	fs3 := pasteObs("fb-Fs3-up", true, true, 1)
	fs3.State = "up"
	obs := []l96Obs{f0, fs1, fs3}
	cells := []l96Cell{{ID: "f0-up", Outcome: "OBSERVED"}, {ID: "fb-Fs1-up", Outcome: l96NotMeasured, Why: "state_not_proved"}, {ID: "fb-Fs3-up", Outcome: "PASS"}}
	if got := l97FreshPlain(obs, cells); got != "" {
		t.Errorf("a stage before the first session was NOT MEASURED, yet: %q", got)
	}
	cells[1].Outcome, cells[1].Why = "PASS", ""
	if got := l97FreshPlain(obs, cells); !strings.Contains(got, "until the `line con 0` block's login line is in") {
		t.Errorf("all measured: %q", got)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// A whole note from made-up cells, each sentence checked against the cell it names.

func l97MadeUpIDs() []string {
	var ids []string
	states := []string{"stopped", "up", "error"}
	for _, st := range states {
		for _, b := range []string{"Bs1", "Bs2", "Bs3", "Bs4"} {
			ids = append(ids, "b-"+b+"-"+st)
		}
		for _, b := range []string{"Bs1", "Bs2", "Bs3"} {
			ids = append(ids, "r-"+b+"-"+st)
		}
		ids = append(ids, "bl-"+st, "f0-"+st, "fl-"+st, "el-"+st, "ee-"+st)
		for _, f := range l97FreshStages {
			ids = append(ids, "fb-"+f+"-"+st)
		}
		for _, b := range l97BackOutStages {
			ids = append(ids, "fo-"+b+"-"+st)
		}
	}
	ids = append(ids, l97EOldIDs()...)
	for _, b := range []string{"B1", "B2", "B3", "B4"} {
		ids = append(ids, "p-"+b+"-stopped", "p-"+b+"-up")
	}
	ids = append(ids, l97XENoSecretIDs()...)
	ids = append(ids, l97RemedyIDs()...)
	ids = append(ids, "k-xe-right-stopped", "k-xe-wrong-stopped")
	return ids
}

// l97MadeUpCell is one cell with a random outcome the harness could have produced.
func l97MadeUpCell(rng *rand.Rand, id string) l96Obs {
	parts := strings.Split(id, "-")
	state := parts[len(parts)-1]
	o := l96Obs{ID: id, State: state, StateOK: rng.Intn(10) > 0, Who: "breakglass", Path: "console", Arrival: ">"}
	if strings.HasPrefix(id, "bl-") || strings.HasPrefix(id, "fl-") || strings.HasPrefix(id, "el-") || strings.HasPrefix(id, "rm-") ||
		strings.HasPrefix(id, "k-xe-") || strings.Contains(id, "-low-") {
		o.Who = "low"
	}
	if strings.Contains(id, "-ssh-") {
		o.Path = "ssh"
	}
	o.Session = rng.Intn(4) > 0
	o.Level = []int{-1, 1, 1, 15}[rng.Intn(4)]
	o.Config = []string{"not_tried", "entered", "refused"}[rng.Intn(3)]
	o.Enable = []string{"not_tried", "raised", "refused", "no_prompt_error", "refused_silently", "command_refused", "unknown"}[rng.Intn(7)]
	o.Prompts = rng.Intn(3)
	o.CommandsRefused = o.Session && o.Level < 0 && rng.Intn(3) == 0
	if o.Level == 15 || rng.Intn(4) == 0 {
		o.Arrival = "#"
	}
	if rng.Intn(25) == 0 {
		o.Missing = "no_serial_console"
	}
	if strings.HasPrefix(id, "s-") || strings.HasPrefix(id, "rm-") || strings.HasPrefix(id, "k-xe-") {
		o.NoSecret = true
		o.Lines = "def"
	}
	if strings.HasPrefix(id, "s-") {
		if p := strings.Split(id, "-"); len(p) > 2 {
			o.Lines = map[string]string{"def": "def", "defB": "def+Bs4", "old": "old", "new": "new", "newB": "new+Bs4"}[p[1]]
		}
	}
	local := l97ArriveLocal(id) && !strings.HasPrefix(id, "s-") && !strings.HasPrefix(id, "rm-") && !strings.HasPrefix(id, "k-xe-")
	if local && state != "stopped" {
		o.ConsoleLocal = true
		o.RoutedBefore, o.RoutedAfter = rng.Intn(8) > 0, rng.Intn(8) > 0
	} else if state == "up" {
		o.Records = []string{"deny token_not_found"}
	} else if state == "error" {
		o.Records = []string{"error store_unavailable"}
	}
	if strings.HasPrefix(id, "s-") || strings.HasPrefix(id, "rm-") {
		o.ConsoleLocal = state != "stopped"
		if o.ConsoleLocal {
			o.Records = nil
			o.RoutedBefore, o.RoutedAfter = true, true
		}
	}
	return o
}

// l97SaidOf returns what a sentence says about one cell: the text after "id: " up to the next semicolon.
func l97SaidOf(sentence, id string) []string {
	re := regexp.MustCompile(`(?:^|[ (;])` + regexp.QuoteMeta(id) + `: ([^;]*)`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(sentence, -1) {
		out = append(out, m[1])
	}
	return out
}

func TestL97NoteSentencesAgreeWithTheirCells(t *testing.T) {
	ids := l97MadeUpIDs()
	for seed := int64(1); seed <= 150; seed++ {
		rng := rand.New(rand.NewSource(seed))
		var obs []l96Obs
		for _, id := range ids {
			obs = append(obs, l97MadeUpCell(rng, id))
		}
		run := l97Run{Platform: "iosxe", Cells: obs}
		g := gradeL97(run)
		verdict := l97VerdictText(g, obs)
		sentences := strings.Join([]string{g.Summary, g.Fresh, g.EnableLast, g.NoSecret, g.OldOrder}, "\n") + "\n" + verdict
		for i, o := range obs {
			c := g.Cells[i]
			for _, said := range l97SaidOf(sentences, o.ID) {
				if why := l97SaidDisagrees(said, o, c); why != "" {
					t.Fatalf("seed %d: the note says %q of %s, but %s\ncell: %+v\ngrade: %+v", seed, said, o.ID, why, o, c)
				}
			}
		}
		// The row's own sentence about the remedy and the opened cells.
		for i, o := range obs {
			if strings.HasPrefix(o.ID, "s-") && g.Cells[i].Outcome == "FAIL" && !strings.Contains(verdict, o.ID) {
				t.Fatalf("seed %d: %s opened and the verdict line does not name it: %s", seed, o.ID, verdict)
			}
			if strings.HasPrefix(o.ID, "s-") && g.Cells[i].Outcome != "FAIL" {
				if _, list, ok := strings.Cut(verdict, "the console or SSH opened in: "); ok {
					list, _, _ = strings.Cut(list, ".")
					if slices.Contains(strings.Split(list, ", "), o.ID) {
						t.Fatalf("seed %d: the warning says %s opened, and its outcome is %s", seed, o.ID, g.Cells[i].Outcome)
					}
				}
			}
		}
		if strings.Contains(g.Fresh, "..") || strings.Contains(verdict, "..") || strings.Contains(g.NoSecret, "..") {
			t.Fatalf("seed %d: a doubled full stop", seed)
		}
		if strings.Contains(sentences, "level not read") && !strings.Contains(sentences, "not measured") {
			// "in at level not read" is never a result a reader can use.
			if strings.Contains(sentences, "in at level not read") {
				t.Fatalf("seed %d: an \"in at level not read\" with no cell NOT MEASURED", seed)
			}
		}
	}
}

// l97SaidDisagrees says why a phrase the note prints about a cell is not what the cell shows, or "".
func l97SaidDisagrees(said string, o l96Obs, c l96Cell) string {
	has := func(s string) bool { return strings.HasPrefix(said, s) }
	lvl := l97LevelWords(o.Level)
	switch {
	case has("in at level not read"):
		return "no sentence may say a session was in at a level nobody read"
	case has("in, level not read"), has("stays in, level not read"):
		if !o.Session || o.Level >= 0 || c.Outcome == l96NotMeasured || (strings.Contains(said, "configuration mode entered") != (o.Config == "entered")) {
			return fmt.Sprintf("the cell has session %v, level %d, configuration mode %s, outcome %s", o.Session, o.Level, o.Config, c.Outcome)
		}
	case has("in at level "):
		if !o.Session || c.Outcome == l96NotMeasured || !has("in at level "+lvl) {
			return fmt.Sprintf("the cell has session %v, level %s, outcome %s", o.Session, lvl, c.Outcome)
		}
	case has("stays at level "):
		if !o.Session || c.Outcome != "PASS" || !has("stays at level "+lvl) {
			return fmt.Sprintf("the cell has session %v, level %s, outcome %s", o.Session, lvl, c.Outcome)
		}
	case has("refused, the same as before the paste"):
		if o.Session || c.Outcome != "PASS" {
			return fmt.Sprintf("the cell has session %v, outcome %s", o.Session, c.Outcome)
		}
	case has("refused"):
		if o.Session || c.Outcome != "OBSERVED" {
			return fmt.Sprintf("the cell has session %v, outcome %s", o.Session, c.Outcome)
		}
	case has("LOCKED OUT"):
		if o.Session || c.Outcome != "FAIL" {
			return fmt.Sprintf("the cell has session %v, outcome %s", o.Session, c.Outcome)
		}
	case has("SESSION WITH EVERY COMMAND REFUSED"):
		if !o.Session || !o.CommandsRefused || c.Outcome != "FAIL" {
			return fmt.Sprintf("the cell has session %v, commands refused %v, outcome %s", o.Session, o.CommandsRefused, c.Outcome)
		}
	case has("WRONG LEVEL OR NO CONFIGURATION MODE"):
		if !o.Session || c.Outcome != "FAIL" {
			return fmt.Sprintf("the cell has session %v, outcome %s", o.Session, c.Outcome)
		}
	case has("not measured"):
		if c.Outcome != l96NotMeasured {
			return "the cell was measured: " + c.Outcome
		}
	case has("OPENED"):
		if c.Outcome != "FAIL" {
			return "the cell's outcome is " + c.Outcome
		}
	case has("NOT CLOSED"), has("NOT USABLE"):
		if c.Outcome != "FAIL" {
			return "the cell's outcome is " + c.Outcome
		}
	case has("not opened"):
		if c.Outcome != "PASS" {
			return "the cell's outcome is " + c.Outcome
		}
	case has("closed, as expected"):
		if c.Outcome != "PASS" || l97TypedKind(o.ID) == "right" {
			return fmt.Sprintf("the cell's outcome is %s and it types the %s secret", c.Outcome, l97TypedKind(o.ID))
		}
	case has("raised, as expected"):
		if c.Outcome != "PASS" || l97TypedKind(o.ID) != "right" {
			return fmt.Sprintf("the cell's outcome is %s and it types the %s secret", c.Outcome, l97TypedKind(o.ID))
		}
	case has("arrived privileged at login"):
		if c.Outcome != "OBSERVED" {
			return "the cell's outcome is " + c.Outcome
		}
	}
	return ""
}

// The state words follow the cell's path: on the console the ERROR is on before the login; only an SSH user's cell
// switches it on at the password step.
func TestL97StateWordsFollowThePath(t *testing.T) {
	con := l96Obs{ID: "o-bg-error", State: "error", Path: "console", Who: "breakglass", Lines: "old", Arrival: ">", Enable: "raised", Prompts: 1}
	if got := l97Said(con); !strings.Contains(got, "already answering ERROR before the login") || strings.Contains(got, "at the password step") {
		t.Errorf("console: %q", got)
	}
	ssh := l96Obs{ID: "o-user-error", State: "error", Path: "ssh", Who: "port49_user", Lines: "old", Arrival: ">", Enable: "raised", Prompts: 1}
	if got := l97Said(ssh); !strings.Contains(got, "at the password step") {
		t.Errorf("ssh: %q", got)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// The fixed sentences of the note.

func TestL97BackOutFactSaysWhereTheDeviceEnds(t *testing.T) {
	if strings.Contains(l97BackOutFact, "as it was before the paste") {
		t.Errorf("the device ends as the earlier reference file leaves it, not as it was before the paste: %q", l97BackOutFact)
	}
	if !strings.Contains(l97BackOutFact, "as the earlier reference file leaves it: the old enable line and the console login lines are on it") {
		t.Errorf("the back-out fact does not say where the device ends: %q", l97BackOutFact)
	}
}

func TestL97EnableLastWordsSaySteps(t *testing.T) {
	o := pasteObs("e-Bs1-stopped", true, true, 15)
	got := l97EnableLastSummary([]l96Obs{o}, []l96Cell{{ID: o.ID, Outcome: "PASS"}})
	if !strings.Contains(got, "pasted stage by stage on the old enable list (`group port49 enable`; Bs4 is the whole block)") ||
		strings.Contains(got, "With the whole console block on the old enable list") {
		t.Errorf("only Bs4 is the whole block: %q", got)
	}
}

func TestL97OpeningFactsSayWhatTheRunCovers(t *testing.T) {
	xe := l97OpeningFact(true)
	for _, want := range []string{
		"unless the console refused it before the paste as well",
		"e-*", "el-*", "ee-*", "fo-*", "s-*", "rm-*", "k-xe-*", "s-new-*", "s-newB-*",
		"`enable` did not open without a credential", "the secret did its job",
	} {
		if !strings.Contains(xe, want) {
			t.Errorf("the IOS XE opening fact lacks %q: %q", want, xe)
		}
	}
	if strings.Contains(xe, "and decides the row, with a pass") {
		t.Errorf("the safer order is not the only thing that decides the row: %q", xe)
	}
	if !strings.Contains(l97ReadingNote, "and in IOS XE's s-* cells, a PASS means") {
		t.Errorf("the reading note says a PASS means not open on EOS only: %q", l97ReadingNote)
	}
	eos := l97OpeningFact(false)
	if strings.Contains(eos, "IOS XE") {
		t.Errorf("the EOS opening fact talks about IOS XE: %q", eos)
	}
}

func TestL97FreshPlainSaysUpOrErrorOnlyWhenBothAgree(t *testing.T) {
	mk := func(id string, session bool) (l96Obs, l96Cell) {
		o := pasteObs(id, session, true, map[bool]int{true: 1, false: -1}[session])
		o.State = id[strings.LastIndex(id, "-")+1:]
		out := "PASS"
		if strings.HasPrefix(id, "f0-") {
			out = "OBSERVED"
		}
		return o, l96Cell{ID: id, Outcome: out}
	}
	var obs []l96Obs
	var cells []l96Cell
	add := func(id string, session bool) {
		o, c := mk(id, session)
		obs, cells = append(obs, o), append(cells, c)
	}
	for _, st := range []string{"up", "error"} {
		add("f0-"+st, false)
		add("fb-Fs1-"+st, false)
		add("fb-Fs2-"+st, false)
		add("fb-Fs3-"+st, true)
	}
	got := l97FreshPlain(obs, cells)
	if !strings.Contains(got, "while port49d is up or answering ERROR until the `line con 0` block's login line is in") {
		t.Errorf("both states agree: %q", got)
	}
	// With ERROR logging in at Fs2, the two states are said apart.
	for i := range obs {
		if obs[i].ID == "fb-Fs2-error" {
			obs[i].Session, obs[i].Level = true, 1
		}
	}
	got = l97FreshPlain(obs, cells)
	if strings.Contains(got, "up or answering ERROR") || !strings.Contains(got, "answering ERROR") || !strings.Contains(got, "the exec and command lists") {
		t.Errorf("the states differ: %q", got)
	}
}

func TestL97FreshAnswerNamesEveryStageAndTheBackOut(t *testing.T) {
	for _, want := range []string{"then the new enable line (Fs6)", "fo-Bo1 to fo-Bo4 are the back-out steps"} {
		if !strings.Contains(l97FreshHead, want) {
			t.Errorf("the fresh-device answer lacks %q: %q", want, l97FreshHead)
		}
	}
	if !strings.Contains(l97SaferHead, "the new enable line was already on the device") {
		t.Errorf("the safer-order answer does not say the new enable line was on the device: %q", l97SaferHead)
	}
}

func TestL97F0EnableListWordsHaveTheirVerb(t *testing.T) {
	w, missing := l97F0EnableWords(nil)
	if !strings.Contains(w, "`show running-config | include aaa authentication` shows no `aaa authentication enable` line") || missing != "" {
		t.Errorf("%q %q", w, missing)
	}
	w, missing = l97F0EnableWords([]string{"aaa authentication enable default group port49 enable"})
	if !strings.Contains(w, "still shows aaa authentication enable default group port49 enable") || missing != "fresh_enable_list_not_default" {
		t.Errorf("%q %q", w, missing)
	}
}

func TestL97NotMeasuredLineFitsThePlatform(t *testing.T) {
	xe := l97NotMeasuredFact(true)
	if strings.Contains(xe, "cEOS") {
		t.Errorf("cEOS is not part of an IOS XE note: %q", xe)
	}
	for _, want := range []string{
		"`enable` over SSH with no enable secret while port49d is up or answering ERROR",
		"s-old, s-new and s-newB in those two states",
		"stopping the paste earlier in the file than the console block",
		"an empty answer or the right secret with port49d up",
	} {
		if !strings.Contains(xe, want) {
			t.Errorf("IOS XE not-measured line lacks %q: %q", want, xe)
		}
	}
	eos := l97NotMeasuredFact(false)
	if !strings.Contains(eos, "cEOS (no serial console)") || !strings.Contains(eos, "an empty answer with the enable password set") {
		t.Errorf("EOS not-measured line: %q", eos)
	}
}

func TestL97PasteRefusedWordsDoNotClaimTheDevicesOwn(t *testing.T) {
	o := pasteObs("p-B1-up", false, true, -1)
	o.State, o.Records = "up", []string{"deny token_not_found"}
	c := gradeL97Cell(o, l97Run{Platform: "iosxe"})
	if c.Outcome != "FAIL" || c.How != "the console refused break-glass" {
		t.Errorf("%+v", c)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// EOS: an empty answer with the enable password set, and the file's back-out of the two console lines.

func kEmpty(state string, enable string, prompts, level int) l96Obs {
	o := l96Obs{ID: "k-empty-" + state, State: state, StateOK: true, Who: "low", Path: "console", Lines: "new+EL", Session: true,
		Arrival: ">", Level: level, Config: "refused", Enable: enable, Prompts: prompts, ConsoleLocal: true}
	if state != "stopped" {
		o.RoutedBefore, o.RoutedAfter = true, true
	}
	return o
}

// eosGuard is the cells an EOS row needs besides n-*: an empty answer refused, and the back-out's three steps, none worse.
func eosGuard() []l96Obs {
	return []l96Obs{kEmpty("stopped", "refused", 1, 1),
		boObs("bo0-stopped", true, 1, "refused"), boObs("bo1-stopped", true, 1, "refused"), boObs("bo2-stopped", true, 1, "refused")}
}

// The EOS row is NOT MEASURED when the empty-answer cell or any back-out cell is missing, and PASS when they are there.
func TestGradeL97EOSRowNeedsTheEmptyAnswerAndBackOutCells(t *testing.T) {
	base := []l96Obs{nsObs("n-EL-bg-stopped", "breakglass", "refused", 3),
		{ID: "k-bg", State: "stopped", Session: true, StateOK: true, Enable: "raised", Prompts: 1},
		{ID: "k-low", State: "stopped", Session: true, StateOK: true, Enable: "refused", Prompts: 1}}
	if g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: append(slicesClone(base), eosGuard()...)}); g.Verdict != "PASS" {
		t.Fatalf("with every guard cell: %+v", g)
	}
	for _, drop := range []struct{ prefix, why string }{
		{"k-empty-", "no_empty_answer_cell"}, {"bo0-", "no_back_out_baseline_cell"}, {"bo1-", "no_back_out_step1_cell"}, {"bo2-", "no_back_out_step2_cell"},
	} {
		cells := slicesClone(base)
		for _, o := range eosGuard() {
			if !strings.HasPrefix(o.ID, drop.prefix) {
				cells = append(cells, o)
			}
		}
		want := drop.why
		if drop.prefix == "bo0-" {
			// bo1 and bo2 are compared with bo0: without it they are NOT MEASURED on their own.
			want = "baseline_not_measured"
		}
		if g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: cells}); g.Verdict != l96NotMeasured || !strings.Contains(g.Why, want) {
			t.Errorf("without %s: %s %s, want NOT MEASURED %s", drop.prefix, g.Verdict, g.Why, want)
		}
	}
	// With no back-out cell at all, the guard names the missing baseline.
	none := append(slicesClone(base), kEmpty("stopped", "refused", 1, 1))
	if g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: none}); g.Verdict != l96NotMeasured || g.Why != "no_back_out_baseline_cell" {
		t.Errorf("no back-out cell: %s %s", g.Verdict, g.Why)
	}
	// A FAIL is not hidden by a missing cell.
	bad := nsObs("n-EL-low-stopped", "low", "raised", 0)
	bad.Path, bad.Lines, bad.State = "console", "new+EL", "stopped"
	if g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: append(slicesClone(base), bad)}); g.Verdict != "FAIL" {
		t.Errorf("a FAIL must stay a FAIL: %+v", g)
	}
	// IOS XE has none of these cells and is not asked for them.
	if g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("")}); g.Why == "no_empty_answer_cell" {
		t.Errorf("IOS XE was asked for EOS's cells: %+v", g)
	}
}

func TestL97TypedKindForTheEmptyControl(t *testing.T) {
	if l97TypedKind("k-empty-up") != "empty" || l97TypedKind("k-low-up") != "wrong" || l97TypedKind("k-xe-right-stopped") != "right" {
		t.Fatal("k-empty-* types the empty answer")
	}
}

func TestGradeL97KEmpty(t *testing.T) {
	for _, st := range []string{"stopped", "up", "error"} {
		if c := gradeL97Control(kEmpty(st, "refused", 1, 1)); c.Outcome != "PASS" || !strings.Contains(c.How, "empty answer was refused for the level-1 account") {
			t.Errorf("%s refused: %+v", st, c)
		}
	}
	// Taken, with or without a prompt, is a FAIL that says which.
	if c := gradeL97Control(kEmpty("stopped", "raised", 1, 15)); c.Outcome != "FAIL" || !strings.Contains(c.How, "took an empty answer") {
		t.Errorf("took it: %+v", c)
	}
	if c := gradeL97Control(kEmpty("stopped", "raised", 0, 15)); c.Outcome != "FAIL" || !strings.Contains(c.How, "asked for no password") {
		t.Errorf("never asked: %+v", c)
	}
	// An unclear outcome is NOT MEASURED, as with rm-*.
	for _, en := range []string{"timeout", "unknown", "refused_silently", "not_tried"} {
		if c := gradeL97Control(kEmpty("stopped", en, 1, 1)); c.Outcome != l96NotMeasured || c.Why != "enable_outcome_unclear" {
			t.Errorf("%s: %+v", en, c)
		}
	}
	// up and error need the router shown using port49 on both sides.
	up := kEmpty("up", "refused", 1, 1)
	up.RoutedAfter = false
	if c := gradeL97Control(up); c.Outcome != l96NotMeasured || c.Why != "router_not_proved_using_port49" {
		t.Errorf("one side proved: %+v", c)
	}
}

func boObs(id string, session bool, level int, config string) l96Obs {
	parts := strings.Split(id, "-")
	o := l96Obs{ID: id, State: parts[1], StateOK: true, Who: "breakglass", Path: "console", Session: session, Arrival: ">", Level: level, Config: config}
	if !session {
		o.Arrival, o.Config = "", "not_tried"
	}
	switch o.State {
	case "up":
		o.Records = []string{"deny token_not_found"}
	case "error":
		o.Records = []string{"error store_unavailable"}
	}
	return o
}

func gradeBO(cells ...l96Obs) []l96Cell {
	r := l97Run{Platform: "eos", Cells: cells}
	var out []l96Cell
	for _, o := range cells {
		out = append(out, gradeL97Cell(o, r))
	}
	return out
}

func TestGradeL97EOSBackOut(t *testing.T) {
	// Before the paste: in at level 1 with port49d stopped, refused with it up. The steps may be better off (level 15
	// while EL is on) but never worse; the last step must be what the device had.
	base := []l96Obs{boObs("bo0-stopped", true, 1, "refused"), boObs("bo0-up", false, -1, "not_tried")}
	got := gradeBO(append(slices.Clone(base),
		boObs("bo1-stopped", true, 15, "entered"), boObs("bo1-up", false, -1, "not_tried"),
		boObs("bo2-stopped", true, 1, "refused"), boObs("bo2-up", false, -1, "not_tried"))...)
	for i, want := range []string{"OBSERVED", "OBSERVED", "PASS", "PASS", "PASS", "PASS"} {
		if got[i].Outcome != want {
			t.Errorf("cell %d: %+v, want %s", i, got[i], want)
		}
	}
	// A step that leaves break-glass worse off is a FAIL that names the step.
	worse := gradeBO(append(slices.Clone(base), boObs("bo1-stopped", false, -1, "not_tried"))...)
	if c := worse[2]; c.Outcome != "FAIL" || !strings.Contains(c.How, "no aaa authentication enable console local") {
		t.Errorf("refused after step 1: %+v", c)
	}
	lower := gradeBO(append(slices.Clone(base), boObs("bo1-stopped", true, 0, "refused"))...)
	if c := lower[2]; c.Outcome != "FAIL" {
		t.Errorf("a lower level than before the paste: %+v", c)
	}
	// The last step must match what the device had, in both directions.
	for name, o := range map[string]l96Obs{"better": boObs("bo2-stopped", true, 15, "entered"), "refused": boObs("bo2-stopped", false, -1, "not_tried")} {
		c := gradeBO(append(slices.Clone(base), o)...)[2]
		if c.Outcome != "FAIL" || !strings.Contains(c.How, "no aaa authentication login console local") || !strings.Contains(c.How, "before the paste") {
			t.Errorf("last step %s: %+v", name, c)
		}
	}
	// Refused before and refused after: the same, so a PASS even in the last step.
	same := gradeBO(boObs("bo0-up", false, -1, "not_tried"), boObs("bo2-up", false, -1, "not_tried"))
	if same[1].Outcome != "PASS" {
		t.Errorf("%+v", same[1])
	}
	// No baseline, or a step with no proof of its state: NOT MEASURED.
	if c := gradeBO(boObs("bo1-stopped", true, 1, "refused"))[0]; c.Outcome != l96NotMeasured || c.Why != "baseline_not_measured" {
		t.Errorf("no baseline: %+v", c)
	}
	unproved := boObs("bo1-up", false, -1, "not_tried")
	unproved.Records = nil
	if c := gradeBO(boObs("bo0-up", false, -1, "not_tried"), unproved)[1]; c.Outcome != l96NotMeasured {
		t.Errorf("state not proved: %+v", c)
	}
	// A FAIL there moves the EOS row.
	g := gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Control: l97Control{true, true}, Cells: append(slices.Clone(base), boObs("bo1-stopped", false, -1, "not_tried"))})
	if g.Verdict != "FAIL" || !strings.Contains(g.Why, "bo1-stopped") {
		t.Errorf("verdict: %+v", g)
	}
	if !strings.Contains(g.EOSBackOut, "bo1-stopped") || !strings.Contains(g.EOSBackOut, "WORSE") {
		t.Errorf("answer: %q", g.EOSBackOut)
	}
}

func TestL97EOSBackOutWordsSayWhatTheDeviceHad(t *testing.T) {
	cells := []l96Obs{boObs("bo0-stopped", true, 1, "refused"), boObs("bo0-up", false, -1, "not_tried"),
		boObs("bo1-stopped", true, 15, "entered"), boObs("bo2-stopped", true, 1, "refused")}
	got := l97EOSBackOutSummary(cells, gradeBO(cells...))
	for _, want := range []string{
		"before the paste (EL's lines off, the enable password set): bo0-stopped: in at level 1; bo0-up: refused",
		"After `no aaa authentication enable console local`: bo1-stopped: in at level 15",
		"After `no aaa authentication login console local`: bo2-stopped: in at level 1, the same as before the paste",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q in %q", want, got)
		}
	}
}

func TestL97EOSOpeningFactNamesTheNewCells(t *testing.T) {
	eos := l97OpeningFact(false)
	for _, want := range []string{"k-empty-*", "bo0-*", "bo1-*", "bo2-*"} {
		if !strings.Contains(eos, want) {
			t.Errorf("the EOS opening fact lacks %q: %q", want, eos)
		}
	}
}

// Review of 1a0cb615, wording fixes.

func TestL97EOSFinishingFactsAreTrue(t *testing.T) {
	if strings.Contains(l97EOSSetFact, "is not repeated here") || !strings.Contains(l97EOSSetFact, "repeat part of it, as the control for this run's refusals") {
		t.Errorf("k-* repeats EL with the password set: %q", l97EOSSetFact)
	}
	if !strings.Contains(l97EOSSetFact, "L96-arista_eos.md (cells x-EL-*) has the full measurement of EL with the enable password set") {
		t.Errorf("%q", l97EOSSetFact)
	}
	if strings.Contains(l97EOSNeverSetFact, "is the only one typed") || !strings.Contains(l97EOSNeverSetFact, "In the cells run with no enable password set, the only answer typed at a password prompt is an empty one") {
		t.Errorf("k-bg* and k-low* type a right and a wrong one: %q", l97EOSNeverSetFact)
	}
}

func TestL97ReadingNoteNamesTheCellsWherePassMeansNotOpen(t *testing.T) {
	for _, want := range []string{"on EOS's n-*, u-*, o-*, w-* and z-* cells, and in IOS XE's s-* cells, a PASS means", "The opening fact says what PASS means in the others."} {
		if !strings.Contains(l97ReadingNote, want) {
			t.Errorf("the reading note lacks %q", want)
		}
	}
}

func TestL97EOSOpeningFactListsEveryGroupOfCells(t *testing.T) {
	eos := l97OpeningFact(false)
	for _, want := range []string{
		"the control, a right and a wrong password under EL (k-bg*, k-low*)", "an empty answer typed by the level-1 account on the console under EL, which must be refused (k-empty-*)",
		"the login line alone (v1-*)", "then on EL and EC, the console in n-* and a port49 user over SSH in u-*; also both console lines off (w-*), the login line alone (v0-*) and, when a cell opened, the closers (z-*)",
		"in k-bg*, that the right password raised `enable`; in k-low*, that a wrong one was refused;", "in k-empty-*, that the empty answer was refused;",
	} {
		if !strings.Contains(eos, want) {
			t.Errorf("the EOS opening fact lacks %q", want)
		}
	}
	if strings.Contains(eos, "two things under EL") || strings.Contains(eos, "enable secret") {
		t.Errorf("EOS has an enable password, one word for one thing: %q", eos)
	}
}

func TestL97NotMeasuredLineNamesTheIOSXECellsLeftOut(t *testing.T) {
	got := l97NotMeasuredFact(true)
	want := "s-old, s-new and s-newB in those two states; s-defB in those two states; s-def on the console with port49d answering ERROR; the remedy (rm-*) with port49d answering ERROR; the old order (p-*) with port49d answering ERROR;"
	if !strings.Contains(got, want) {
		t.Errorf("%q", got)
	}
}

func TestL97LocalFactPlacesEveryConsoleCell(t *testing.T) {
	if !strings.Contains(l97LocalFact, "fb-Fs3 to Fs6, fl-*, fo-* and rm-* cell, and every s-* cell on the console") {
		t.Errorf("%q", l97LocalFact)
	}
}
