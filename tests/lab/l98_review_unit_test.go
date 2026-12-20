package lab

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/keyring"
)

// Records the tests read are made by port49d's own encoder, so a wrong field name cannot pass.
func l98Emit(t *testing.T, recs ...decision.Record) []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	sink := decision.NewJSONLines(&buf)
	for _, r := range recs {
		sink.Emit(r)
	}
	var out []map[string]any
	for _, ln := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatalf("%v: %q", err, ln)
		}
		out = append(out, m)
	}
	return out
}

func TestL98RecordOfReadsWhatPort49dWrites(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	recs := l98Emit(t,
		decision.Record{TS: now, Event: decision.EventUnvalidated, Unvalidated: &decision.Unvalidated{Source: "172.100.100.41", Diagnosis: string(keyring.DiagUnadmittedSource)}},
		decision.Record{TS: now.Add(time.Second), Event: decision.EventUnvalidated, Unvalidated: &decision.Unvalidated{Source: "172.100.100.99", Diagnosis: string(keyring.DiagUnadmittedSource)}},
		decision.Record{TS: now.Add(2 * time.Second), Event: decision.EventAuthorizeCommand, Verdict: "deny", Reason: "command_denied", Device: &decision.Device{Name: "xe1"}, Session: &decision.Session{Username: "breakglass"}},
		decision.Record{TS: now.Add(3 * time.Second), Event: decision.EventAuthorizeCommand, Verdict: "permit", Reason: "command_permitted", Device: &decision.Device{Name: "leaf1"}},
		decision.Record{TS: now.Add(4 * time.Second), Event: decision.EventRedeem, Verdict: "deny", Reason: "token_not_found", Device: &decision.Device{Name: "xe1"}, Session: &decision.Session{Username: "alice01"}},
	)
	type want struct {
		words string
		ok    bool
		user  string
	}
	for i, w := range []want{
		{"unvalidated deny unadmitted_source", true, ""},
		{"", false, ""}, // another router's address
		{"authorize_command deny command_denied", true, "breakglass"},
		{"", false, ""}, // another device
		{"redeem deny token_not_found", true, "alice01"},
	} {
		got, ok := l98RecordOf(recs[i], "xe1", "172.100.100.41")
		if ok != w.ok || got.Words != w.words || got.User != w.user {
			t.Errorf("record %d: %+v %v, want %+v", i, got, ok, w)
		}
		if ok && !got.TS.Equal(now.Add(time.Duration(i)*time.Second)) {
			t.Errorf("record %d: time %v", i, got.TS)
		}
	}
	// What the proof needs: an unknown router is "out" on these words and not "in".
	if ok, why := l98InventoryProved("out", []string{"unvalidated deny unadmitted_source"}); !ok {
		t.Error(why)
	}
	if ok, _ := l98InventoryProved("in", []string{"unvalidated deny unadmitted_source"}); ok {
		t.Error("in with unadmitted_source")
	}
}

func TestL98FirstRecordAfter(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	recs := []l98Rec{{Words: "redeem deny x", TS: t0.Add(-time.Second)}, {Words: "redeem deny y", TS: t0.Add(41 * time.Second)}, {Words: "redeem deny z", TS: t0.Add(50 * time.Second)}}
	if d, ok := l98FirstRecordAfter(recs, t0); !ok || d != 41*time.Second {
		t.Errorf("%v %v", d, ok)
	}
	if _, ok := l98FirstRecordAfter(recs[:1], t0); ok {
		t.Error("a record from before the reload is not the first after it")
	}
}

// ---------------------------------------------------------------------------------------------------------------------

func linesObs(id string, lines []string, inv string) l98Obs {
	o := l98Obs{ID: id, Platform: "iosxe", Port49d: "running", Inventory: inv, StateOK: true, Want: len(lines), ReadBack: "all"}
	if id == "C" {
		o.Port49d = "stopped"
	}
	for i, ln := range lines {
		o.Lines = append(o.Lines, accepted(i+1, ln))
	}
	return o
}

func TestGradeL98DFromTheRealFilesNeedsNoRecordBeforeTheLastLine(t *testing.T) {
	for _, tc := range []struct{ ref, sel string }{{"cisco_iosxe", "iosxe"}, {"arista_eos", "eos"}} {
		lines := l98Rendered(t, tc.ref)
		d, err := l98OrderDFor(lines)
		if err != nil {
			t.Fatal(err)
		}
		o := linesObs("D", d, "in")
		o.Platform = tc.sel
		o.PortUser, o.Console = "in", "config"
		if tc.sel == "eos" {
			o.Console = ""
		}
		r := l98Run{Platform: tc.sel, Cells: []l98Obs{linesObs("C", lines, "in")}}
		if c := gradeL98Cell(o, r); c.Outcome != "PASS" {
			t.Errorf("%s: a clean D with no per-line records: %+v", tc.sel, c)
		}
		// The new order has lines after the top command line, and each of them needs port49's record.
		old, err := l98OrderLegacyFor(lines)
		if err != nil {
			t.Fatal(err)
		}
		a := linesObs("B", old, "in")
		if !l98MissingRecord(a) {
			t.Errorf("%s: the old order has accounting after `commands`; with no record the router may have answered by itself", tc.sel)
		}
	}
}

func TestGradeL98BNeedsRecordsForWhatItCalls(t *testing.T) {
	lines, err := l98OrderLegacyFor(l98Rendered(t, "cisco_iosxe")) // what cell B pastes
	if err != nil {
		t.Fatal(err)
	}
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{linesObs("C", lines, "in")}}
	// The router answered by itself: every line accepted, port49 recorded nothing after `commands`.
	b := linesObs("B", lines, "in")
	if c := gradeL98Cell(b, r); c.Outcome != l96NotMeasured || c.Why != "no_port49_record_for_an_accepted_line" {
		t.Errorf("a router that answered by itself must not be reported as 'the warning is wrong': %+v", c)
	}
	// A refusal needs port49's own denial for that line.
	b = linesObs("B", lines, "in")
	i := slices.IndexFunc(lines, func(s string) bool { return strings.HasPrefix(s, "aaa authorization commands 15 default") })
	for j := i + 1; j < len(lines); j++ {
		b.Lines[j].Records = []string{"authorize_command permit command_permitted"}
	}
	b.Lines[i+1].Verdict, b.Lines[i+1].Said = "refused", "Command authorization failed."
	b.Lines[i+1].Records = nil
	if c := gradeL98Cell(b, r); c.Outcome != l96NotMeasured || c.Why != fmt.Sprintf("refusal_without_a_port49_denial_for_line_%d", i+2) {
		t.Errorf("a refusal port49 did not record: %+v", c)
	}
	b.Lines[i+1].Records = []string{"authorize_command deny command_denied"}
	if c := gradeL98Cell(b, r); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "was refused") {
		t.Errorf("a refusal with its denial: %+v", c)
	}
}

func TestGradeL98B1(t *testing.T) {
	lines, err := l98OrderLegacyFor(l98Rendered(t, "cisco_iosxe")) // what cell B pastes
	if err != nil {
		t.Fatal(err)
	}
	ctl := linesObs("C", lines, "in")
	// B had a refused line: B1 starts from a lockout that was shown, and pastes the whole file.
	b := linesObs("B", lines, "in")
	b.Lines[len(b.Lines)-1].Verdict = "refused"
	b.Lines[len(b.Lines)-1].Records = []string{"authorize_command deny command_denied"}
	i := slices.IndexFunc(lines, func(s string) bool { return strings.HasPrefix(s, "aaa authorization commands 15 default") })
	for j := i + 1; j < len(lines)-1; j++ {
		b.Lines[j].Records = []string{"authorize_command permit command_permitted"}
	}
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{ctl, b}}
	b1 := linesObs("B1", lines, "out")
	b1.LockoutSSH, b1.LockoutConsole = "commands_refused", "level1"
	if c := gradeL98Cell(b1, r); c.Outcome != "PASS" || !strings.Contains(c.How, "console") {
		t.Errorf("B1: %+v", c)
	}
	b1.LockoutSSH = "worked"
	if c := gradeL98Cell(b1, r); c.Outcome != l96NotMeasured || c.Why != "no_lockout_to_recover_from" {
		t.Errorf("break-glass was not locked out: %+v", c)
	}
	b1.LockoutSSH = ""
	if c := gradeL98Cell(b1, r); c.Outcome != l96NotMeasured {
		t.Errorf("lockout not read: %+v", c)
	}
	// B had no refused line: nothing to recover from, and the row does not wait on it.
	bClean := linesObs("B", lines, "in")
	for j := i + 1; j < len(lines); j++ {
		bClean.Lines[j].Records = []string{"authorize_command permit command_permitted"}
	}
	r2 := l98Run{Platform: "iosxe", Cells: []l98Obs{ctl, bClean, {ID: "B1", Platform: "iosxe", NotNeeded: true}}}
	g := gradeL98(r2)
	if g.Cells[2].Outcome != "NOT NEEDED" {
		t.Errorf("B1 with no refused line in B: %+v", g.Cells[2])
	}
	for _, c := range g.Cells {
		if c.ID == "B1" && c.Why == "b_had_no_refused_line" {
			t.Error("B1 is not an NM")
		}
	}
	if strings.Contains(g.Why, "B1") {
		t.Errorf("the row waits on a B1 that is not needed: %+v", g)
	}
}

func TestGradeL98A2EOSNeedsTheConsoleLinesToHaveGoneOn(t *testing.T) {
	r := l98Run{Platform: "eos", Cells: []l98Obs{linesObs("C", []string{"x"}, "in")}}
	a2 := linesObs("A2", []string{"aaa authentication login console local", "aaa authentication enable console local", "no aaa authentication enable console local", "no aaa authentication login console local"}, "out")
	a2.Platform = "eos"
	a2.MidReadBack = "all"
	if c := gradeL98Cell(a2, r); c.Outcome != "PASS" {
		t.Errorf("%+v", c)
	}
	a2.MidReadBack = "missing"
	if c := gradeL98Cell(a2, r); c.Outcome != l96NotMeasured || c.Why != "console_lines_never_went_on" {
		t.Errorf("'gone' of lines that were never there: %+v", c)
	}
	a2.MidReadBack = ""
	if c := gradeL98Cell(a2, r); c.Outcome != l96NotMeasured {
		t.Errorf("not read: %+v", c)
	}
}

func TestGradeL98DNeedsALoginAndTheConsole(t *testing.T) {
	lines := l98Rendered(t, "cisco_iosxe")
	d, _ := l98OrderDFor(lines)
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{linesObs("C", lines, "in")}}
	o := linesObs("D", d, "in")
	o.PortUser, o.Console, o.LastCmd = "in", "config", "refused"
	c := gradeL98Cell(o, r)
	if c.Outcome != "PASS" || !strings.Contains(c.How, "port49 user") || !strings.Contains(c.How, "last command") || !strings.Contains(c.How, "refused") {
		t.Errorf("%+v", c)
	}
	o.PortUser = "refused"
	if c := gradeL98Cell(o, r); c.Outcome != "FAIL" {
		t.Errorf("a port49 user cannot log in: %+v", c)
	}
	o.PortUser, o.Console = "in", "level1"
	if c := gradeL98Cell(o, r); c.Outcome != "FAIL" || !strings.Contains(c.How, "level1") {
		t.Errorf("%+v", c)
	}
	o.Console = ""
	if c := gradeL98Cell(o, r); c.Outcome != l96NotMeasured {
		t.Errorf("console not read: %+v", c)
	}
}

func TestL98AnswerSaysOnlyWhatTheCellsShow(t *testing.T) {
	lines := []string{"x"}
	mk := func(a, a1, b1, d string) (l98Run, l98Grade) {
		r := l98Run{Platform: "iosxe"}
		g := l98Grade{}
		add := func(id, outcome, how string) {
			if outcome == "" {
				return
			}
			r.Cells = append(r.Cells, linesObs(id, lines, "in"))
			g.Cells = append(g.Cells, l96Cell{ID: id, Outcome: outcome, How: how, Why: map[bool]string{true: "state_not_proved"}[outcome == l96NotMeasured]})
		}
		add("C", "PASS", "ok")
		add("A", a, "every line was accepted")
		add("A1", a1, "a port49 user logged in")
		add("B1", b1, "finished")
		add("D", d, "finished")
		return r, g
	}
	for _, tc := range []struct {
		name         string
		a, a1, b1, d string
		has, hasNot  []string
	}{
		{"all pass", "PASS", "PASS", "PASS", "PASS", []string{"Paste first, then add the router to the inventory", "paste the whole file again", "The new order"}, nil},
		{"A not measured says nothing of the paste", l96NotMeasured, "", "", "", []string{"A is not measured"}, []string{"does not finish", "Only the control"}},
		{"A fails", "FAIL", "", "", "", []string{"does not finish", "order must change"}, nil},
		{"A passes, A1 fails", "PASS", "FAIL", "", "", []string{"once the router is added"}, []string{"Paste first, then add"}},
		{"only the control passed, but D did too", "FAIL", "", "", "PASS", []string{"The new order"}, []string{"Only the control passed"}},
		{"B1 not needed", "PASS", "PASS", "NOT NEEDED", "", []string{"was not refused"}, []string{"Take the router out"}},
	} {
		r, g := mk(tc.a, tc.a1, tc.b1, tc.d)
		got := l98Answer(r, g)
		for _, w := range tc.has {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q lacks %q", tc.name, got, w)
			}
		}
		for _, w := range tc.hasNot {
			if strings.Contains(got, w) {
				t.Errorf("%s: %q says %q", tc.name, got, w)
			}
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// The gap after `aaa new-model` alone, and EOS's stop

func TestGradeL98GapIsObservedAndSaysWhichLineCloses(t *testing.T) {
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{linesObs("C", []string{"x"}, "in")}}
	g := l98Obs{ID: "G", Platform: "iosxe", StateOK: true, Steps: []l98Step{
		{Label: "after `aaa new-model` alone, break-glass with a wrong password", Result: "in", Level: 15},
		{Label: "after `aaa new-model` alone, a name that is no account", Result: "in", Level: 15},
		{Label: "with the default login list, port49d up", Result: "refused"},
		{Label: "with the default login list, port49d stopped", Result: "refused"},
	}}
	c := gradeL98Cell(g, r)
	if c.Outcome != "OBSERVED" || !strings.Contains(c.How, "in at level 15") || !strings.Contains(c.How, "the default login list closes it") {
		t.Errorf("%+v", c)
	}
	g.Steps[3].Result = "in"
	g.Steps[3].Level = 1
	if c := gradeL98Cell(g, r); !strings.Contains(c.How, "does not close it") {
		t.Errorf("the gap stays open when stopped: %+v", c)
	}
	g.Steps[0].Result = "refused"
	g.Steps[1].Result = "refused"
	g.Steps[2].Result = "refused"
	g.Steps[3].Result = "refused"
	if c := gradeL98Cell(g, r); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "no gap") {
		t.Errorf("%+v", c)
	}
	g.Steps[1].Result = "unknown"
	if c := gradeL98Cell(g, r); c.Outcome != l96NotMeasured {
		t.Errorf("an unclear step is NOT MEASURED: %+v", c)
	}
	g.Steps[1].Result = "refused"
	g.StateOK = false
	if c := gradeL98Cell(g, r); c.Outcome != l96NotMeasured {
		t.Errorf("%+v", c)
	}
}

// EOS shows the default VRF by leaving ` vrf default` out; a config shown that way holds every line of the file.
func TestL98ReadBackAcceptsEOSLeavingOutVrfDefault(t *testing.T) {
	lines := l98Rendered(t, "arista_eos")
	var shown []string
	vrfLines := 0
	for _, ln := range lines {
		if strings.Contains(ln, " vrf default") {
			vrfLines++
		}
		s := strings.ReplaceAll(ln, " vrf default", "")
		if i := strings.Index(s, " key 0 "); i >= 0 {
			s = s[:i] + " key 7 " + l98Fresh(t) // shown hashed
		}
		shown = append(shown, s)
	}
	if vrfLines < 3 {
		t.Fatalf("the rendered EOS file has %d lines with ` vrf default`; the test is not testing what it says", vrfLines)
	}
	if bad := l98NotShown(strings.Join(shown, "\n"), lines); len(bad) != 0 {
		t.Errorf("lines reported missing that EOS shows without ` vrf default`: %v", bad)
	}
	// A line that is really absent is still missing.
	if bad := l98NotShown(strings.Join(shown[1:], "\n"), lines); len(bad) == 0 {
		t.Error("an absent line was not reported")
	}
}

// B: only the first refused line must have port49's denial; lines the router rejects itself after it are observed.
func TestGradeL98BRequiresTheDenialForTheFirstRefusedLineOnly(t *testing.T) {
	lines := l98Rendered(t, "cisco_iosxe")
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{linesObs("C", lines, "in")}}
	b := linesObs("B", lines, "in")
	i := slices.IndexFunc(lines, func(s string) bool { return strings.HasPrefix(s, "aaa authorization commands 15 default") })
	for j := i + 1; j < len(lines); j++ {
		b.Lines[j].Records = []string{"authorize_command permit command_permitted"}
	}
	first := slices.IndexFunc(lines, func(s string) bool { return strings.HasPrefix(s, "line con 0") })
	b.Lines[first].Verdict, b.Lines[first].Said = "refused", "Command authorization failed."
	b.Lines[first].Records = []string{"authorize_command deny command_denied"}
	// The lines under it are typed in the wrong mode, and the router rejects them itself.
	for j := first + 1; j < first+4 && j < len(lines); j++ {
		b.Lines[j].Verdict, b.Lines[j].Said, b.Lines[j].Records = "refused", "% Invalid input detected at '^' marker.", nil
	}
	if c := gradeL98Cell(b, r); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "was refused") {
		t.Errorf("%+v", c)
	}
	b.Lines[first].Records = nil
	if c := gradeL98Cell(b, r); c.Outcome != l96NotMeasured {
		t.Errorf("the first refusal had no denial: %+v", c)
	}
}

// A port49 user who logs in must also run a command that port49 recorded as permitted: after D's last line only that user
// can finish the job and save.
func TestGradeL98A1NeedsThePort49UsersCommand(t *testing.T) {
	r := l98Run{Platform: "eos", Cells: []l98Obs{linesObs("C", []string{"x"}, "in")}}
	a1 := l98Obs{ID: "A1", Platform: "eos", StateOK: true, PortUser: "in"}
	if c := gradeL98Cell(a1, r); c.Outcome != "PASS" || !strings.Contains(c.How, "ran a command") {
		t.Errorf("%+v", c)
	}
	a1.PortUser = "in_command_refused"
	if c := gradeL98Cell(a1, r); c.Outcome != "FAIL" || !strings.Contains(c.How, "command was refused") {
		t.Errorf("%+v", c)
	}
	a1.PortUser = "in_command_unproved"
	if c := gradeL98Cell(a1, r); c.Outcome != l96NotMeasured || c.Why != "port49_user_command_not_recorded" {
		t.Errorf("%+v", c)
	}
}

// EOS run 1 (A1, D, F): the port49 user's command was never recorded and the note did not say where the user arrived.
// EOS lands a port49 user at `leaf1#` where port49 answers priv-lvl=15 (L16, `show privilege` says 15). An arrival at
// the user prompt means our file is at fault: FAIL. A command port49 permitted whose answer never ended at a prompt is
// NOT MEASURED, and never says "not recorded".
func TestGradeL98A1PortUserAtTheUserPrompt(t *testing.T) {
	r := l98Run{Platform: "eos", Cells: []l98Obs{linesObs("C", []string{"x"}, "in")}}
	a1 := l98Obs{ID: "A1", Platform: "eos", StateOK: true, PortUser: "in_user_mode"}
	if c := gradeL98Cell(a1, r); c.Outcome != "FAIL" || !strings.Contains(c.How, "at the user prompt") {
		t.Errorf("%+v", c)
	}
	// The FAIL blames the file only with port49's session permit; without it the user at `>` proves nothing.
	a1.PortUser = "in_user_mode_unproved"
	if c := gradeL98Cell(a1, r); c.Outcome != l96NotMeasured || c.Why != "port49_user_at_the_user_prompt_without_a_session_permit_record" {
		t.Errorf("%+v", c)
	}
	a1.PortUser = "in_no_prompt_first"
	if c := gradeL98Cell(a1, r); c.Outcome != l96NotMeasured || c.Why != "port49_user_got_no_prompt_for_terminal_length_0" {
		t.Errorf("%+v", c)
	}
	a1.PortUser = "in_no_prompt"
	if c := gradeL98Cell(a1, r); c.Outcome != l96NotMeasured || c.Why != "port49_permitted_the_command_but_no_prompt_came_back" {
		t.Errorf("%+v", c)
	}
}

// EOS run 1: port49 permitted the port49 user's command four times and no prompt was ever read. EOS wraps some answers in
// terminal codes (L22) that hid the prompt from a match on the line's start.
func TestL98PromptOfReadsAPromptBehindTerminalCodes(t *testing.T) {
	wrapped := "show running-config | include hostname\r\n\x1b[?1h\x1b=hostname leaf1\r\n\x1b[K\x1b[?1l\x1b>leaf1#"
	said, prompt, ok := l98PromptOf(wrapped, "leaf1")
	if !ok || prompt != "leaf1#" || !strings.Contains(said, "hostname leaf1") {
		t.Errorf("%q %q %v", said, prompt, ok)
	}
	// A pager waiting for a key is no prompt.
	if _, _, ok := l98PromptOf("show running-config\r\nhostname leaf1\r\n --More--", "leaf1"); ok {
		t.Error("a pager line read as a prompt")
	}
	if _, _, ok := l98PromptOf("show clock\r\n(END)", "leaf1"); ok {
		t.Error("(END) read as a prompt")
	}
	// The echoed command alone, with the prompt not yet back, is not an answer either.
	if _, _, ok := l98PromptOf("show clock", "leaf1"); ok {
		t.Error("an echo alone read as a prompt")
	}
}

// The shipped EOS file leaves its two `console local` lines out, so its console does ask port49d (L96, c-new-error recorded
// store_unavailable). A console step with no record at all under ERROR is therefore unexplained, not proof: it is graded
// only when port49d is listening and the SSH step just before proved ERROR, and the note says port49 recorded nothing for it.
func TestL98ConsoleStepProof(t *testing.T) {
	errRec := []string{"authorize_session deny store_unavailable"}
	for _, tc := range []struct {
		name      string
		need      string
		sshProved bool
		listening bool
		recs      []string
		proved    bool
		noted     bool
	}{
		{"ERROR, its own record", "port49_error", true, true, errRec, true, false},
		{"ERROR, no record, SSH proved just before: graded, with a note", "port49_error", true, true, nil, true, true},
		{"ERROR, no record, SSH not proved", "port49_error", false, true, nil, false, false},
		{"ERROR, no record, port49d not listening", "port49_error", true, false, nil, false, false},
		{"ERROR, some other record, not store_unavailable", "port49_error", true, true, []string{"redeem deny token_not_found"}, false, false},
		// "up" and "stopped" keep their own proof: a proved SSH step beside an "up" console with no record proves nothing.
		{"up, no record, SSH proved", "port49_up", true, true, nil, false, false},
		{"up, its own record", "port49_up", false, true, []string{"redeem deny token_not_found"}, true, false},
		{"stopped, nothing listening and no record", "stopped", false, false, nil, true, false},
		{"stopped, but listening", "stopped", true, true, nil, false, false},
	} {
		proved, note := l98ConsoleStepProof(tc.need, tc.sshProved, tc.listening, tc.recs)
		if proved != tc.proved || (note != "") != tc.noted {
			t.Errorf("%s: proved %v, note %q", tc.name, proved, note)
		}
	}
	if _, note := l98ConsoleStepProof("port49_error", true, true, nil); !strings.Contains(note, "recorded nothing for this login") || !strings.Contains(note, "L96") {
		t.Errorf("%q", note)
	}
}

// Every Dstop step's result, level, records and whether port49d listened are written as a fact, whatever the cell's grade.
func TestL98StepFact(t *testing.T) {
	s := l98Step{Label: "console, port49d answering ERROR", Result: "in", Level: 15, Need: "port49_error"}
	got := l98StepFact(s, []string{"authorize_session deny store_unavailable"}, true)
	for _, want := range []string{"console, port49d answering ERROR", "in at level 15", "authorize_session deny store_unavailable", "port49d was listening"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	got = l98StepFact(l98Step{Label: "SSH, port49d stopped", Result: "refused"}, nil, false)
	if !strings.Contains(got, "no port49 record") || !strings.Contains(got, "port49d was not listening") {
		t.Errorf("%q", got)
	}
}

// EOS run 1 (Dstop): with port49d answering ERROR, break-glass got no prompt (L96, s-new-error: no session). That is
// "no_prompt" only for a timeout where port49 recorded store_unavailable, and unclear anywhere else, a drop included.
func TestL98SSHResult(t *testing.T) {
	for _, tc := range []struct {
		kind, need string
		proved     bool
		want       string
	}{
		{"refused", "stopped", false, "refused"},
		{"timeout", "port49_error", true, "no_prompt"},
		{"dropped", "port49_error", true, "unknown"},
		{"timeout", "port49_error", false, "unknown"},
		{"timeout", "port49_up", true, "unknown"},
		{"other", "port49_error", true, "unknown"},
	} {
		if got := l98SSHResult(tc.kind, tc.need, tc.proved); got != tc.want {
			t.Errorf("%+v: %s", tc, got)
		}
	}
	o := l98Obs{ID: "Dstop", Platform: "eos", Steps: []l98Step{{Label: "SSH, port49d answering ERROR", Result: "no_prompt", Need: "port49_error", Proved: true}}}
	if c := gradeL98Steps(o, l96Cell{}); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "the switch gave none") {
		t.Errorf("%+v", c)
	}
}

// Each shape a console can show after it is woken, from made-up text: an open console is never read as a timeout.
func TestL98ConsoleShape(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		{"a login prompt", "\r\n\r\nUser Access Verification\r\n\r\nUsername: ", "question"},
		{"a password prompt", "\r\nPassword: ", "question"},
		{"open at >", "\r\nxe1>", "open_user"},
		{"open at #", "\r\n\r\nxe1#", "open_priv"},
		{"open at a config prompt", "xe1(config)#", "open_priv"},
		{"open after a banner that says login", "Last login: Tue Dec 18 from 172.100.100.1\r\nxe1#", "open_priv"},
		{"press return", "\r\n\r\nxe1 con0 is now available\r\n\r\nPress RETURN to get started.\r\n", "return"},
		{"nothing", "", "silent"},
		{"only blank lines", "\r\n\r\n  \r\n", "silent"},
		{"log lines only", "*Dec 18 11:00:00.000: %SYS-5-CONFIG_I: Configured from console\r\n", "unreadable"},
		{"another router's prompt", "leaf1#", "unreadable"},
		{"garbage", "###@@@ ??", "unreadable"},
		{"a banner with no prompt", "Welcome to the router\r\nauthorized use only", "unreadable"},
		{"an old prompt above a question", "xe1#\r\nexit\r\nUsername: ", "question"},
		{"a question above an open prompt", "Username: \r\nbreakglass\r\nxe1#", "open_priv"},
	} {
		if got := l98ConsoleShape("xe1", tc.text); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestGradeL98EOSStopIsObserved(t *testing.T) {
	r := l98Run{Platform: "eos", Cells: []l98Obs{linesObs("C", []string{"x"}, "in")}}
	s := l98Obs{ID: "Dstop", Platform: "eos", StateOK: true, Steps: []l98Step{
		{Label: "SSH, port49d up", Result: "refused"}, {Label: "console, port49d up", Result: "refused"},
		{Label: "SSH, port49d stopped", Result: "in", Level: 15},
	}}
	c := gradeL98Cell(s, r)
	if c.Outcome != "OBSERVED" || !strings.Contains(c.How, "SSH, port49d stopped: in at level 15") {
		t.Errorf("%+v", c)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// D's stopping points, as data

// The note calls the order of cells D, Dstop and F "the new order": the repository's file still has its own order, and cells C,
// B and A paste that. It says so once, and it never says a probe of three stops showed break-glass reaching 15 "at every stop".
func TestL98NoteNamesTheNewOrderAndClaimsOnlyWhatTheProbeSaw(t *testing.T) {
	for _, name := range []string{"l98_test.go", "l98_cells.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		if strings.Contains(strings.ToLower(src), "shipped order") {
			t.Errorf("%s still calls the order \"the shipped order\"", name)
		}
		if strings.Contains(src, "at every stop") {
			t.Errorf("%s claims more than the probe saw", name)
		}
	}
	raw, _ := os.ReadFile("l98_test.go")
	for _, want := range []string{"cells C, B and A paste the file in its own order", "l98NewOrderCells(v.sel)", "break-glass could reach level 15 over SSH with port49d stopped"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the opening fact lacks %q", want)
		}
	}
}

// Wording faults of the final EOS note that the harness's text must not bring back: the order described with lines the
// switch's file does not have, "the inventory out the router", a record that came at once printed as "0 means none", and a
// words line that starts with ": ".
func TestL98NoteWordingFaultsStayFixed(t *testing.T) {
	raw, err := os.ReadFile("l98_test.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, bad := range []string{"(EOS: `commands all`)", "with the inventory %s the router", "0 means none"} {
		if strings.Contains(src, bad) {
			t.Errorf("l98_test.go brings back %q", bad)
		}
	}
	for _, want := range []string{"taken out of the inventory", "`commands all` last", `v.x.curID = l98Entry(v.sel)`, "the console was not tried here"} {
		if !strings.Contains(src, want) {
			t.Errorf("l98_test.go lacks %q", want)
		}
	}
	if s := l98SaveSentence([]l98SaveAttempt{{Who: "a port49 user over SSH", Ran: "ran", Read: true, Total: 10, After: 10}}); strings.HasSuffix(s, ".") {
		t.Errorf("the save sentence ends with a full stop and is joined into a longer one: %q", s)
	}
}

func TestL98DStopPointsAreTheEightOfTheNewOrder(t *testing.T) {
	d, err := l98OrderDFor(l98Rendered(t, "cisco_iosxe"))
	if err != nil {
		t.Fatal(err)
	}
	stops, err := l98DStopPoints(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(stops) != 8 {
		t.Fatalf("%d stops: %+v", len(stops), stops)
	}
	last := func(i int) string { return d[stops[i].After-1] }
	// The enable line comes after the default login and exec lists, as the probe's D2 has it (stops 6a, 6, then 5).
	for i, want := range []string{"aaa new-model", "", "login authentication CONSOLE", "aaa authorization console", "aaa authentication login default", "aaa authorization exec default", "aaa authentication enable default", "aaa authorization commands 7 default"} {
		if want != "" && !strings.Contains(last(i), want) {
			t.Errorf("stop %d is after %q, want a line with %q", i, last(i), want)
		}
	}
	if !strings.Contains(d[stops[1].After-1], " port49") && !strings.HasPrefix(d[stops[1].After-1], " ") && !strings.HasPrefix(d[stops[1].After-1], "exit") {
		t.Errorf("stop 1 is after the servers and the group: %q", d[stops[1].After-1])
	}
	for i := 1; i < len(stops); i++ {
		if stops[i].After <= stops[i-1].After {
			t.Errorf("stops are not in order: %+v", stops)
		}
	}
	if _, err := l98DStopPoints([]string{"aaa new-model"}); err == nil {
		t.Error("a file that lacks the stopping lines was accepted")
	}
}
