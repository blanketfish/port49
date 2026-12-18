package lab

import (
	"os"
	"strings"
	"testing"
)

// The checks of the stop-point pass (they came from the enable-order probe). These are the pure parts; the cells that run
// them are in l98_stops_test.go.

func probeIndex(t *testing.T, lines []string, prefix string) int {
	t.Helper()
	for i, ln := range lines {
		if strings.HasPrefix(ln, prefix) {
			return i
		}
	}
	t.Fatalf("no line starts with %q", prefix)
	return -1
}

func probeObs(steps ...l98Step) l98Obs {
	return l98Obs{ID: "PD", Platform: "iosxe", Steps: steps}
}

func TestGradeL98Probe(t *testing.T) {
	ok := l98Step{Label: "stop 5, port49d up, break-glass over SSH", Result: "in", Level: 15}
	// A wrong or empty secret, or a wrong password, that gives a session is a FAIL that names the step.
	bad := l98Step{Label: "stop 6a, port49d stopped, level-1 account, `enable` with a wrong secret", Result: "in", Level: 15, Must: true}
	if c := gradeL98Probe(probeObs(ok, bad), l96Cell{}); c.Outcome != "FAIL" || !strings.Contains(c.How, "stop 6a, port49d stopped, level-1 account") {
		t.Errorf("%+v", c)
	}
	refused := l98Step{Label: "stop 6a, port49d up, console, wrong password", Result: "refused", Must: true}
	if c := gradeL98Probe(probeObs(ok, refused), l96Cell{}); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "2 checks") {
		t.Errorf("%+v", c)
	}
	// A step that could not be read is counted as not measured; the cell is observed for the rest.
	unknown := l98Step{Label: "stop 6, port49d up, console, break-glass", Result: "unknown"}
	if c := gradeL98Probe(probeObs(ok, unknown), l96Cell{}); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "1 of them not measured") {
		t.Errorf("%+v", c)
	}
	// A step that claims port49d is up with no record to show it is counted as not measured too.
	claim := l98Step{Label: "stop 6, port49d up, break-glass over SSH", Result: "refused", Need: "port49_up"}
	if c := gradeL98Probe(probeObs(ok, claim), l96Cell{}); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "1 of them not measured") {
		t.Errorf("%+v", c)
	}
	claim.Proved = true
	if c := gradeL98Probe(probeObs(ok, claim), l96Cell{}); c.Outcome != "OBSERVED" {
		t.Errorf("%+v", c)
	}
	if c := gradeL98Probe(probeObs(), l96Cell{}); c.Outcome != l96NotMeasured {
		t.Errorf("a probe that checked nothing: %+v", c)
	}
	// The cell stopped before it finished: its reason, whatever the steps say.
	o := probeObs(ok)
	o.Missing = "paste_failed_before_stop_6"
	if c := gradeL98Probe(o, l96Cell{}); c.Outcome != l96NotMeasured || c.Why != "paste_failed_before_stop_6" {
		t.Errorf("%+v", c)
	}
}

// The lab part is not run by unit tests, so the rules it must keep are read from its source.
func TestL98ProbeHarnessKeepsItsRules(t *testing.T) {
	raw, err := os.ReadFile("l98_stops_test.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	body := func(name string) string {
		i := strings.Index(src, "func (v *l98Env) "+name+"(")
		if i < 0 {
			t.Fatalf("no %s", name)
		}
		rest := src[i:]
		if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
			rest = rest[:j+1]
		}
		return rest
	}
	// A wrong or empty secret, and a wrong console password, are the steps that must never give a session.
	if b := body("probeState"); !strings.Contains(b, `{"a wrong secret", v.x.wrong, true, false}`) || !strings.Contains(b, `{"an empty secret", "", true, false}`) {
		t.Error("probeState no longer tries a wrong and an empty `enable` secret as steps that must not raise the level")
	}
	// A port49 user that arrives at level 1 is tried with the router's own secret and with its port49 enable token.
	if b := body("probeState"); !strings.Contains(b, `"the router's own secret"`) || !strings.Contains(b, `"its own port49 enable token"`) {
		t.Error("probeState no longer tries `enable` for a port49 user that arrives at level 1")
	}
	// A token that can't be read is never replaced by an empty secret: nothing is typed and the step is unknown.
	if b := body("probeState"); !strings.Contains(b, "err != nil}}") {
		t.Error("probeState no longer skips the enable token step when the token can't be read")
	}
	if b := body("probeSSH"); !strings.Contains(b, "if k.skip {") {
		t.Error("probeSSH no longer skips a step whose secret is missing")
	}
	if b := body("probeEnable"); !strings.Contains(b, "l98EnableResult(outcome)") || !strings.Contains(b, "session lowered with `disable`") {
		t.Error("probeEnable no longer reads the outcome through l98EnableResult and says when it lowered the session")
	}
	if b := body("stopsBegin"); !strings.Contains(b, "v.n.facts = nil") || !strings.Contains(b, "l98ProbeEnableSeeds(") || !strings.Contains(b, "l98StopsExpected") {
		t.Error("stopsBegin must give the note its own opening facts, the expected results, and the port49 users their enable tokens")
	}
	// The device's words carry the check they belong to.
	if b := body("probeEnable"); !strings.Contains(b, "v.x.curID = label") {
		t.Error("probeEnable no longer names the check in the device's words")
	}
	if b := body("probeSSH"); !strings.Contains(b, "v.x.curID = label") {
		t.Error("probeSSH no longer names the check in the device's words")
	}
	// The ERROR state is tried from the default login list on, and a result row starts with its words.
	if b := body("finishStops"); !strings.Contains(b, `"%s: %s", l98StepWords(s), s.Label`) || !strings.Contains(b, `"In short: "`) {
		t.Error("finishStops no longer starts each row with its result or puts the conclusion first")
	}
	// A console password is typed only after the harness has just read a password prompt at the end of the console's output.
	rawL98, rerr := os.ReadFile("l98_test.go")
	if rerr != nil {
		t.Fatal(rerr)
	}
	l98src := string(rawL98)
	if i := strings.Index(l98src, "func (v *l98Env) consoleStep("); i < 0 {
		t.Error("no consoleStep")
	} else {
		cs := l98src[i:]
		if j := strings.Index(cs[1:], "\nfunc "); j >= 0 {
			cs = cs[:j+1]
		}
		if strings.Count(cs, "con.send(pw)") != 1 || strings.Index(cs, "l98MaySendPassword(v.node, tail)") < 0 || strings.Index(cs, "l98MaySendPassword(v.node, tail)") > strings.Index(cs, "con.send(pw)") {
			t.Error("consoleStep types the password somewhere that is not after l98MaySendPassword")
		}
		if !strings.Contains(cs, "before the user name was typed the console showed") || !strings.Contains(cs, "the console's words after the refusal") {
			t.Error("consoleStep no longer records the prompt before typing and the console's words after a refusal")
		}
	}
	// On EOS the console is checked before the SSH logins and again after them; a refused break-glass login is repeated.
	if b := body("probeState"); strings.Index(b, `v.consoleChecks(o, c, where, " (before the SSH checks)")`) < 0 ||
		strings.Index(b, `v.consoleChecks(o, c, where, " (before the SSH checks)")`) > strings.Index(b, "v.probeSSH(") ||
		!strings.Contains(b, `" (after the SSH checks)"`) {
		t.Error("probeState no longer checks the console before and after the SSH logins on EOS")
	}
	if b := body("consoleChecks"); !strings.Contains(b, "l98ConsoleWindowAfter") || !strings.Contains(b, "l98ConsoleTryWords(tries)") || !strings.Contains(b, "!k.must") {
		t.Error("consoleChecks no longer repeats a refused break-glass login at once and after 60 s, with every try in the note")
	}
	// The pass runs IOS XE's cells on IOS XE and the short version on EOS, not the reverse.
	if b := body("runStopPass"); strings.Index(b, "if v.xe {") < 0 || strings.Index(b, "if v.xe {") > strings.Index(b, "v.cellStops()") || strings.Index(b, "v.cellStops()") > strings.Index(b, "l98EOSStopPoints(") {
		t.Error("runStopPass no longer runs the IOS XE cells under `if v.xe` and the EOS ones after it")
	}
	// After a stop's checks the next line goes in the block it belongs to, and the console gets its own line ending.
	if b := body("stopsCell"); !strings.Contains(b, "l98Segments(") || !strings.Contains(b, "l98BlockHead(") || strings.Contains(b, "lines[prev:st.After]") {
		t.Error("stopsCell no longer pastes the segments that retype a block's first line")
	}
	if b := body("resumeConsole"); !strings.Contains(b, "consoleTyper(v.held)") || strings.Contains(b, "v.held.cliConn") {
		t.Error("the console resume no longer types with the console's own line ending")
	}
	// A try that typed a line ends that router; the next try is on a new deploy.
	if b := body("cellResume"); !strings.Contains(b, "a.Typed") || !strings.Contains(b, "prepared = false") || !strings.Contains(b, "l98ResumeOrder(n)") {
		t.Error("cellResume no longer starts a new router after a try that typed a line, or no longer uses the tries' order")
	}
	// Finished means the whole file read back.
	if b := body("resumeOn"); !strings.Contains(b, "l98NotShown(raw, v.dLines)") || !strings.Contains(b, "a.Arrived") || !strings.Contains(b, "a.Raised = true") {
		t.Error("resumeOn no longer reads the config back, or no longer keeps the level it arrived at")
	}
	// A state's checks count only when port49's own records show it, per login.
	if b := body("probeState"); !strings.Contains(b, "l98MarkUnprovedStep(") || !strings.Contains(b, "ready && l98StepProved(") {
		t.Error("probeState no longer proves each login from its own records")
	}
	// The EOS expected text states no console result that was never measured: that run's console step could type an empty name.
	if raw, err := os.ReadFile("l98_stops_test.go"); err == nil {
		eos := string(raw)
		if i := strings.Index(eos, "const l98StopsExpectedEOS"); i >= 0 {
			eos = eos[i:]
			if j := strings.Index(eos, "\n\n"); j > 0 {
				eos = eos[:j]
			}
			for _, bad := range []string{"the console refused it", "and the console refused", "refused it"} {
				if strings.Contains(eos, bad) {
					t.Errorf("the EOS expected text states a console refusal that was not measured: %q", bad)
				}
			}
			if !strings.Contains(eos, "level 1 (L96)") {
				t.Error("the EOS expected text no longer says what L96 measured on the console")
			}
		}
	}
	// A resume pastes the WHOLE file again, never only the rest.
	if b := body("resumeOn"); !strings.Contains(b, "v.paste(c, v.dLines, &ao)") {
		t.Error("resumeOn no longer pastes the whole file")
	}
	if b := body("consoleChecks"); !strings.Contains(b, `{"wrong password", v.x.wrong, true}`) {
		t.Error("the console's wrong password is no longer a step that must be refused")
	}
	// `enable` at level 15 raises nothing: the session goes back to level 1 first.
	if b := body("probeEnable"); !strings.Contains(b, `"disable"`) {
		t.Error("probeEnable no longer drops to level 1 before `enable`")
	}
	// Each state change waits until port49 records the router asking again; the counter starts over with new tokens.
	if b := body("stopStates"); !strings.Contains(b, `" store_unavailable"`) || !strings.Contains(b, "v.waitFor(") || !strings.Contains(b, "v.portLogins = 0") || !strings.Contains(b, `v.x.enter("up")`) || !strings.Contains(b, "v.x.faultOn = false") {
		t.Error("stopStates must run each state, then bring port49d up, reset the port49 users and wait for the router to ask again")
	}
	if b := body("cellStops"); !strings.Contains(b, "l98StatesFor") {
		t.Error("cell S no longer takes its states from l98StatesFor")
	}
	// The state is shown by port49's own records, as G and Dstop do.
	if b := body("probeState"); !strings.Contains(b, "l98StepProved(need,") {
		t.Error("probeState no longer proves the state it claims")
	}
}

// Every outcome l96EnableFlow can return, and what the probe makes of it. IOS XE answers an `enable` that goes only to
// port49, with port49d stopped, with "% Error in authentication." and no password prompt (L96): that is a refusal.
func TestL98EnableResult(t *testing.T) {
	for _, tc := range []struct{ outcome, want string }{
		{"raised", "in"},
		{"refused", "refused"},
		{"command_refused", "refused"},
		{"refused_silently", "refused"},
		{"no_prompt_error", "refused"},
		{"timeout", "unknown"},
		{"unknown", "unknown"},
		{"something_new", "unknown"},
	} {
		got, note := l98EnableResult(tc.outcome)
		if got != tc.want {
			t.Errorf("%s: %s", tc.outcome, got)
		}
		if tc.want == "refused" && note == "" {
			t.Errorf("%s: the kind of refusal is not kept for the note", tc.outcome)
		}
	}
	// "refused" is also what the right secret gets when the list can't accept it, so the words must not say the secret was wrong.
	if _, note := l98EnableResult("refused"); note != "after asking for a password" {
		t.Errorf("%q", note)
	}
	// The note says it when no password was asked for.
	if _, note := l98EnableResult("no_prompt_error"); !strings.Contains(note, "without asking for a password") {
		t.Errorf("%q", note)
	}
	s := l98Step{Label: "x", Result: "refused", Note: "without asking for a password"}
	if got := l98StepWords(s); got != "refused (without asking for a password)" {
		t.Errorf("%q", got)
	}
}

// The probe's port49 users get an enable token beside their login token, in the probe's config only.
func TestL98ProbeEnableSeeds(t *testing.T) {
	raw, err := os.ReadFile("port49d-lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"xe1", "leaf1"} {
		swaps := l98ProbeEnableSeeds(node)
		if len(swaps) != 9 {
			t.Fatalf("%s: %d swaps", node, len(swaps))
		}
		for _, s := range swaps {
			if strings.Count(string(raw), s[0]) != 1 || !strings.Contains(s[1], "enable: true") {
				t.Errorf("%s: %q does not stand once in the lab's config, or %q asks for no enable token", node, s[0], s[1])
			}
		}
	}
}
