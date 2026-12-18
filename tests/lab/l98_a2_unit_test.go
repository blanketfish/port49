package lab

import (
	"strings"
	"testing"
)

// The back-out proposed for EOS is made from the file's own lines: command authorization first (so the session is never left
// without rights while its commands are still being asked of port49), then accounting, the two logins, the group, the servers
// and the pinned source. No key is typed, and the children of the group go with the group.
func TestL98EOSAAABackOutIsTheFilesLinesUndoneAuthorizationFirst(t *testing.T) {
	lines := l98Rendered(t, "arista_eos")
	got := l98EOSAAABackOut(lines)
	if len(got) != 10 {
		t.Fatalf("%d lines: %q", len(got), got)
	}
	order := []string{
		"no aaa authorization commands all default group port49 local",
		"no aaa authorization exec default group port49 local",
		"no aaa accounting commands all default start-stop group port49",
		"no aaa accounting exec default start-stop group port49",
		"no aaa authentication enable default group port49",
		"no aaa authentication login default group port49 local",
		"no aaa group server tacacs+ port49",
	}
	for i, want := range order {
		if got[i] != want {
			t.Errorf("line %d is %q, want %q", i+1, got[i], want)
		}
	}
	for _, ln := range got[7:9] {
		if !strings.HasPrefix(ln, "no tacacs-server host ") || strings.Contains(ln, " key ") {
			t.Errorf("a server line is %q", ln)
		}
	}
	if !strings.HasPrefix(got[9], "no ip tacacs vrf ") {
		t.Errorf("the last line is %q", got[9])
	}
	// Every AAA line of the file is undone by one of them.
	for _, ln := range lines {
		if strings.HasPrefix(ln, "aaa authorization ") && !l98Has(got, "no "+ln) {
			t.Errorf("%q is not undone", ln)
		}
	}
}

func l98Has(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// The read-back after the back-out looks for each of the file's lines, key lines included (a key is shown hashed): any that is
// still there is named.
func TestL98AAAStillShown(t *testing.T) {
	lines := l98Rendered(t, "arista_eos")
	config := "hostname leaf1\n!\n"
	if got := l98AAAStillShown(config, lines); len(got) != 0 {
		t.Errorf("an empty config still shows %q", got)
	}
	config += "aaa authorization exec default group port49 local\ntacacs-server host 172.100.100.1 key 7 " + l98Fresh(t) + "\n"
	got := l98AAAStillShown(config, lines)
	if len(got) != 2 || !strings.HasPrefix(got[0], "tacacs-server host ") || got[1] != "aaa authorization exec default group port49 local" {
		t.Errorf("%q", got)
	}
}

// A2 on EOS is graded in two steps: the two console lines (turned on, read back as on, turned off, read back as gone), then the
// back-out. The word "back-out" is only for the second.
func TestL98A2OnEOSGradesTwoStepsAndOnlyTheSecondIsABackOut(t *testing.T) {
	line := func(txt string) l98Line { return l98Line{Text: txt, Verdict: "accepted"} }
	o := l98Obs{
		ID: "A2", Platform: "eos", Port49d: "running", Inventory: "out", StateOK: true, Want: 4, MidReadBack: "all", ReadBack: "all",
		Lines:        []l98Line{line("aaa authentication login console local"), line("aaa authentication enable console local"), line("no aaa authentication enable console local"), line("no aaa authentication login console local")},
		BackOutWant:  10,
		BackOutLines: make([]l98Line, 10),
		BackOutRead:  "all",
		AfterSSH:     "config", AfterConsole: "config",
	}
	for i := range o.BackOutLines {
		o.BackOutLines[i] = line("no x")
	}
	run := l98Run{Platform: "eos", Cells: []l98Obs{l98PassingControl("eos"), o}}
	c := gradeL98Cell(o, run)
	if c.Outcome != "PASS" {
		t.Fatalf("%s %s %s", c.Outcome, c.How, c.Why)
	}
	for _, want := range []string{
		"step 1: the two console lines were turned on, read back as on, then taken off, the enable line first, and read back as gone",
		"step 2, the back-out (a proposal for the reference config, not in the shipped file or README): 10 lines were accepted and none of the file's lines is in the config",
		"break-glass reached configuration mode over SSH and on the console",
	} {
		if !strings.Contains(c.How, want) {
			t.Errorf("no %q in %q", want, c.How)
		}
	}
	// "back-out" is not said of step 1.
	if i := strings.Index(c.How, "step 2"); strings.Contains(c.How[:i], "back-out") {
		t.Errorf("step 1 is called a back-out: %q", c.How)
	}
	if strings.Contains(c.How, "every back-out line") {
		t.Errorf("the old sentence is back: %q", c.How)
	}

	refused := o
	refused.BackOutLines = append([]l98Line(nil), o.BackOutLines...)
	refused.BackOutLines[3] = l98Line{N: 4, Text: "no aaa accounting exec default start-stop group port49", Verdict: "refused", Said: "% Invalid input"}
	if c := gradeL98Cell(refused, run); c.Outcome != "FAIL" || !strings.Contains(c.How, "no aaa accounting exec") {
		t.Errorf("a refused back-out line: %s %s %s", c.Outcome, c.How, c.Why)
	}
	still := o
	still.BackOutRead, still.BackOutStill = "missing", []string{"aaa authorization exec default group port49 local"}
	if c := gradeL98Cell(still, run); c.Outcome != "FAIL" || !strings.Contains(c.How, "aaa authorization exec") {
		t.Errorf("a line still in the config: %s %s %s", c.Outcome, c.How, c.Why)
	}
	locked := o
	locked.AfterConsole = "refused"
	if c := gradeL98Cell(locked, run); c.Outcome != "FAIL" || !strings.Contains(c.How, "console") {
		t.Errorf("no way in afterwards: %s %s %s", c.Outcome, c.How, c.Why)
	}
	unread := o
	unread.AfterSSH = "unknown"
	if c := gradeL98Cell(unread, run); c.Outcome != l96NotMeasured {
		t.Errorf("an unread login: %s", c.Outcome)
	}
	// IOS XE keeps its sentence, and neither step is there.
	xe := l98Obs{ID: "A2", Platform: "iosxe", Port49d: "running", Inventory: "out", StateOK: true, Want: 1, ReadBack: "all", Lines: []l98Line{line("no x")}}
	xrun := l98Run{Platform: "iosxe", Cells: []l98Obs{l98PassingControl("iosxe"), xe}}
	if c := gradeL98Cell(xe, xrun); c.Outcome != "PASS" || !strings.Contains(c.How, "every back-out line was accepted and reads back as gone") || strings.Contains(c.How, "step 2") {
		t.Errorf("IOS XE: %s %s", c.Outcome, c.How)
	}
}

func l98PassingControl(sel string) l98Obs {
	return l98Obs{ID: "C", Platform: sel, Port49d: "stopped", StateOK: true, Want: 1, ReadBack: "all", Lines: []l98Line{{Text: "x", Verdict: "accepted"}}}
}

// "break-glass did not open a session: the SSH error was ..." is said only when the login really failed; where the switch took
// the login and then gave no prompt (EOS under ERROR) the sentence would contradict the result next to it.
func TestL98SSHKindFactIsLeftOutForNoPrompt(t *testing.T) {
	if got := l98SSHKindFact("up", "refused", "refused"); !strings.Contains(got, `the SSH error was "refused"`) {
		t.Errorf("%q", got)
	}
	if got := l98SSHKindFact("ERROR", "no_prompt", "timeout"); got != "" {
		t.Errorf("a login that was taken and gave no prompt still says the SSH failed: %q", got)
	}
	if got := l98SSHKindFact("ERROR", "unknown", "timeout"); !strings.Contains(got, `"timeout"`) {
		t.Errorf("%q", got)
	}
}

// Dstop pastes the new order up to, and not including, the last line, and says so; only EOS has a Dstop.
func TestL98DstopNote(t *testing.T) {
	if got := l98DstopNote("eos"); !strings.Contains(got, "Dstop pastes them up to, not including, the last line (`aaa authorization commands all ...`)") {
		t.Errorf("%q", got)
	}
	for _, sel := range []string{"iosxe", "iosxe1718"} {
		if got := l98DstopNote(sel); got != "" {
			t.Errorf("%s: %q", sel, got)
		}
	}
}
