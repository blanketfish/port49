//go:build lab

package lab

import (
	"strings"
	"testing"
	"time"
)

// The A2-only run (TestL98A2) played from start to end on a fake router, EOS: cells A, A1 and A2 run, A2b (the proposed whole
// back-out) runs after A2, and the finished note has no row named L98, one row per cell that ran, and every row OBSERVED. The
// fake's EOS console arrives at the user prompt (level 1), so the console half of A2b has to type `enable` first.
func TestL98FakePlaysTheAOnlyRunOnEOS(t *testing.T) {
	v, _ := fakeStopEnvBeforeTheNote(t, "eos")
	if err := v.writeConfig(); err != nil {
		t.Fatalf("config: %v", err)
	}
	v.n.facts = nil
	v.only = map[string]bool{"A": true, "A1": true, "A2": true}
	v.keepTag = "-a2-fake"
	v.run()
	v.finishPartial("a2-fake")
	out, err := v.n.render()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"A", "A1", "A2", "A2b"} {
		if v.cell(id) == nil {
			t.Fatalf("cell %s did not run; facts: %s", id, strings.Join(v.n.facts, "\n"))
		}
		if !strings.Contains(out, id+" (partial run)") {
			t.Errorf("no row for %s in the note", id)
		}
	}
	for _, id := range []string{"C", "B", "B1", "D", "F", "Dstop"} {
		if v.cell(id) != nil || strings.Contains(out, id+" (partial run)") {
			t.Errorf("cell %s ran or has a row in a partial run", id)
		}
	}
	if strings.Contains(out, "control_not_run") || strings.Contains(out, "NOT MEASURED") && strings.Contains(out, "control") {
		t.Errorf("a cell waited for a control a partial run does not have:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "L98") && !strings.Contains(line, "L98-a2-fake") && strings.HasPrefix(strings.TrimLeft(line, "|* -#"), "L98 ") {
			t.Errorf("a row named L98: %q", line)
		}
	}
	a2 := v.cell("A2")
	if a2.Missing != "" || a2.MidReadBack != "all" || a2.ReadBack != "all" {
		t.Errorf("A2: missing %q, mid read back %q, read back %q\nfacts:\n%s", a2.Missing, a2.MidReadBack, a2.ReadBack, strings.Join(v.n.facts, "\n"))
	}
	b := v.cell("A2b")
	if b.Missing != "" || b.BackOutWant == 0 {
		t.Fatalf("A2b: missing %q, want %d lines\nfacts:\n%s", b.Missing, b.BackOutWant, strings.Join(v.n.facts, "\n"))
	}
	c := gradeL98Cell(*b, l98Run{Platform: "eos", Partial: true})
	if c.Outcome != "OBSERVED" || strings.HasPrefix(c.How, "LOCKED OUT") {
		t.Errorf("A2b: %s: %s%s\nfacts:\n%s", c.Outcome, c.How, c.Why, strings.Join(v.n.facts, "\n"))
	}
	if b.AfterSSH != "config" || b.AfterConsole != "config" || b.BackOutRead != "all" || len(b.BackOutLines) != b.BackOutWant {
		t.Errorf("A2b: ssh %q console %q read back %q (%d of %d lines)", b.AfterSSH, b.AfterConsole, b.BackOutRead, len(b.BackOutLines), b.BackOutWant)
	}
}

// IOS XE, the A-only run, with SSH that fails twice at the banner before it answers: every failed try is a fact with its step,
// the first failure asks the held console (which stands at `#` in A2) and logs break-glass in there again, and the login then
// works, the cell finishes, and the finished note has the three rows and no row named L98.
func TestL98FakePlaysTheAOnlyRunOnIOSXEWithASlowSSH(t *testing.T) {
	for _, sel := range []string{"iosxe", "iosxe1718"} {
		t.Run(sel, func(t *testing.T) { fakeAOnlyIOSXE(t, sel) })
	}
}

func fakeAOnlyIOSXE(t *testing.T, sel string) {
	v, r := fakeStopEnvBeforeTheNote(t, sel)
	r.stagedFail = 2
	if err := v.writeConfig(); err != nil {
		t.Fatalf("config: %v", err)
	}
	v.n.facts = nil
	v.only = map[string]bool{"A": true, "A1": true, "A2": true}
	v.keepTag = "-a2-fake"
	v.run()
	v.finishPartial("a2-fake")
	out, err := v.n.render()
	if err != nil {
		t.Fatal(err)
	}
	facts := strings.Join(v.n.facts, "\n")
	for _, want := range []string{
		"A2, login try 1,", "A2, login try 2,", "the router accepted the TCP connection and sent no SSH banner",
		"A2: break-glass on the console after the SSH failure: in", "The three minutes of login tries stopped while the console was asked",
	} {
		if !strings.Contains(facts, want) {
			t.Errorf("no %q in the facts:\n%s", want, facts)
		}
	}
	a2 := v.cell("A2")
	if a2 == nil || a2.Missing != "" || a2.ReadBack != "all" {
		t.Fatalf("A2 did not finish: %+v\n%s", a2, facts)
	}
	if v.cell("A2b") != nil {
		t.Error("the EOS back-out ran on IOS XE")
	}
	for _, id := range []string{"A", "A1", "A2"} {
		if !strings.Contains(out, id+" (partial run)") {
			t.Errorf("no row for %s", id)
		}
	}
	if strings.Contains(out, "control_not_run") {
		t.Error("a cell waited for a control")
	}
}

// B1's console stands at `Username:` after the lockout check. The diagnosis logs break-glass in there directly, asks the console,
// and never resets it through an SSH session (which would use the SSH that is failing).
func TestL98DiagnosisAtALoginPromptUsesNoSSH(t *testing.T) {
	v, r := fakeStopEnvBeforeTheNote(t, "iosxe1718")
	if err := v.writeConfig(); err != nil {
		t.Fatalf("config: %v", err)
	}
	v.n.facts = nil
	if !v.fresh(true) || !v.holdConsole() {
		t.Fatalf("no router or console: %s %v", v.halted, v.n.facts)
	}
	con := consoleTyper(v.held)
	_ = con.send("exit")
	if k, _ := l96WaitEnd(v.held, v.node, 0, 3*time.Second); k != "return" {
		t.Fatalf("the console shows %q after exit", k)
	}
	_ = con.send("")
	from := len(v.held.transcript())
	_ = from
	if k, _ := l96WaitEnd(v.held, v.node, 0, 3*time.Second); k != "login" {
		t.Fatalf("the console shows %q, want the login prompt", k)
	}
	before := r.sshOpens
	v.diagnoseOnConsole("B1", l98StageBanner)
	facts := strings.Join(v.n.facts, "\n")
	if r.sshOpens != before {
		t.Errorf("the diagnosis opened %d SSH sessions while SSH was failing", r.sshOpens-before)
	}
	for _, want := range []string{"the console stood at its login prompt (login), so break-glass logged in there directly", "break-glass on the console after the SSH failure: in"} {
		if !strings.Contains(facts, want) {
			t.Errorf("no %q in\n%s", want, facts)
		}
	}
}

// After B1's 45 s wait the console may have gone back to "Press RETURN": the diagnosis treats it like a login prompt, logs in
// there with no SSH session, and asks the console.
func TestL98DiagnosisAtPressReturnUsesNoSSH(t *testing.T) {
	v, r := fakeStopEnvBeforeTheNote(t, "iosxe1718")
	if err := v.writeConfig(); err != nil {
		t.Fatalf("config: %v", err)
	}
	v.n.facts = nil
	if !v.fresh(true) || !v.holdConsole() {
		t.Fatalf("no router or console: %s %v", v.halted, v.n.facts)
	}
	con := consoleTyper(v.held)
	_ = con.send("exit")
	if k, _ := l96WaitEnd(v.held, v.node, 0, 3*time.Second); k != "return" {
		t.Fatalf("the console shows %q after exit, want Press RETURN", k)
	}
	before := r.sshOpens
	v.diagnoseOnConsole("B1", l98StageBanner)
	facts := strings.Join(v.n.facts, "\n")
	if r.sshOpens != before {
		t.Errorf("the diagnosis opened %d SSH sessions while SSH was failing", r.sshOpens-before)
	}
	for _, want := range []string{"its login prompt (return), so break-glass logged in there directly", "break-glass on the console after the SSH failure: in"} {
		if !strings.Contains(facts, want) {
			t.Errorf("no %q in\n%s", want, facts)
		}
	}
}
