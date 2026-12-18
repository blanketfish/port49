//go:build lab

package lab

import (
	"strings"
	"testing"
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
