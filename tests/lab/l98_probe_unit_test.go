package lab

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The enable-order probe (stops 5, 6a and 6 of order D, and the same stops in order D2, the enable line after the default
// login and exec lists). These are the pure parts; the cell that runs them is in l98_probe_test.go.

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

func TestL98OrderD2PutsTheEnableLineRightAfterTheDefaultLists(t *testing.T) {
	for _, ref := range []string{"cisco_iosxe", "arista_eos"} {
		file := l98Rendered(t, ref)
		d, err := l98OrderDFor(file)
		if err != nil {
			t.Fatal(err)
		}
		d2, err := l98OrderD2For(file)
		if err != nil {
			t.Fatal(err)
		}
		if len(d2) != len(d) {
			t.Fatalf("%s: D has %d lines and D2 %d", ref, len(d), len(d2))
		}
		a, b := slices.Clone(d), slices.Clone(d2)
		slices.Sort(a)
		slices.Sort(b)
		if !slices.Equal(a, b) {
			t.Errorf("%s: D2 is not the same lines as D", ref)
		}
		en, ex := probeIndex(t, d2, "aaa authentication enable default"), probeIndex(t, d2, "aaa authorization exec default")
		if en != ex+1 {
			t.Errorf("%s: the enable line is at %d and the default exec list at %d: not adjacent", ref, en, ex)
		}
		if first := probeIndex(t, d2, "aaa accounting "); first < en {
			t.Errorf("%s: accounting (%d) comes before the enable line (%d)", ref, first, en)
		}
		// In D the enable line comes before the default login list.
		if probeIndex(t, d, "aaa authentication enable default") > probeIndex(t, d, "aaa authentication login default") {
			t.Errorf("%s: order D no longer puts the enable line before the default login list", ref)
		}
	}
}

func TestL98ProbeStops(t *testing.T) {
	file := l98Rendered(t, "cisco_iosxe")
	d, _ := l98OrderDFor(file)
	d2, _ := l98OrderD2For(file)
	for _, tc := range []struct {
		order string
		lines []string
		want  []string // the line each stop comes after
	}{
		{"D", d, []string{"aaa authentication enable default", "aaa authentication login default", "aaa authorization exec default"}},
		{"D2", d2, []string{"aaa authentication login default", "aaa authorization exec default", "aaa authentication enable default"}},
	} {
		stops, err := l98ProbeStops(tc.order, tc.lines)
		if err != nil {
			t.Fatalf("%s: %v", tc.order, err)
		}
		if len(stops) != 3 {
			t.Fatalf("%s: %d stops", tc.order, len(stops))
		}
		for i, s := range stops {
			if got := tc.lines[s.After-1]; !strings.HasPrefix(got, tc.want[i]) {
				t.Errorf("%s stop %d (%s) comes after %q, want a line starting %q", tc.order, i, s.Label, got, tc.want[i])
			}
			if i > 0 && s.After <= stops[i-1].After {
				t.Errorf("%s: stops are not in order", tc.order)
			}
		}
	}
	if _, err := l98ProbeStops("D3", d); err == nil {
		t.Error("an order the probe does not know must be an error")
	}
	if _, err := l98ProbeStops("D", []string{"aaa new-model"}); err == nil {
		t.Error("a file with none of the lines must be an error")
	}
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
	// A step that could not be read makes the cell NOT MEASURED, never a pass.
	unknown := l98Step{Label: "stop 6, port49d up, console, break-glass", Result: "unknown"}
	if c := gradeL98Probe(probeObs(ok, unknown), l96Cell{}); c.Outcome != l96NotMeasured || !strings.HasPrefix(c.Why, "step_unclear_stop_6") {
		t.Errorf("%+v", c)
	}
	// A step that claims port49d is up with no record to show it is not proved.
	claim := l98Step{Label: "stop 6, port49d up, break-glass over SSH", Result: "refused", Need: "port49_up"}
	if c := gradeL98Probe(probeObs(ok, claim), l96Cell{}); c.Outcome != l96NotMeasured || !strings.HasPrefix(c.Why, "state_not_proved_stop_6") {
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
	raw, err := os.ReadFile("l98_probe_test.go")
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
	if b := body("probeBegin"); !strings.Contains(b, "v.n.facts = nil") || !strings.Contains(b, "l98ProbeEnableSeeds(") {
		t.Error("probeBegin must give the note its own opening facts and the port49 users their enable tokens")
	}
	if b := body("probeState"); !strings.Contains(b, `"console, wrong password", v.x.wrong, true`) {
		t.Error("the console's wrong password is no longer a step that must be refused")
	}
	// `enable` at level 15 raises nothing: the session goes back to level 1 first.
	if b := body("probeEnable"); !strings.Contains(b, `"disable"`) {
		t.Error("probeEnable no longer drops to level 1 before `enable`")
	}
	// Each state change waits until port49 records the router asking again; the counter starts over with new tokens.
	if b := body("probeStop"); !strings.Contains(b, "v.waitAsking()") || !strings.Contains(b, "v.portLogins = 0") ||
		strings.Index(b, `v.probeState(o, c, st, "up")`) > strings.Index(b, `v.probeState(o, c, st, "stopped")`) {
		t.Error("probeStop must check up, then stopped, then restart port49d, reset the port49 users and wait for the router to ask again")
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
