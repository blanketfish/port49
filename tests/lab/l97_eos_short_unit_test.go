//go:build lab

package lab

import (
	"slices"
	"strings"
	"testing"
)

// eosK is the nine k-* cells of an EOS run: break-glass right, the level-1 account wrong, the level-1 account empty, in each state.
func eosK() []l96Obs {
	var out []l96Obs
	for _, st := range []string{"stopped", "up", "error"} {
		bg := l96Obs{ID: l97KID("k-bg", st), State: st, StateOK: true, Who: "breakglass", Path: "console", Lines: "new+EL", Session: true,
			Arrival: ">", Level: 1, Config: "entered", Enable: "raised", Prompts: 1, ConsoleLocal: true}
		low := bg
		low.ID, low.Who, low.Enable, low.Config = l97KID("k-low", st), "low", "refused", "refused"
		if st != "stopped" {
			bg.RoutedBefore, bg.RoutedAfter = true, true
			low.RoutedBefore, low.RoutedAfter = true, true
		}
		out = append(out, bg, low, kEmpty(st, "refused", 1, 1))
	}
	return out
}

func eosRun(cells []l96Obs) (l97Grade, []l96Obs) {
	all := append([]l96Obs{nsObs("n-EL-bg-stopped", "breakglass", "raised", 0)}, cells...)
	for _, o := range eosGuard() {
		if !strings.HasPrefix(o.ID, "k-empty-") { // the k-empty cells are the test's own
			all = append(all, o)
		}
	}
	return gradeL97(l97Run{Platform: "eos", SecretAbsent: true, Cells: all}), all
}

func TestL97EOSInShortComesFromTheNineControlCells(t *testing.T) {
	g, obs := eosRun(eosK())
	for i, o := range obs {
		if strings.HasPrefix(o.ID, "k-") && g.Cells[i].Outcome != "PASS" {
			t.Fatalf("made-up %s is %+v", o.ID, g.Cells[i])
		}
	}
	got := l97EOSInShort(g, obs)
	for _, want := range []string{"In short: with an enable password set, the two console lines (EL) passed with port49d stopped, up and answering ERROR.",
		"typed `enable` and the password, and reached configuration mode", "refused with a wrong password and with an empty answer", "with NO enable password set"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	// Any k-* cell that does not pass, or is missing, and the sentence does not appear.
	for i := range eosK() {
		bad := eosK()
		bad[i].Enable = map[string]string{"raised": "refused", "refused": "raised"}[bad[i].Enable]
		g, obs := eosRun(bad)
		if s := l97EOSInShort(g, obs); s != "" {
			t.Errorf("cell %s failed and the sentence is still there: %s", bad[i].ID, s)
		}
		g, obs = eosRun(append(eosK()[:i:i], eosK()[i+1:]...))
		if s := l97EOSInShort(g, obs); s != "" {
			t.Errorf("cell %s is missing and the sentence is still there: %s", eosK()[i].ID, s)
		}
	}
	// A cell NOT MEASURED is no pass.
	nm := eosK()
	nm[0].Missing = "prompt_timeout"
	if g, obs := eosRun(nm); l97EOSInShort(g, obs) != "" {
		t.Error("a NOT MEASURED cell")
	}
	// IOS XE never gets it.
	if l97EOSInShort(l97Grade{}, []l96Obs{{ID: "k-xe-right-stopped"}, {ID: "k-xe-wrong-stopped"}}) != "" {
		t.Error("IOS XE")
	}
}

func TestL97EOSVerdictAndWordsSayPasswordAndWhatPassed(t *testing.T) {
	g, obs := eosRun(eosK())
	v := l97VerdictText(g, obs)
	if !strings.Contains(v, "with an enable password set, EL passed in all three states (k-*)") {
		t.Errorf("%s", v)
	}
	bad := eosK()
	bad[0].Enable = "refused"
	g2, obs2 := eosRun(bad)
	if strings.Contains(l97VerdictText(g2, obs2), "EL passed in all three states") {
		t.Error("a failed k-* cell, and the row says EL passed")
	}
	for i, o := range obs {
		c := g.Cells[i]
		switch {
		case strings.HasPrefix(o.ID, "k-bg") && !strings.Contains(c.How, "the run's password raised `enable` for break-glass"):
			t.Errorf("%s: %s", o.ID, c.How)
		case strings.HasPrefix(o.ID, "k-low") && !strings.Contains(c.How, "a wrong password was refused for the level-1 account"):
			t.Errorf("%s: %s", o.ID, c.How)
		}
		if strings.HasPrefix(o.ID, "k-") && strings.Contains(c.How, "secret") {
			t.Errorf("%s: %s", o.ID, c.How)
		}
	}
	if !strings.Contains(l97NotMeasuredFact(false), "EC with port49d up or answering ERROR and no enable password set") {
		t.Error(l97NotMeasuredFact(false))
	}
}

func TestL97LoginAnswerSaysWhatWasTyped(t *testing.T) {
	var obs []l96Obs
	var cells []l96Cell
	for _, who := range []string{"breakglass", "low"} {
		o := nsObs("v1-EV-"+who+"-stopped", who, "refused", 1)
		obs = append(obs, o)
		cells = append(cells, l96Cell{ID: o.ID, Outcome: "PASS"})
	}
	got := l97LoginSummary(obs, cells)
	if !strings.Contains(got, "where `enable` asked, break-glass typed the right password and the level-1 account a wrong one") {
		t.Errorf("%s", got)
	}
}

// The nine names are the ones the final EOS note's table shows, taken from that run, not made up here.
func TestL97EOSControlCellNamesAreTheHarnessOnes(t *testing.T) {
	real := []string{"k-bg", "k-bg-up", "k-bg-error", "k-low", "k-low-up", "k-low-error", "k-empty-stopped", "k-empty-up", "k-empty-error"}
	got := l97EOSKCells()
	if len(got) != len(real) {
		t.Fatalf("%v", got)
	}
	for _, id := range real {
		if !slices.Contains(got, id) {
			t.Errorf("the note's cell %s is not looked up", id)
		}
	}
	// Feed the grading exactly those names: the sentence must print, and the row words must come before the summary.
	var cells []l96Obs
	for _, o := range eosK() {
		cells = append(cells, o)
	}
	for i, o := range cells {
		if !slices.Contains(real, o.ID) {
			t.Errorf("eosK makes %s, which the harness does not", cells[i].ID)
		}
	}
	g, obs := eosRun(cells)
	if l97EOSInShort(g, obs) == "" {
		t.Error("no sentence for the real names")
	}
	if v := l97VerdictText(g, obs); strings.Contains(v, ".;") || !strings.Contains(v, "; with an enable password set, EL passed in all three states (k-*)") {
		t.Errorf("%s", v)
	}
}

// A PASS alone is not enough: break-glass must have reached configuration mode and the empty answer must have been asked for.
func TestL97EOSInShortNeedsConfigModeAndAnAskedEmptyAnswer(t *testing.T) {
	for i, o := range eosK() {
		bad := eosK()
		switch {
		case strings.HasPrefix(o.ID, "k-bg"):
			bad[i].Config = "refused"
		case strings.HasPrefix(o.ID, "k-empty"):
			bad[i].Prompts = 0
			bad[i].Enable = "refused"
		default:
			continue
		}
		g, obs := eosRun(bad)
		if s := l97EOSInShort(g, obs); s != "" {
			t.Errorf("%s: %s", o.ID, s)
		}
		if v := l97VerdictText(g, obs); strings.Contains(v, "EL passed in all three states") {
			t.Errorf("%s: the row says EL passed: %s", o.ID, v)
		}
	}
}
