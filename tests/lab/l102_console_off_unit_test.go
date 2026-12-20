//go:build lab

package lab

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// L102 is L98's harness on the IOS XE file as it ships: the console's own lists are commented out (decision 74), so the
// console follows the default lists. These tests hold the harness to that file. The fake router's console, with the lists
// off, does what is expected and not yet measured; a test here shows the harness reads it, not what a router does.

// The twelve lines the harness turns on are the ones the files ship commented out, in the files' order, right ahead of
// `aaa authorization console`; with them on, the file is the one L98 measured.
func TestL102ConsoleListsAreTheFilesCommentedLines(t *testing.T) {
	for _, name := range []string{"cisco_iosxe.cfg", "cisco_iosxe-tls.cfg"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "device-aaa", name))
		if err != nil {
			t.Fatal(err)
		}
		var off strings.Builder
		for _, l := range l98XEConsoleLists {
			off.WriteString("! " + l + "\n")
		}
		if !strings.Contains(string(b), "\n"+off.String()+"aaa authorization console\n") {
			t.Errorf("%s: the twelve lines are not commented out, in order, right ahead of `aaa authorization console`", name)
		}
	}
	shipped := l98Shipped(t, "cisco_iosxe")
	if l98HasConsoleLists(shipped) || slices.ContainsFunc(shipped, func(l string) bool { return strings.Contains(l, "CONSOLE") || l == "line con 0" }) {
		t.Fatal("the shipped file has a console line of its own")
	}
	on, err := l98WithConsoleLists(shipped)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.Index(on, "aaa authorization console")
	if len(on) != len(shipped)+12 || at < 12 || !slices.Equal(on[at-12:at], l98XEConsoleLists) || on[at+1] != "aaa authentication login default group port49 local" {
		t.Errorf("with the lists on the file is not the measured one: %q", on)
	}
	// With its comments, the commented-out lines lose their `! ` in place, and nothing else moves.
	raw := l98WithComments(t, "cisco_iosxe")
	var cmds []string
	for _, l := range raw {
		if !isCommentOrBlank(l) {
			cmds = append(cmds, l)
		}
	}
	if !slices.Equal(cmds, on) {
		t.Error("the file with its comments, lists on, has other commands than the file without them")
	}
	if again, err := l98WithConsoleLists(on); err != nil || !slices.Equal(again, on) {
		t.Errorf("turning the lists on twice changed the file: %v", err)
	}
	if _, err := l98WithConsoleLists([]string{"aaa new-model"}); err == nil {
		t.Error("a file with no `aaa authorization console` was accepted")
	}
}

// An IOS XE run writes L102 unless the lists are turned on; an EOS run always writes L98. No run of the file as it ships can
// write over a note of L98.
func TestL102EntryAndNoteNames(t *testing.T) {
	t.Setenv(l98ConsoleListsEnv, "")
	for sel, want := range map[string][2]string{
		"iosxe":     {"L102", "L102-cisco_iosxe.md"},
		"iosxe1718": {"L102", "L102-cisco_iosxe-iosxe1718.md"},
		"eos":       {"L98", "L98-arista_eos.md"},
	} {
		if got := [2]string{l98Entry(sel), l98NoteName(sel)}; got != want {
			t.Errorf("%s: %v, want %v", sel, got, want)
		}
	}
	if got := l98CaptureName("iosxe1718"); got != "L102-iosxe1718" {
		t.Errorf("capture name %q", got)
	}
	t.Setenv(l98ConsoleListsEnv, "on")
	if l98Entry("iosxe") != "L98" || l98NoteName("iosxe1718") != "L98-cisco_iosxe-iosxe1718.md" || l98ConsoleOff("iosxe") {
		t.Errorf("with the lists on: %s %s", l98Entry("iosxe"), l98NoteName("iosxe1718"))
	}
}

// The file as it ships stops at seven places: the console block is one line. The first three are before the default login
// list, where nothing asks port49d for a login.
func TestL102StopPoints(t *testing.T) {
	d, err := l98OrderDFor(l98Shipped(t, "cisco_iosxe"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d, l98Shipped(t, "cisco_iosxe")) {
		t.Error("the shipped file is not in order D")
	}
	stops, err := l98DStopPoints(d)
	if err != nil {
		t.Fatal(err)
	}
	var labels []string
	for i, s := range stops {
		labels = append(labels, s.Label)
		if i > 0 && s.After <= stops[i-1].After {
			t.Errorf("stop %q is not after the one before", s.Label)
		}
		if _, inside := l98BlockHead(d, s.After); inside {
			t.Errorf("stop %q is inside a block", s.Label)
		}
	}
	want := []string{"after `aaa new-model`", "after the servers and the group", "after `aaa authorization console`", "after the default login list",
		"after the default exec list", "after the enable line", "after `commands 1` and `7`"}
	if !slices.Equal(labels, want) {
		t.Fatalf("stops %q", labels)
	}
	if early := l98EarlyStops(stops); early != 3 {
		t.Errorf("%d early stops, want 3", early)
	}
	states := l98StatesFor(l98EarlyStops(stops))
	if len(states(2)) != 2 || !slices.Contains(states(3), "error") {
		t.Errorf("states: %v then %v", states(2), states(3))
	}
	// With the lists on it is the eight of L98, four of them early.
	on, err := l98DStopPoints(l98Rendered(t, "cisco_iosxe"))
	if err != nil || len(on) != 8 || l98EarlyStops(on) != 4 {
		t.Errorf("with the lists on: %d stops, %d early, %v", len(on), l98EarlyStops(on), err)
	}
}

// What is expected of the console with its own lists off: open until the default login list, refused while port49d is up,
// level 15 while it is stopped; and after the paste (A1, D, F) refused, where the file with the lists on reached configuration mode.
func TestL102ConsoleExpectations(t *testing.T) {
	for where, want := range map[string]bool{
		"after `aaa new-model`, port49d up":                 true,
		"after the servers and the group, port49d stopped":  true,
		"after `aaa authorization console`, port49d up":     true,
		"after the default login list, port49d up":          false,
		"after `commands 1` and `7`, port49d stopped":       false,
		"after `login authentication CONSOLE`, port49d up":  false,
		"after the whole console block, with `aaa authori`": false,
	} {
		if got := l98OpenConsoleExpected(true, true, where); got != want {
			t.Errorf("%s: open expected %v, want %v", where, got, want)
		}
	}
	if l98OpenConsoleExpected(true, false, "after `aaa authorization console`, port49d up") {
		t.Error("with the lists on, an open console after the console block is expected")
	}
	step := func(label, result string, level int) l98Step {
		return l98Step{Label: label, Result: result, Level: level, Need: "x", Proved: true}
	}
	after := func(console string, consoleLevel int) []l98Step {
		return []l98Step{
			step("s, port49d up, port49 user over SSH, login", "in", 15),
			step("s, port49d up, break-glass over SSH, login", "refused", 0),
			step("s, port49d up, console, break-glass", console, consoleLevel),
			step("s, port49d stopped, break-glass over SSH, login", "in", 15),
			step("s, port49d stopped, console, break-glass", "in", 15),
		}
	}
	if un := l98AfterUnintended(after("refused", 0), true, true); len(un) != 0 {
		t.Errorf("the expected result was called unintended: %v", un)
	}
	if un := l98AfterUnintended(after("in", 15), true, true); len(un) != 1 || !strings.Contains(un[0], "break-glass on the console with port49d up") {
		t.Errorf("break-glass in on the console while port49d is up: %v", un)
	}
	// With port49d stopped the console must give level 15: level 1 there leaves break-glass no full control on the console.
	low := after("refused", 0)
	low[4].Level = 1
	if un := l98AfterUnintended(low, true, true); len(un) != 1 || !strings.Contains(un[0], "level 1, where level 15 was expected") {
		t.Errorf("level 1 on the console with port49d stopped: %v", un)
	}
	// The same steps with the lists on say the opposite about port49d up.
	if un := l98AfterUnintended(after("refused", 0), true, false); len(un) != 1 {
		t.Errorf("with the lists on a refused console is unintended: %v", un)
	}

	a1 := l98Obs{ID: "A1", Platform: "iosxe", StateOK: true, PortUser: "in", Console: "refused", ConsoleOff: true}
	run := l98Run{Platform: "iosxe", Cells: []l98Obs{l98PassingControl("iosxe"), a1}}
	if c := gradeL98Cell(a1, run); c.Outcome != "PASS" || !strings.Contains(c.How, "break-glass was refused on the console, as over SSH") {
		t.Errorf("A1, console refused: %+v", c)
	}
	for _, console := range []string{"config", "level1"} {
		a1.Console = console
		if c := gradeL98Cell(a1, run); c.Outcome != "FAIL" || !strings.Contains(c.How, "was not refused on the console while port49d answered") {
			t.Errorf("A1, console %s: %+v", console, c)
		}
	}
	a1.Console = "unknown"
	if c := gradeL98Cell(a1, run); c.Outcome != l96NotMeasured {
		t.Errorf("A1, console not read: %+v", c)
	}
}

// Cell S on a fake router that has the file as it ships: every check gives a result, the console is open only at the three
// stops before the default login list, and from that list on it does what the default lists say.
func TestL102FakeRouterPlaysCellS(t *testing.T) {
	l98ShippedConsole(t)
	v, _ := fakeStopEnv(t, "iosxe")
	if !v.conOff || l98HasConsoleLists(v.lines) || v.n.id != "L102-stops" && v.n.id != "L102" {
		t.Fatalf("not the file as it ships: conOff %v, id %q", v.conOff, v.n.id)
	}
	v.cellStops()
	o := v.cell("S")
	if o == nil || o.Missing != "" {
		t.Fatalf("cell S did not finish: %+v; facts: %s", o, strings.Join(v.n.facts, "\n"))
	}
	if bad := stepsUnknown(o); len(bad) > 0 {
		t.Errorf("%d checks gave no measured result:\n%s\nfacts:\n%s", len(bad), strings.Join(bad, "\n"), strings.Join(v.n.facts, "\n"))
	}
	opens := 0
	for _, s := range o.Steps {
		if s.Must && s.Result == "open" {
			opens++
			if !l98OpenConsoleExpected(true, true, s.Label) || s.Level != 1 {
				t.Errorf("an open console where it is not expected, or not at level 1: %s (level %d)", s.Label, s.Level)
			}
			continue
		}
		if s.Must && s.Result != "refused" {
			t.Errorf("a check that must be refused came out %q: %s", s.Result, s.Label)
		}
	}
	if opens != 6 {
		t.Errorf("%d open-console checks, want 6 (three stops, port49d up and stopped)", opens)
	}
	want := map[string]string{
		"after the default login list, port49d up, break-glass over SSH, login":       "refused",
		"after the default login list, port49d up, console, wrong password":           "refused",
		"after the default login list, port49d up, console, break-glass":              "refused",
		"after the default login list, port49d answering ERROR, console, break-glass": "refused",
		"after the default login list, port49d stopped, console, wrong password":      "refused",
		"after the default login list, port49d stopped, console, break-glass":         "in at level 1",
		"after the default exec list, port49d stopped, console, break-glass":          "in at level 15",
		"after the default exec list, port49d up, console, break-glass":               "refused",
		"after `commands 1` and `7`, port49d stopped, console, break-glass":           "in at level 15",
		// A console at level 1 is asked for `enable`, and one at level 15 with port49d stopped for configuration mode.
		"after the default login list, port49d stopped, console, break-glass, `enable` with the right secret": "in at level 15",
		"after the default exec list, port49d stopped, console, break-glass, `configure terminal`":            "in at level 15, configuration mode opened",
		"after `commands 1` and `7`, port49d stopped, console, break-glass, `configure terminal`":             "in at level 15, configuration mode opened",
		"after `commands 1` and `7`, port49d answering ERROR, console, break-glass":                           "refused",
		"after the default exec list, port49d stopped, break-glass over SSH, login":                           "in at level 15",
		"after the default exec list, port49d up, port49 user over SSH, login":                                "in at level 15",
		"after the default login list, port49d answering ERROR, break-glass over SSH, login":                  "refused",
	}
	for _, s := range o.Steps {
		if w, ok := want[s.Label]; ok {
			if got := l98StepWords(s); !strings.HasPrefix(got, w) {
				t.Errorf("%s: %q, want %q", s.Label, got, w)
			}
			// Once the default login list is in, a console login is proved by its own record, as an SSH login is.
			if strings.Contains(s.Label, ", console, ") && s.Need == "" {
				t.Errorf("%s: a console login that asks port49d was not proved by its own records", s.Label)
			}
			delete(want, s.Label)
		}
	}
	for label := range want {
		t.Errorf("no such check in the cell: %s", label)
	}
}

// The whole stop pass on the file as it ships: every cell runs, the four resumes break off from the default login list on, and
// nothing a login did is called unintended.
func TestL102FakeRouterPlaysTheWholeStopPass(t *testing.T) {
	l98ShippedConsole(t)
	v, _ := fakeStopEnvBeforeTheNote(t, "iosxe")
	v.runStopPass()
	if len(v.n.facts) == 0 || !strings.HasPrefix(v.n.facts[0], "In short: ") {
		t.Fatalf("the note has no In short line: %v", v.n.facts)
	}
	short := v.n.facts[0]
	t.Log(short)
	for _, want := range []string{"of those checks were refused", "in 9 checks at the stops before the default login list", "closed it", "at 0 of the 4 stops where ERROR was tried",
		"R1 (after the default login list)", "R4 (after `commands 1` and `7`)", "the whole file went in again as"} {
		if !strings.Contains(short, want) {
			t.Errorf("In short lacks %q: %s", want, short)
		}
	}
	if strings.Contains(short, "UNEXPECTED") {
		t.Errorf("a login did what nobody intended: %s", short)
	}
	for _, id := range []string{"S", "O", "R1", "R2", "R3", "R4"} {
		if o := v.cell(id); o == nil || o.Missing != "" {
			t.Errorf("cell %s did not run to its end: %+v", id, o)
		}
	}
	facts := strings.Join(v.n.facts, "\n")
	for _, want := range []string{"This run pastes the file as it ships", "stops at seven places", "first three stops"} {
		if !strings.Contains(facts, want) {
			t.Errorf("the note's facts lack %q", want)
		}
	}
	// Nobody finishes a broken-off paste on the console while port49d is up.
	for _, id := range []string{"R1", "R2", "R3", "R4"} {
		o := v.cell(id)
		if o == nil {
			continue
		}
		for _, a := range o.Resume {
			if a.Who == "break-glass on the console" && a.Finished() {
				t.Errorf("%s: break-glass finished the paste on the console with port49d up", id)
			}
		}
	}
}

// The first paste of the file as it ships, on a fake router: A and A1 pass with break-glass refused on the console, and A2 is
// not needed.
func TestL102FakePlaysTheFirstPaste(t *testing.T) {
	l98ShippedConsole(t)
	v, _ := fakeStopEnvBeforeTheNote(t, "iosxe")
	if err := v.writeConfig(); err != nil {
		t.Fatalf("config: %v", err)
	}
	v.n.facts = nil
	v.only = map[string]bool{"A": true, "A1": true, "A2": true}
	v.keepTag = "-l102-fake"
	v.run()
	run := l98Run{Platform: v.sel, Cells: v.cells, Partial: true}
	facts := strings.Join(v.n.facts, "\n")
	for _, id := range []string{"A", "A1", "A2"} {
		if v.cell(id) == nil {
			t.Fatalf("cell %s did not run\n%s", id, facts)
		}
	}
	// The fake router does not play a port49 user's `show` or the save, so A and A1 are not graded here; A2 is.
	if a := v.cell("A"); a.Missing != "" || len(a.refused()) > 0 || a.ReadBack != "all" || len(a.Lines) != len(v.lines) {
		t.Errorf("A: the file as it ships did not go in whole: %+v\n%s", a, facts)
	}
	if c := gradeL98Cell(*v.cell("A2"), run); c.Outcome != "NOT NEEDED" {
		t.Errorf("A2: %s %s %s", c.Outcome, c.How, c.Why)
	}
	a1 := v.cell("A1")
	if a1 != nil && a1.Console != "refused" {
		t.Errorf("A1: the console gave break-glass %q with port49d up", a1.Console)
	}
	if a1 != nil {
		for _, s := range a1.Save {
			if s.Who == "break-glass on the console" {
				t.Error("the save check tried the console, which refuses break-glass while port49d answers")
			}
		}
	}
}
