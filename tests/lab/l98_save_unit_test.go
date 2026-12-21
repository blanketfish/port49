package lab

import (
	"os"
	"strings"
	"testing"
)

// The save check: after the last line, who can run `write memory`, shown by the AAA lines in `show startup-config`, not by
// the command printing OK. These are the pure parts; the lab part is in l98_test.go.

func TestL98AAALinesAreTheFilesAAACommands(t *testing.T) {
	file := l98Rendered(t, "cisco_iosxe")
	aaa := l98AAALines(file)
	if len(aaa) < 10 {
		t.Fatalf("%d AAA lines", len(aaa))
	}
	for _, ln := range aaa {
		if !strings.HasPrefix(ln, "aaa ") {
			t.Errorf("%q is not an AAA line", ln)
		}
	}
	// The servers and the console lines are not AAA lines: the check is about the lines that decide who gets in.
	for _, ln := range aaa {
		if strings.Contains(ln, "tacacs server") || strings.HasPrefix(ln, "line con") {
			t.Errorf("%q", ln)
		}
	}
}

func TestL98SaveShown(t *testing.T) {
	file := []string{"aaa new-model", "tacacs server p1", "aaa authentication login default group port49 local", "aaa authorization console"}
	// Nothing saved: IOS XE says there is no startup config, or the filtered view is empty.
	for _, raw := range []string{"startup-config is not present", "", "xe1#show startup-config | include aaa\r\nxe1#"} {
		if p, total, _ := l98SaveShown(raw, file); p != 0 || total != 3 {
			t.Errorf("%q: %d of %d", raw, p, total)
		}
	}
	if _, _, absent := l98SaveShown("startup-config is not present", file); !absent {
		t.Error("a missing startup-config is not read as absent")
	}
	// All of them, with the device's own echo and prompt around them.
	all := "show startup-config | include aaa\r\naaa new-model\r\naaa authentication login default group port49 local\r\naaa authorization console\r\nxe1#"
	if p, total, absent := l98SaveShown(all, file); p != 3 || total != 3 || absent {
		t.Errorf("%d of %d, absent %v", p, total, absent)
	}
	// Two of three.
	if p, _, _ := l98SaveShown("aaa new-model\naaa authorization console\n", file); p != 2 {
		t.Errorf("%d", p)
	}
	// A line that is only a prefix of a file line is not that line.
	if p, _, _ := l98SaveShown("aaa authentication login default group port49 local extra\n", file); p != 0 {
		t.Errorf("a longer line counted: %d", p)
	}
}

func TestL98SaveOutcome(t *testing.T) {
	read := func(a l98SaveAttempt) l98SaveAttempt { a.Read, a.Total = true, 10; return a }
	for _, tc := range []struct {
		name string
		a    l98SaveAttempt
		want string
	}{
		{"refused, nothing changed", read(l98SaveAttempt{Ran: "refused"}), "refused"},
		{"saved: all the lines, none before", read(l98SaveAttempt{Ran: "ran", After: 10}), "saved"},
		{"ran, nothing in the file", read(l98SaveAttempt{Ran: "ran"}), "not_saved"},
		{"ran, some of the lines", read(l98SaveAttempt{Ran: "ran", After: 4}), "partly_saved"},
		// The one before had saved them: this one proves nothing.
		{"saved before, saved after", read(l98SaveAttempt{Ran: "ran", Before: 10, After: 10}), "not_provable"},
		{"some before, all after", read(l98SaveAttempt{Ran: "ran", Before: 3, After: 10}), "not_provable"},
		// A refusal after which the file grew is not a refusal we can read.
		{"refused but the file grew", read(l98SaveAttempt{Ran: "refused", After: 5}), "unknown"},
		{"no readback", l98SaveAttempt{Ran: "ran", Total: 10, After: 10}, "unknown"},
		{"no answer", read(l98SaveAttempt{Ran: "no_prompt"}), "unknown"},
		{"not tried", read(l98SaveAttempt{Ran: "not_tried"}), "unknown"},
	} {
		if got := l98SaveOutcome(tc.a); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// The save sentence is in the cell's words once, for D, F and A1, and never moves the verdict.
func TestL98SaveSentenceIsInTheCellOnce(t *testing.T) {
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{pasted("C", 5)}}
	save := []l98SaveAttempt{{Who: "the pasting session", Ran: "refused", Read: true, Total: 10}, {Who: "a port49 user over SSH", Ran: "ran", Read: true, Total: 10, After: 10}}
	for _, id := range []string{"D", "F"} {
		o := pasted(id, 5)
		o.Save = save
		c := gradeL98Cell(o, r)
		if c.Outcome != "PASS" || strings.Count(c.How, "`write memory`:") != 1 || !strings.Contains(c.How, "a port49 user over SSH saved it (10 of 10 AAA lines") {
			t.Errorf("%s: %+v", id, c)
		}
		o.Save = nil
		if c := gradeL98Cell(o, r); c.Outcome != "PASS" || strings.Contains(c.How, "write memory") {
			t.Errorf("%s with no save check: %+v", id, c)
		}
	}
	a1 := l98Obs{ID: "A1", Platform: "iosxe", StateOK: true, PortUser: "in", Console: "config", Save: save}
	if c := gradeL98Cell(a1, r); c.Outcome != "PASS" || strings.Count(c.How, "`write memory`:") != 1 {
		t.Errorf("A1: %+v", c)
	}
	// Whatever the save check found, the verdict does not move.
	a1.Save = []l98SaveAttempt{{Who: "the pasting session", Ran: "no_prompt"}}
	if c := gradeL98Cell(a1, r); c.Outcome != "PASS" {
		t.Errorf("an unread save check moved the verdict: %+v", c)
	}
}

// A reading of startup-config counts only if the lines are there, the router says it has none, or the answer holds no error
// words and port49 did not deny the command. Otherwise "none of the AAA lines is there" would be false.
func TestL98SaveReadable(t *testing.T) {
	for _, tc := range []struct {
		name, words    string
		present        int
		absent, denied bool
		want           bool
	}{
		{"the lines are there", "aaa new-model\r\n", 3, false, false, true},
		{"the router says there is no startup-config", "startup-config is not present", 0, true, false, true},
		{"an empty filtered answer", "", 0, false, false, true},
		{"the command was refused", "% Invalid input detected at '^' marker.", 0, false, false, false},
		{"authorization failed", "Command authorization failed.", 0, false, false, false},
		{"port49 denied it, whatever it printed", "", 0, false, true, false},
		{"an error line", "% Error opening nvram:/startup-config (No such file)", 0, false, false, false},
		{"the file could not be read just after a save", "Unable to read startup-config", 0, false, false, false},
		// Lines present outweigh stray words around them.
		{"lines and a word", "aaa new-model\r\n% note", 1, false, false, true},
	} {
		if got := l98SaveReadable(tc.words, tc.present, tc.absent, tc.denied); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// A "not tried" or "not read" try says why, in the router's or the harness's words.
func TestL98SaveSentenceKeepsTheReason(t *testing.T) {
	got := l98SaveSentence([]l98SaveAttempt{
		{Who: "break-glass on the console", Ran: "not_tried", Words: "the console login gave refused", Total: 10},
		{Who: "a port49 user over SSH", Ran: "no_prompt", Read: true, Total: 10, Words: "Building configuration..."},
	})
	for _, want := range []string{"break-glass on the console: not read (not tried; the console login gave refused)", "a port49 user over SSH: not read (no prompt; Building configuration...)"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
}

// EOS documents `write erase` and `erase startup-config`; the check tries them in turn and takes whichever the switch
// accepts. A refusal is the switch's own (invalid input, ambiguous, incomplete, or port49's denial), never a guess.
func TestL98EraseCommands(t *testing.T) {
	if got := l98EraseCommands(true); len(got) != 1 || got[0] != "erase startup-config" {
		t.Errorf("IOS XE: %v", got)
	}
	got := l98EraseCommands(false)
	if len(got) != 2 || got[0] != "write erase" || got[1] != "erase startup-config" {
		t.Errorf("EOS: %v", got)
	}
	for _, tc := range []struct {
		words string
		took  bool
	}{
		{"", true},
		{"Erasing the nvram filesystem will remove all configuration files! Continue? [confirm][OK]Erase of nvram: complete", true},
		{"% Invalid input", false},
		{"sw1#write erase\n% Something the switch worded its own way\nsw1#", false},
		{"Erase of nvram: complete\n%SYS-7-NV_BLOCK_INIT: Initialized the geometry of nvram", true},
		{"% Incomplete command", false},
		{"% Ambiguous command", false},
		{"Authorization denied for command 'write erase': port49: not allowed", false},
		{"Command authorization failed.", false},
	} {
		if got := l98EraseTook(tc.words); got != tc.took {
			t.Errorf("%q: %v", tc.words, got)
		}
	}
}

// The erase note says one of three true things: no prompt came back, the command was refused, or no refusal wording was seen
// (which does not show the erase happened).
func TestL98EraseOutcomeWords(t *testing.T) {
	for _, tc := range []struct {
		noPrompt, refused bool
		want              string
	}{
		{true, false, "no prompt came back"},
		{true, true, "no prompt came back"},
		{false, true, "was refused"},
		{false, false, "no refusal wording seen; this does not show the erase happened"},
	} {
		if got := l98EraseOutcome(tc.noPrompt, tc.refused); got != tc.want {
			t.Errorf("%+v: %q", tc, got)
		}
	}
}

// The lab part is read from its source: where the check runs, in which order, and that it erases first when lines are held.
func TestL98SaveCheckHarnessKeepsItsRules(t *testing.T) {
	read := func(name string) string {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	main, save := read("l98_test.go"), read("l98_save_test.go")
	between := func(s, from, to string) string {
		i := strings.Index(s, from)
		if i < 0 {
			t.Fatalf("no %q", from)
		}
		j := strings.Index(s[i:], to)
		if j < 0 {
			t.Fatalf("no %q after %q", to, from)
		}
		return s[i : i+j]
	}
	// D and F end in dAfter, which saves last of all; A1 saves while the pasting session is still open.
	if d := between(main, "func (v *l98Env) dAfter(", "\n}\n"); !strings.Contains(d, "v.saveCheck(c, o)") {
		t.Error("dAfter no longer runs the save check")
	}
	a1 := between(main, "func (v *l98Env) cellA1(", "func (v *l98Env) cellA2(")
	if i, j := strings.Index(a1, "v.saveCheck(v.pasteC, &o)"), strings.Index(a1, "v.closePaste()"); i < 0 || j < 0 || i > j {
		t.Error("A1 must save before it closes the pasting session")
	}
	// The order: the pasting session, a port49 user over SSH, then (IOS XE) break-glass on the console.
	sc := between(save, "func (v *l98Env) saveCheck(", "\n}\n")
	i, j, k := strings.Index(sc, `"the pasting session"`), strings.Index(sc, `"a port49 user over SSH"`), strings.Index(sc, `"break-glass on the console"`)
	if i < 0 || j < i || k < j || !strings.Contains(sc, "if v.xe && !v.conOff {") {
		t.Error("the save check must try the pasting session, a port49 user, then (IOS XE) the console")
	}
	// A reading is believed only through l98SaveReadable; the console is reset through the reader's session; the result is
	// also a fact of its own.
	if !strings.Contains(sc, "l98SaveReadable(said, p, absent, denied)") || !strings.Contains(sc, "v.resetConsole(label, rc)") ||
		!strings.Contains(sc, `v.n.fact(o.ID + ", the save check: "`) {
		t.Error("the save check must believe a reading only through l98SaveReadable, reset the console through rc, and write its result as a fact")
	}
	// Before a try the startup config must hold none of the file's AAA lines, or the try can't be credited.
	if !strings.Contains(sc, "v.eraseStartup(rc)") || !strings.Contains(sc, "cur.present > 0") {
		t.Error("the save check no longer erases the startup config when an earlier try left the lines there")
	}
}

func TestL98SaveSentence(t *testing.T) {
	as := []l98SaveAttempt{
		{Who: "the pasting session", Ran: "refused", Read: true, Total: 10},
		{Who: "a port49 user over SSH", Ran: "ran", Read: true, Total: 10, After: 10},
		{Who: "break-glass on the console", Ran: "ran", Read: true, Total: 10, After: 10, Asked: true, Words: "Destination filename [startup-config]?"},
	}
	got := l98SaveSentence(as)
	for _, want := range []string{
		"`write memory`: the pasting session was refused",
		"a port49 user over SSH saved it (10 of 10 AAA lines are in startup-config)",
		"break-glass on the console saved it",
		"the router asked: Destination filename [startup-config]?",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	// Nothing was saved by anyone else.
	if !strings.Contains(l98SaveSentence(as[:1]), "refused") || l98SaveSentence(nil) != "" {
		t.Error("the sentence for one attempt or none")
	}
	// An unprovable attempt says why, in words.
	np := l98SaveSentence([]l98SaveAttempt{{Who: "break-glass on the console", Ran: "ran", Read: true, Total: 10, Before: 10, After: 10}})
	if !strings.Contains(np, "not shown: startup-config already held the lines") {
		t.Errorf("%q", np)
	}
}
