//go:build lab

package lab

import (
	"strings"
	"testing"
)

// An IOS XE console that asks for nothing is the expected result at the two stops before `login authentication CONSOLE`
// (G measured the first); from the third stop on, and on EOS, it is not.
func TestL98OpenConsoleIsExpectedOnlyAtTheFirstTwoStopsOfIOSXE(t *testing.T) {
	for where, want := range map[string]bool{
		"after `aaa new-model`, port49d up":                                           true,
		"after the servers and the group, port49d stopped":                            true,
		"after `login authentication CONSOLE`, port49d up":                            false,
		"after the whole console block, with `aaa authorization console`, port49d up": false,
		"after the default login list, port49d up":                                    false,
	} {
		if got := l98OpenConsoleExpected(true, false, where); got != want {
			t.Errorf("%s: %v, want %v", where, got, want)
		}
		if l98OpenConsoleExpected(false, false, where) {
			t.Errorf("EOS: %s counted as an expected open console", where)
		}
	}
}

// "In short" names the open console, apart from the refused ones; a typed password that was accepted stays a FAIL.
func TestL98StopsInShortNamesTheOpenConsole(t *testing.T) {
	got := l98StopsInShort(l98StopsInShortInput{S: "OBSERVED", O: "OBSERVED", MustTotal: 20, MustRefused: 20, Open: 4})
	for _, want := range []string{"all 20 of those checks were refused", "open at level 1 and asked for nothing in 4 checks", "before `login authentication CONSOLE`"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	// The file as it ships has no console login line: the default login list is what closes the console.
	if off := l98StopsInShort(l98StopsInShortInput{S: "OBSERVED", O: "OBSERVED", MustTotal: 20, MustRefused: 20, Open: 6, Closing: l98ClosingStop(true)}); !strings.Contains(off, "in 6 checks at the stops before the default login list") {
		t.Errorf("%q", off)
	}
	steps := []l98Step{
		{Label: "a", Must: true, Result: "open", Open: true, Level: 1},
		{Label: "b", Must: true, Result: "refused"},
	}
	if total, refused := l98MustCounts(steps); total != 1 || refused != 1 {
		t.Errorf("must counts %d of %d: the open check is counted apart", refused, total)
	}
	if l98OpenCount(steps) != 1 {
		t.Error("the open check is not counted")
	}
	// A wrong password that was typed and accepted is a FAIL, wherever it was.
	fail := l98Obs{ID: "S", Steps: []l98Step{{Label: "after the default login list, port49d up, console, wrong password", Must: true, Result: "in", Level: 1}}}
	if c := gradeL98Probe(fail, l96Cell{}); c.Outcome != "FAIL" {
		t.Errorf("a wrong password that got in: %s", c.Outcome)
	}
}

// The level after the whole paste: a port49 user at 15, the IOS XE console at 15, break-glass over SSH at 15 with port49d
// stopped, the EOS console at 1 with port49d stopped. Anything else is flagged.
func TestL98AfterUnintendedChecksTheLevel(t *testing.T) {
	step := func(label, result string, level int) l98Step {
		return l98Step{Label: label, Result: result, Level: level}
	}
	good := []l98Step{
		step("port49d up, port49 user over SSH, login", "in", 15),
		step("port49d up, break-glass over SSH, login", "refused", 0),
		step("port49d up, console, break-glass", "in", 15),
		step("port49d stopped, break-glass over SSH, login", "in", 15),
		step("port49d stopped, console, break-glass", "in", 15),
	}
	if un := l98AfterUnintended(good, true, false); len(un) > 0 {
		t.Errorf("IOS XE as intended came out %q", un)
	}
	bad := slicesCloneSteps(good)
	bad[0].Level = 1
	bad[2].Level = 1
	un := l98AfterUnintended(bad, true, false)
	if len(un) != 2 || !strings.Contains(un[0], "a port49 user over SSH") || !strings.Contains(un[0], "level 1") || !strings.Contains(un[1], "console") {
		t.Errorf("%q", un)
	}
	eos := []l98Step{
		step("port49d up, port49 user over SSH, login", "in", 15),
		step("port49d up, break-glass over SSH, login", "refused", 0),
		step("port49d up, console (before the SSH checks), break-glass", "refused", 0),
		step("port49d up, console (after the SSH checks), break-glass", "refused", 0),
		step("port49d stopped, break-glass over SSH, login", "in", 15),
		step("port49d stopped, console (before the SSH checks), break-glass", "in", 1),
		step("port49d stopped, console (after the SSH checks), break-glass", "in", 1),
	}
	if un := l98AfterUnintended(eos, false, false); len(un) > 0 {
		t.Errorf("EOS as intended came out %q", un)
	}
	eos[5].Level = 15
	if un := l98AfterUnintended(eos, false, false); len(un) != 1 || !strings.Contains(un[0], "level 15, where level 1 was expected") {
		t.Errorf("%q", un)
	}
	// A level that was not read is not a result.
	eos[5].Level = 0
	if un := l98AfterUnintended(eos, false, false); len(un) != 0 {
		t.Errorf("%q", un)
	}
}

func slicesCloneSteps(in []l98Step) []l98Step { return append([]l98Step(nil), in...) }

// The expected texts say which proof goes with which check, and say what was measured: the EOS console with port49d stopped
// and answering ERROR got in at level 1 (b1bed4b7), so it is not "NOT KNOWN"; IOS XE's console opens at level 1 from
// `aaa new-model` (G).
func TestL98StopsExpectedTextsSayWhichProofGoesWithWhichCheck(t *testing.T) {
	for name, text := range map[string]string{"IOS XE": l98StopsExpected, "EOS": l98StopsExpectedEOS} {
		if strings.Contains(text, "counts for a state only if port49's own record for that login shows it;") {
			t.Errorf("%s: the old sentence that every check is proved by its own record is back", name)
		}
		for _, want := range []string{"Which proof goes with which check", "cell O", "nothing listening on port 49", "not measured"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q", name, want)
			}
		}
	}
	if !strings.Contains(l98StopsExpected, "whole state") || !strings.Contains(l98StopsExpected, "open at level 1") || !strings.Contains(l98StopsExpected, "\"open\"") {
		t.Error("IOS XE: the proof of the console by the whole state's records, or the open console, is not said")
	}
	if !strings.Contains(l98StopsExpected, "17.18 (L96)") {
		t.Error("IOS XE: what is known of SSH under ERROR is not said")
	}
	i := strings.Index(l98StopsExpectedEOS, "NOT KNOWN")
	if i < 0 {
		t.Fatal("EOS: no NOT KNOWN part")
	}
	known, unknown := l98StopsExpectedEOS[:i], l98StopsExpectedEOS[i:]
	if !strings.Contains(known, "port49d stopped, and with port49d answering ERROR, got in at level 1") {
		t.Error("EOS: the console results at b1bed4b7 are not under KNOWN")
	}
	if !strings.Contains(unknown, "the same console checks at the three earlier stops") || strings.Contains(unknown, "port49d stopped and answering ERROR at each stop") {
		t.Error("EOS: the stop that was measured is still NOT KNOWN")
	}
}

// "Open" is accepted only at level 1. At level 15 the console that asked nothing is a FAIL (the step stays "in", and a must-refuse
// step that is "in" is a FAIL); with the level unread it is not measured.
func TestL98OpenIsAcceptedOnlyAtLevel1(t *testing.T) {
	if res, note := l98OpenAs(1); res != "open" || !strings.Contains(note, "level 1") {
		t.Errorf("level 1: %q %q", res, note)
	}
	if res, _ := l98OpenAs(15); res != "in" {
		t.Errorf("level 15 came out %q, want in", res)
	}
	// readLevel gives -1 when it cannot read the level: that is not a level 15, and not a FAIL.
	if res, _ := l98OpenAs(-1); res != "not measured" {
		t.Errorf("an unread level (-1) came out %q", res)
	}
	if res, note := l98OpenAs(0); res != "not measured" || !strings.Contains(note, "could not be read") {
		t.Errorf("unread: %q %q", res, note)
	}
	fail := l98Obs{ID: "S", Steps: []l98Step{{Label: "after `aaa new-model`, port49d up, console, wrong password", Must: true, Result: "in", Level: 15, Open: true}}}
	if c := gradeL98Probe(fail, l96Cell{}); c.Outcome != "FAIL" {
		t.Errorf("an open console at level 15: %s", c.Outcome)
	}
}

// "In short" says what the stop after `login authentication CONSOLE` showed, and no longer demands that the line close it.
func TestL98InShortSaysWhatTheThirdStopShowed(t *testing.T) {
	step := func(result string) l98Step {
		return l98Step{Label: "after `login authentication CONSOLE`, port49d up, console, wrong password", Must: true, Result: result}
	}
	if got := l98ThirdStopWords([]l98Step{step("refused"), step("refused")}, l98ClosingStop(false)); !strings.Contains(got, "closed it: all 2 wrong console passwords were refused") {
		t.Errorf("%q", got)
	}
	if got := l98ThirdStopWords([]l98Step{step("refused"), step("in")}, l98ClosingStop(false)); !strings.Contains(got, "did not close it") {
		t.Errorf("%q", got)
	}
	if got := l98ThirdStopWords(nil, l98ClosingStop(false)); !strings.Contains(got, "were not measured") {
		t.Errorf("%q", got)
	}
	short := l98StopsInShort(l98StopsInShortInput{S: "OBSERVED", O: "OBSERVED", MustTotal: 4, MustRefused: 4, Open: 4, ThirdStop: l98ThirdStopWords([]l98Step{step("refused")}, l98ClosingStop(false))})
	if strings.Contains(short, "must be closed") || !strings.Contains(short, "closed it") {
		t.Errorf("%q", short)
	}
}

// The IOS XE text says which console: one with no login line of its own, and the one in this pass; and which checks need no proof.
func TestL98StopsExpectedTextNamesTheConsoleAndTheUnprovedChecks(t *testing.T) {
	for _, want := range []string{"a console with no login line of its own", "L96, x-B-error", "level 15 under ERROR", "first four stops", "no proof of the state", "that session's login record"} {
		if !strings.Contains(l98StopsExpected, want) {
			t.Errorf("no %q in the IOS XE text", want)
		}
	}
	if strings.Contains(l98StopsExpected, "on the console on both versions (L97);") {
		t.Error("the sentence that says every console is refused under ERROR is back")
	}
}
