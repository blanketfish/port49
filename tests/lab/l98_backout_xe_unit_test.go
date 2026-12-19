package lab

import (
	"slices"
	"strings"
	"testing"
)

// The back-out is the one rev-l96 wrote down (iosxe-full-back-out.md), line for line, for the file as it is now: derived from the
// file's own lines, so a line added to the file is an error here and not a line left on a router.
func TestL98IOSXEBackOutIsTheWrittenOne(t *testing.T) {
	lines := l98Rendered(t, "cisco_iosxe")
	got, stops, err := l98IOSXEBackOut(lines)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"no aaa authorization commands 15 default group port49 local",
		"no aaa authorization config-commands",
		"no aaa authorization commands 7 default group port49 local",
		"no aaa authorization commands 1 default group port49 local",
		"no privilege exec level 7 clear counters",
		"no aaa accounting commands 15 default start-stop group port49",
		"no aaa accounting commands 7 default start-stop group port49",
		"no aaa accounting commands 1 default start-stop group port49",
		"no aaa accounting exec default start-stop group port49",
		"no aaa authentication enable default group port49",
		"aaa authorization exec default local",
		"aaa authentication login default local",
		"no aaa authorization console",
		"line con 0",
		" no authorization commands 15 CONSOLE",
		" no authorization commands 7 CONSOLE",
		" no authorization commands 1 CONSOLE",
		" no authorization exec CONSOLE",
		" no login authentication CONSOLE",
		"exit",
		"no aaa authorization commands 15 CONSOLE local",
		"no aaa authorization commands 7 CONSOLE local",
		"no aaa authorization commands 1 CONSOLE local",
		"no aaa authorization exec CONSOLE local",
		"no aaa authentication login CONSOLE local",
		"no aaa group server tacacs+ port49",
		"no tacacs server port49-1",
		"no tacacs server port49-2",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("not the written back-out:\n got  %q\n want %q", got, want)
	}
	// Eight stops, each after a block, in the order the blocks come, the last after the last line.
	var labels []string
	for _, s := range stops {
		labels = append(labels, s.Label)
	}
	wantAfter := []int{5, 9, 10, 11, 12, 25, 26, 28}
	if len(stops) != len(wantAfter) {
		t.Fatalf("%d stops: %q", len(stops), labels)
	}
	for i, s := range stops {
		if s.After != wantAfter[i] {
			t.Errorf("stop %d (%s) is after line %d, want %d", i+1, s.Label, s.After, wantAfter[i])
		}
	}
	// No stop is inside the console block: the checks leave the session at the top of the configuration.
	for _, s := range stops {
		if s.After > 12 && s.After < 25 {
			t.Errorf("a stop inside the console block: %+v", s)
		}
	}
	// The three lines that stay are never taken off, and `aaa new-model` is never typed with `no`.
	for _, ln := range got {
		if strings.Contains(ln, "new-model") {
			t.Errorf("the back-out touches aaa new-model: %q", ln)
		}
	}
	// The enable line comes off before the exec list changes, and the console login only after the default login list is `local`.
	idx := func(s string) int { return slices.Index(got, s) }
	if !(idx("no aaa authentication enable default group port49") < idx("aaa authorization exec default local") &&
		idx("aaa authentication login default local") < idx(" no login authentication CONSOLE")) {
		t.Error("the order that keeps a way in is not kept")
	}
}

// Before the default login list is `local` it still asks port49d, so ERROR is tried too; after it only up and stopped.
func TestL98XBStates(t *testing.T) {
	for i := 0; i < 8; i++ {
		want := 3
		if i >= 4 {
			want = 2
		}
		if got := l98XBStates(i); len(got) != want {
			t.Errorf("stop %d: %v", i+1, got)
		}
	}
}

// What the back-out left behind: anything that starts `aaa `, `tacacs ` or `privilege `, or a login/authorization line under a
// line, except the three that stay. A key is never repeated.
func TestL98XBLeft(t *testing.T) {
	clean := "hostname xe1\naaa new-model\naaa authentication login default local\naaa authorization exec default local\nline con 0\n stopbits 1\n"
	if got := l98XBLeft(clean, nil); len(got) != 0 {
		t.Errorf("a clean end state shows %q", got)
	}
	dirty := clean + "aaa accounting exec default start-stop group port49\ntacacs server port49-1\n key 7 " + l98Fresh(t) + "\nline vty 0 4\n login authentication CONSOLE\nprivilege exec level 7 clear counters\n"
	got := l98XBLeft(dirty, nil)
	if len(got) != 4 || got[0] != "aaa accounting exec default start-stop group port49" || got[1] != "tacacs server port49-1" ||
		got[2] != "login authentication CONSOLE" || got[3] != "privilege exec level 7 clear counters" {
		t.Errorf("%q", got)
	}
}

// A way in that was refused over SSH and on the console in one state is the first sentence of the row; a login that was not
// measured is not a refusal; the row is observed either way and never moves L98.
func TestL98XBRowNamesALockoutFirst(t *testing.T) {
	stops := []l98Stop{{After: 5, Label: "after command authorization is off"}, {After: 9, Label: "after accounting is off"}}
	step := func(label, result string, level int) l98Step {
		return l98Step{Label: label, Result: result, Level: level}
	}
	in := "after command authorization is off, port49d "
	steps := []l98Step{
		step(in+"up, break-glass over SSH, login", "refused", 0), step(in+"up, console, break-glass", "in", 15),
		step(in+"stopped, break-glass over SSH, login", "refused", 0), step(in+"stopped, console, break-glass", "refused", 0),
		step(in+"answering ERROR, break-glass over SSH, login", "refused", 0), step(in+"answering ERROR, console, break-glass", "unknown", 0),
	}
	o := l98Obs{ID: "XB", Want: 2, Steps: steps, XBRead: true, Lines: []l98Line{{N: 1, Verdict: "accepted"}, {N: 2, Text: "no x", Verdict: "refused", Said: "% Invalid input"}}}
	outcome, how, _ := l98XBRow(o, stops)
	if outcome != "OBSERVED" || !strings.HasPrefix(how, "LOCKED OUT: break-glass was refused over SSH and on the console after command authorization is off, port49d stopped.") {
		t.Errorf("%s: %s", outcome, how)
	}
	if strings.Contains(how, "answering ERROR") && strings.Contains(strings.SplitN(how, ".", 2)[0], "ERROR") {
		t.Errorf("an unmeasured console was counted as a refusal: %s", how)
	}
	for _, want := range []string{"1 of 2 lines were accepted", "line 2 (`no x`): % Invalid input", "not part of L98's result"} {
		if !strings.Contains(how, want) {
			t.Errorf("no %q in %s", want, how)
		}
	}
	left := l98Obs{ID: "XB", Want: 1, XBRead: true, XBLeft: []string{"aaa accounting exec default start-stop group port49"}}
	if _, how, _ := l98XBRow(left, nil); !strings.Contains(how, "still shows: aaa accounting exec") {
		t.Errorf("%s", how)
	}
	if outcome, _, why := l98XBRow(l98Obs{ID: "XB", Missing: "the_file_was_not_pasted_before_the_back_out"}, nil); outcome != l96NotMeasured || why == "" {
		t.Errorf("%s %s", outcome, why)
	}
}

// Findings come first: a way in without a password (the console asked for nothing, said so), no way to full control, and a way
// that was not measured.
func TestL98XBProblems(t *testing.T) {
	stops := []l98Stop{{After: 5, Label: "after command authorization is off"}}
	in := "after command authorization is off, port49d up, "
	step := func(label, result string, level int) l98Step {
		return l98Step{Label: label, Result: result, Level: level}
	}
	good := []l98Step{
		step(in+"break-glass over SSH, login", "in", 15), step(in+"console, break-glass", "in", 15),
	}
	if p := l98XBProblems(l98Obs{Steps: good}, stops); len(p) != 0 {
		t.Errorf("%q", p)
	}
	open := append(slices.Clone(good), l98Step{Label: in + "console, wrong password", Must: true, Result: "in", Level: 1, Note: "it asked for nothing, so no password was typed (the console asked for nothing)"})
	if p := l98XBProblems(l98Obs{Steps: open}, stops); len(p) != 1 || !strings.HasPrefix(p[0], "NO PASSWORD NEEDED") || !strings.Contains(p[0], "and the console asked for nothing") {
		t.Errorf("%q", p)
	}
	// Level 1 on both with `enable` refused on both: no way to full control, though neither login was refused.
	stuck := []l98Step{
		step(in+"break-glass over SSH, login", "in", 1), step(in+"break-glass over SSH, `enable` with the right secret", "refused", 0),
		step(in+"console, break-glass", "in", 1), step(in+"console, break-glass, `enable` with the right secret", "refused", 0),
	}
	if p := l98XBProblems(l98Obs{Steps: stuck}, stops); len(p) != 1 || !strings.HasPrefix(p[0], "NO WAY TO FULL CONTROL") {
		t.Errorf("%q", p)
	}
	// One way at level 1 with `enable` refused, the other not measured: not shown.
	unsure := []l98Step{
		step(in+"break-glass over SSH, login", "in", 1), step(in+"break-glass over SSH, `enable` with the right secret", "refused", 0),
		step(in+"console, break-glass", "unknown", 0),
	}
	if p := l98XBProblems(l98Obs{Steps: unsure}, stops); len(p) != 1 || !strings.HasPrefix(p[0], "Full control not shown") {
		t.Errorf("%q", p)
	}
	// Level 1 on the console, raised by `enable`, is full control.
	raised := []l98Step{
		step(in+"break-glass over SSH, login", "refused", 0),
		step(in+"console, break-glass", "in", 1), step(in+"console, break-glass, `enable` with the right secret", "in", 15),
	}
	if p := l98XBProblems(l98Obs{Steps: raised}, stops); len(p) != 0 {
		t.Errorf("%q", p)
	}
}

// The end check says the router no longer asks port49 only when all four things hold.
func TestL98XBNoLongerAsks(t *testing.T) {
	if got := l98XBNoLongerAsks(true, true, "refused", 0, 0, true); !strings.HasPrefix(got, "The router no longer asks port49:") {
		t.Errorf("%q", got)
	}
	for name, got := range map[string]string{
		"config":  l98XBNoLongerAsks(true, false, "refused", 0, 0, true),
		"user in": l98XBNoLongerAsks(true, true, "in", 0, 0, true),
		"records": l98XBNoLongerAsks(true, true, "refused", 2, 0, true),
		"syns":    l98XBNoLongerAsks(true, true, "refused", 0, 3, true),
	} {
		if !strings.HasPrefix(got, "The router still asks port49:") {
			t.Errorf("%s: %q", name, got)
		}
	}
	for name, got := range map[string]string{
		"user ?":   l98XBNoLongerAsks(true, true, "unknown", 0, 0, true),
		"no syns":  l98XBNoLongerAsks(true, true, "refused", 0, 0, false),
		"not read": l98XBNoLongerAsks(false, false, "refused", 0, 0, true),
	} {
		if !strings.HasPrefix(got, "It is not shown that the router no longer asks port49:") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A line the router showed right after `aaa new-model` alone is not a leftover.
func TestL98XBLeftLeavesOutTheBaseline(t *testing.T) {
	raw := "aaa new-model\naaa session-id common\naaa authentication login default local\naaa authorization exec default local\n"
	if got := l98XBLeft(raw, nil); len(got) != 1 || got[0] != "aaa session-id common" {
		t.Errorf("%q", got)
	}
	if got := l98XBLeft(raw, []string{"aaa session-id common"}); len(got) != 0 {
		t.Errorf("%q", got)
	}
}
