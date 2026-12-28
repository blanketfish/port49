package lab

import (
	crand "crypto/rand"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/deviceaaa"
)

func l98Values(eos bool) deviceaaa.Values {
	v := deviceaaa.Values{Servers: []string{"172.100.100.1", "172.100.100.2"}, BreakGlass: "breakglass", TLSPort: 300,
		ServerName: "xe1", CertID: "c", SourceAddress: "172.100.100.41", MgmtVRF: "clab-mgmt", SourceInterface: "GigabitEthernet1"}
	if eos {
		v.MgmtVRF, v.SourceInterface = "default", "Management1"
	}
	return v
}

// l98Rendered is the file's lines as L98 measured them: on IOS XE with the console's own lists turned on. l98Shipped is the
// file as it ships.
func l98Rendered(t *testing.T, ref string) []string {
	t.Helper()
	lines := l98Shipped(t, ref)
	if ref == "cisco_iosxe" {
		var err error
		if lines, err = l98WithConsoleLists(lines); err != nil {
			t.Fatal(err)
		}
	}
	return lines
}

func l98Shipped(t *testing.T, ref string) []string {
	t.Helper()
	lines, err := deviceaaa.Render(ref, "tcp", l98Values(ref == "arista_eos"), "labsecret")
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

// l98ShippedConsole makes a test of the harness play the IOS XE file as it ships, with the console's own lists off.
func l98ShippedConsole(t *testing.T) { t.Setenv(l98ConsoleListsEnv, "off") }

func l98File(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "device-aaa", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func l98ConsolePage(t *testing.T, ref string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", l98ConsolePages[ref]))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func indexOfLine(lines []string, prefix string) int {
	for i, l := range lines {
		if strings.HasPrefix(l, prefix) {
			return i
		}
	}
	return -1
}

func TestL98OrderDKeepsEveryLineOfTheShippedFiles(t *testing.T) {
	for _, ref := range []string{"cisco_iosxe", "arista_eos"} {
		lines := l98Rendered(t, ref)
		d, err := l98OrderDFor(lines)
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		a, b := slices.Clone(lines), slices.Clone(d)
		slices.Sort(a)
		slices.Sort(b)
		if !slices.Equal(a, b) {
			t.Errorf("%s: order D dropped or added lines", ref)
		}
		if len(d) != len(lines) {
			t.Errorf("%s: %d lines in order D, %d in the file", ref, len(d), len(lines))
		}
		// The line that turns command authorization on for the top level is last of all.
		last := "aaa authorization commands 15 default"
		if ref == "arista_eos" {
			last = "aaa authorization commands all default"
		}
		if d[len(d)-1][:len(last)] != last {
			t.Errorf("%s: order D ends with %q, want %q", ref, d[len(d)-1], last)
		}
		// Accounting is in before the last authorization line.
		if indexOfLine(d, "aaa accounting") > indexOfLine(d, last) {
			t.Errorf("%s: accounting comes after %s", ref, last)
		}
	}
	xe, _ := l98OrderDFor(l98Rendered(t, "cisco_iosxe"))
	// The new order (the probe's D2): servers and group, console block, login and exec lists, enable line, accounting,
	// commands 1 and 7, config-commands.
	order := []string{"tacacs server port49-1", "aaa group server tacacs+ port49", "aaa authentication login CONSOLE", "aaa authorization console",
		"aaa authentication login default", "aaa authorization exec default", "aaa authentication enable default", "aaa accounting exec",
		"aaa authorization commands 1 default", "aaa authorization commands 7 default", "aaa authorization config-commands", "aaa authorization commands 15 default"}
	prev := -1
	for _, p := range order {
		i := indexOfLine(xe, p)
		if i < 0 || i < prev {
			t.Errorf("order D: %q is at %d, after %d expected", p, i, prev)
		}
		prev = i
	}
	// An indented line stays under its parent.
	i := indexOfLine(xe, "tacacs server port49-1")
	if !strings.HasPrefix(xe[i+1], " address ipv4") {
		t.Errorf("a server's lines were separated from it: %q", xe[i+1])
	}
	// A line the table does not know is an error, so a change to the file shows up.
	if _, err := l98OrderDFor(append(l98Rendered(t, "cisco_iosxe"), "ip http server")); err == nil {
		t.Error("an unknown line was placed silently")
	}
}

func TestL98BackOutIsReadFromTheFiles(t *testing.T) {
	xe, err := l98BackOutLines(l98ConsolePage(t, "cisco_iosxe"))
	if err != nil {
		t.Fatal(err)
	}
	// The lines that turn the console's own lists off again: each of the twelve undone, the line's own before the lists, and
	// `aaa authorization console` kept.
	for _, l := range l98XEConsoleLists {
		want := "no " + l
		switch {
		case l == "line con 0" || l == "exit":
			want = l
		case strings.HasPrefix(l, " "):
			want = " no " + strings.TrimSpace(l)
		}
		if !slices.Contains(xe, want) {
			t.Errorf("the IOS XE lines lack %q: %q", want, xe)
		}
	}
	if len(xe) != len(l98XEConsoleLists) || xe[0] != "line con 0" || slices.Contains(xe, "no aaa authorization console") ||
		slices.Index(xe, " no login authentication CONSOLE") > slices.Index(xe, "no aaa authentication login CONSOLE local") {
		t.Errorf("the lines that turn the console's own lists off are not the file's: %q", xe)
	}
	on, off, err := l98EOSBackOut(l98ConsolePage(t, "arista_eos"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(on, []string{"aaa authentication login console local", "aaa authentication enable console local"}) ||
		!slices.Equal(off, []string{"no aaa authentication enable console local", "no aaa authentication login console local"}) {
		t.Errorf("EOS: on %q off %q", on, off)
	}
	if _, err := l98BackOutLines("! nothing here\n"); err == nil {
		t.Error("a file with no back-out was accepted")
	}
}

func TestL98ClassifyReadsRefusalsAndNotWarnings(t *testing.T) {
	cases := map[string]string{
		"":                              "accepted",
		"xe1(config)#":                  "accepted",
		"Command authorization failed.": "refused",
		"% Invalid input detected at '^' marker.":                                                                         "refused",
		"% Authorization denied for command 'aaa authorization commands 15 default group port49 local'":                   "refused",
		"%Authorization without the global command 'aaa authorization console' is useless":                                "accepted",
		"%Authorization without the global command 'aaa authorization console' is useless\nCommand authorization failed.": "refused",
		"% Incomplete command.": "refused",
	}
	for said, want := range cases {
		if got := l98Classify(said); got != want {
			t.Errorf("%q: %s, want %s", said, got, want)
		}
	}
}

// l98Fresh is a value made at run time: a fixture shaped like a key is never a literal in the source.
func l98Fresh(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := crand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestL98LineShown(t *testing.T) {
	hidden, typed := l98Fresh(t), l98Fresh(t)
	keyed := func(kind int, v string) string { return fmt.Sprintf("key %d %s", kind, v) }
	raw := "aaa new-model\ntacacs server port49-1\n address ipv4 172.100.100.1\n " + keyed(7, hidden) + "\n timeout 5\n" +
		"tacacs-server host 172.100.100.1 " + keyed(7, hidden) + "\naaa authorization commands 1 default group port49 local\n"
	shown := l98Shown(raw)
	for _, ok := range []string{"aaa new-model", " address ipv4 172.100.100.1", " " + keyed(0, typed), "tacacs-server host 172.100.100.1 vrf default " + keyed(0, typed),
		"aaa authorization commands 1 default group port49 local", "exit"} {
		if !l98LineShown(shown, ok) {
			t.Errorf("%q should be shown", ok)
		}
	}
	for _, bad := range []string{"aaa authorization commands 7 default group port49 local", "tacacs-server host 172.100.100.2 " + keyed(0, typed), "aaa accounting exec default start-stop group port49"} {
		if l98LineShown(shown, bad) {
			t.Errorf("%q should not be shown", bad)
		}
	}
	if got := l98NotShown(raw, []string{"aaa new-model", "aaa accounting exec default start-stop group port49", "exit"}); !slices.Equal(got, []int{2}) {
		t.Errorf("not shown: %v", got)
	}
}

func TestL98Gone(t *testing.T) {
	back := []string{"aaa authentication enable default group port49 enable", "no aaa authorization console", "line con 0", " no authorization exec CONSOLE", "exit"}
	raw := "aaa authentication enable default group port49 enable\nline con 0\n login authentication CONSOLE\n"
	if got := l98Gone(raw, back); len(got) != 0 {
		t.Errorf("everything is gone: %v", got)
	}
	raw += "aaa authorization console\nline con 0\n authorization exec CONSOLE\n"
	if got := l98Gone(raw, back); !slices.Equal(got, []int{2, 4}) {
		t.Errorf("two are still there: %v", got)
	}
	// A line that is not a `no` must be there.
	if got := l98Gone("hostname x\n", back[:1]); !slices.Equal(got, []int{1}) {
		t.Errorf("the old enable line is not back: %v", got)
	}
}

// ---------------------------------------------------------------------------------------------------------------------

func accepted(n int, text string) l98Line {
	return l98Line{N: n, Text: text, Verdict: "accepted", Took: 800 * time.Millisecond}
}

func pasted(id string, n int) l98Obs {
	o := l98Obs{ID: id, Platform: "iosxe", Port49d: "running", Inventory: "out", StateOK: true, Want: n, ReadBack: "all"}
	for i := 1; i <= n; i++ {
		o.Lines = append(o.Lines, accepted(i, fmt.Sprintf("line %d", i)))
	}
	switch id {
	case "D", "F":
		o.PortUser, o.Console, o.LastCmd = "in", "config", "refused"
	case "B1":
		o.LockoutSSH = "commands_refused"
	}
	return o
}

func TestGradeL98PasteCells(t *testing.T) {
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{pasted("C", 5)}}
	for _, id := range []string{"A", "D", "F", "B1"} {
		c := gradeL98Cell(pasted(id, 5), r)
		// F is one write, so it has no line count to give.
		if c.Outcome != "PASS" || strings.Contains(c.How, "5 lines") != (id != "F") {
			t.Errorf("%s: %+v", id, c)
		}
	}
	// A refused line is a FAIL that names it, with the device's words.
	bad := pasted("A", 5)
	bad.Lines[2] = l98Line{N: 3, Text: "aaa authorization commands 15 default group port49 local", Verdict: "refused", Said: "Command authorization failed."}
	if c := gradeL98Cell(bad, r); c.Outcome != "FAIL" || !strings.Contains(c.How, "line 3") || !strings.Contains(c.How, "Command authorization failed.") {
		t.Errorf("refused: %+v", c)
	}
	// No answer in time is NOT MEASURED, never refused.
	slow := pasted("A", 5)
	slow.Lines[1].Verdict = "no_answer"
	if c := gradeL98Cell(slow, r); c.Outcome != l96NotMeasured || c.Why != "no_answer_for_line_2" {
		t.Errorf("no answer: %+v", c)
	}
	// A paste that stopped short, an unproved state, a missing line in the config, an unread config, the router
	// answering by itself and a missing port49 record are each NOT MEASURED.
	short := pasted("A", 5)
	short.Lines = short.Lines[:3]
	unproved := pasted("A", 5)
	unproved.StateOK = false
	missing := pasted("A", 5)
	missing.ReadBack, missing.NotShown = "missing", []int{4}
	unread := pasted("A", 5)
	unread.ReadBack = ""
	local := pasted("A", 5)
	local.Local = true
	norec := pasted("A", 5)
	norec.NoRecords = true
	for name, o := range map[string]l98Obs{"short": short, "unproved": unproved, "missing": missing, "unread": unread, "local": local, "no record": norec} {
		if c := gradeL98Cell(o, r); c.Outcome != l96NotMeasured {
			t.Errorf("%s: %+v", name, c)
		}
	}
	// A2 on a pasted router says what it did: the console's own lists turned off again, and that port49 is not removed.
	if c := gradeL98Cell(pasted("A2", 4), r); c.Outcome != "PASS" || !strings.Contains(c.How, "the console's own lists were turned off again") || !strings.Contains(c.How, "doesn't remove port49") {
		t.Errorf("A2: %+v", c)
	}
	// The file as it ships has nothing to turn off: A2 is not needed, and the row does not wait on it.
	off := l98Obs{ID: "A2", Platform: "iosxe", ConsoleOff: true, NotNeeded: true}
	if c := gradeL98Cell(off, r); c.Outcome != "NOT NEEDED" || !strings.Contains(c.How, "nothing to turn off again") {
		t.Errorf("A2 with the console's own lists off: %+v", c)
	}
	// With port49d stopped the config was read back another way, and the words say so.
	stopped := pasted("B1", 3)
	stopped.ReadBackHow = "port49d stopped"
	if c := gradeL98Cell(stopped, r); !strings.Contains(c.How, "port49d stopped") {
		t.Errorf("read back: %+v", c)
	}
}

func TestGradeL98ControlFailureMakesEveryCellNotMeasured(t *testing.T) {
	cBad := pasted("C", 5)
	cBad.Lines[0] = l98Line{N: 1, Text: "aaa new-model", Verdict: "refused", Said: "% Invalid input"}
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{cBad, pasted("A", 5), pasted("B1", 5)}}
	g := gradeL98(r)
	if g.Cells[0].Outcome != "FAIL" || !strings.Contains(g.Cells[0].How, "the control failed") {
		t.Errorf("C: %+v", g.Cells[0])
	}
	for _, c := range g.Cells[1:] {
		if c.Outcome != l96NotMeasured || c.Why != "control_failed" {
			t.Errorf("%+v", c)
		}
	}
	if g.Verdict != l96NotMeasured || g.Why != "control_failed" {
		t.Errorf("row: %+v", g)
	}
	// No control at all is the same.
	if c := gradeL98Cell(pasted("A", 5), l98Run{Platform: "iosxe"}); c.Why != "control_not_run" {
		t.Errorf("%+v", c)
	}
}

func TestGradeL98BIsObservedAndNeverFailsTheRow(t *testing.T) {
	b := pasted("B", 8)
	b.Inventory = "in"
	b.Lines = b.Lines[:5]
	b.Lines[4] = l98Line{N: 5, Text: "aaa authorization commands 1 default group port49 local", Verdict: "refused", Said: "Command authorization failed.",
		Records: []string{"authorize_command deny command_denied"}}
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{pasted("C", 5), b}}
	c := gradeL98Cell(b, r)
	if c.Outcome != "OBSERVED" || !strings.Contains(c.How, "4 lines accepted, then line 5") {
		t.Errorf("%+v", c)
	}
	// If B is not refused, the warning in the files is wrong, and the cell says it.
	all := pasted("B", 8)
	all.Inventory = "in"
	if c := gradeL98Cell(all, r); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "is wrong for this router") {
		t.Errorf("%+v", c)
	}
	// A line with no answer is NOT MEASURED even in B.
	na := pasted("B", 8)
	na.Lines[3].Verdict = "no_answer"
	if c := gradeL98Cell(na, r); c.Outcome != l96NotMeasured {
		t.Errorf("%+v", c)
	}
}

func TestGradeL98A1(t *testing.T) {
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{pasted("C", 5)}}
	a1 := l98Obs{ID: "A1", Platform: "iosxe", StateOK: true, Inventory: "in", PortUser: "in", Console: "config"}
	if c := gradeL98Cell(a1, r); c.Outcome != "PASS" || !strings.Contains(c.How, "console") {
		t.Errorf("%+v", c)
	}
	a1.Console = "level1"
	if c := gradeL98Cell(a1, r); c.Outcome != "FAIL" || !strings.Contains(c.How, "level1") {
		t.Errorf("break-glass with no way in: %+v", c)
	}
	a1.Console, a1.PortUser = "config", "refused"
	if c := gradeL98Cell(a1, r); c.Outcome != "FAIL" {
		t.Errorf("%+v", c)
	}
	a1.PortUser, a1.Console = "unknown", "config"
	if c := gradeL98Cell(a1, r); c.Outcome != l96NotMeasured {
		t.Errorf("%+v", c)
	}
	// EOS has no console cell: the port49 user alone decides.
	eos := l98Obs{ID: "A1", Platform: "eos", StateOK: true, PortUser: "in"}
	if c := gradeL98Cell(eos, l98Run{Platform: "eos", Cells: []l98Obs{pasted("C", 5)}}); c.Outcome != "PASS" || strings.Contains(c.How, "console") {
		t.Errorf("%+v", c)
	}
}

// The opening fact names only the cells an image runs: IOS XE has no Dstop, EOS has no G; every image runs F.
func TestL98FreshCells(t *testing.T) {
	for sel, want := range map[string]string{
		"iosxe":     "C, B, A, D, G and F",
		"iosxe1718": "C, B, A, D, G and F",
		"eos":       "C, B, A, D, Dstop and F",
	} {
		if got := l98FreshCells(sel); got != want {
			t.Errorf("%s: %q, want %q", sel, got, want)
		}
	}
}

// The two other lists in the opening facts name only the cells an image runs; EOS keeps its text.
func TestL98RunCells(t *testing.T) {
	for _, tc := range []struct{ sel, order, saved string }{
		{"iosxe", "D and F", "D, F and A1"},
		{"iosxe1718", "D and F", "D, F and A1"},
		{"eos", "D, Dstop and F", "D, F and A1"},
	} {
		if got := l98RunCells(tc.sel, "D", "Dstop", "F"); got != tc.order {
			t.Errorf("%s order: %q, want %q", tc.sel, got, tc.order)
		}
		if got := l98RunCells(tc.sel, "D", "F", "A1"); got != tc.saved {
			t.Errorf("%s save: %q, want %q", tc.sel, got, tc.saved)
		}
	}
}

func TestL98NewOrderCells(t *testing.T) {
	for sel, want := range map[string]string{
		"iosxe":     "cells D and F paste",
		"iosxe1718": "cells D and F paste",
		"eos":       "cells D, Dstop and F paste",
	} {
		if got := l98NewOrderCells(sel); got != want {
			t.Errorf("%s: %q, want %q", sel, got, want)
		}
	}
}

// A console login says what the console asked, in order. An open console asked for nothing, and then no name and no password
// were typed: the words must not say a wrong password was typed.
func TestL98AskedWords(t *testing.T) {
	for _, tc := range []struct {
		asked []string
		want  string
	}{
		{nil, "the console asked for nothing, so no user name and no password was typed"},
		{[]string{"a user name", "a password"}, "it asked for a user name and a password, and both were typed"},
		{[]string{"a user name"}, "it asked for a user name only"},
		{[]string{"a password"}, "it asked for a password only"},
	} {
		if got := l98AskedWords(tc.asked); got != tc.want {
			t.Errorf("%v: %q", tc.asked, got)
		}
	}
	open := l98Step{Label: "after `aaa new-model` alone, break-glass with a wrong password on the console", Result: "in", Level: 1, Note: l98AskedWords(nil)}
	if got := l98StepWords(open); got != "in at level 1, the console asked for nothing, so no user name and no password was typed" {
		t.Errorf("%q", got)
	}
	asked := l98Step{Result: "in", Level: 1, Note: l98AskedWords([]string{"a user name", "a password"})}
	if got := l98StepWords(asked); !strings.Contains(got, "in at level 1, it asked for a user name and a password, and both were typed") {
		t.Errorf("%q", got)
	}
}

// A record that came at once is "under 1 s", never "0 s": 0 read as no record at all in the final EOS note.
func TestL98FirstRecordWords(t *testing.T) {
	if got := l98FirstRecordWords(0, true, 5*time.Minute); !strings.Contains(got, "under 1 s") || strings.Contains(got, "0s") {
		t.Errorf("%q", got)
	}
	if got := l98FirstRecordWords(0, false, 5*time.Minute); !strings.Contains(got, "no port49 record") || !strings.Contains(got, "5m0s") {
		t.Errorf("%q", got)
	}
	if got := l98FirstRecordWords(37*time.Second, true, 5*time.Minute); !strings.Contains(got, "came 37s after") {
		t.Errorf("%q", got)
	}
}

// EOS's refused console login, as the final note's kept text shows it: a real login shows the name at `login:`; an empty line
// at `login:` shows none, then a password prompt and "Login incorrect". Only the first is a refusal of break-glass.
func TestL98ShowsUserTyped(t *testing.T) {
	real := "leaf1 login: breakglass\r\nPassword: \r\nError in authentication.\r\nLogin incorrect\r\nleaf1 login: "
	empty := "Login incorrect\r\nleaf1 login: \r\nPassword: \r\nLogin incorrect\r\nleaf1 login: "
	if !l98ShowsUserTyped(real, 0, "breakglass") {
		t.Error("a login with the name at the prompt was not recognised")
	}
	if l98ShowsUserTyped(empty, 0, "breakglass") {
		t.Error("an empty user name was taken for break-glass")
	}
	// The step began at the end of the old text, on the line `leaf1 login: `: the name typed after it is the step's own.
	old := "Login incorrect\r\nleaf1 login: "
	if !l98ShowsUserTyped(old+"breakglass\r\nPassword: \r\nLogin incorrect\r\nleaf1 login: ", len(old), "breakglass") {
		t.Error("a name typed at the prompt the step began on was not recognised")
	}
	if l98ShowsUserTyped(old+"\r\nPassword: \r\nLogin incorrect\r\nleaf1 login: ", len(old), "breakglass") {
		t.Error("an empty line at the prompt the step began on was taken for the name")
	}
}

func TestGradeL98RowAndAnswer(t *testing.T) {
	cells := []l98Obs{pasted("C", 5), pasted("B1", 3), pasted("A", 5), {ID: "A1", Platform: "iosxe", StateOK: true, PortUser: "in", Console: "config"}, pasted("A2", 4), pasted("D", 5)}
	r := l98Run{Platform: "iosxe", Cells: cells}
	g := gradeL98(r)
	if g.Verdict != "PASS" {
		t.Fatalf("%+v", g)
	}
	ans := l98Answer(r, g)
	for _, want := range []string{"Paste first, then add the router to the inventory", "paste the whole file again", "The new order finished"} {
		if !strings.Contains(ans, want) {
			t.Errorf("the answer lacks %q: %s", want, ans)
		}
	}
	// A FAIL in A is the row's FAIL; a FAIL in D or F moves nothing.
	badA := slices.Clone(cells)
	badA[2] = pasted("A", 5)
	badA[2].Lines[0].Verdict = "refused"
	g = gradeL98(l98Run{Platform: "iosxe", Cells: badA})
	if g.Verdict != "FAIL" || g.Why != "A" {
		t.Errorf("%+v", g)
	}
	if a := l98Answer(l98Run{Platform: "iosxe", Cells: badA}, g); !strings.Contains(a, "the order must change before release") {
		t.Errorf("%s", a)
	}
	badD := slices.Clone(cells)
	badD[5] = pasted("D", 5)
	badD[5].Lines[0].Verdict = "refused"
	if g = gradeL98(l98Run{Platform: "iosxe", Cells: badD}); g.Verdict != "PASS" {
		t.Errorf("D moved the row: %+v", g)
	}
	// A required cell that never ran is NOT MEASURED.
	if g = gradeL98(l98Run{Platform: "iosxe", Cells: cells[:3]}); g.Verdict != l96NotMeasured || !strings.Contains(g.Why, "A1") {
		t.Errorf("%+v", g)
	}
}

func TestL98PlanRunsTheControlFirstAndFOnEveryImage(t *testing.T) {
	xe, other := l98Cells("iosxe"), l98Cells("eos")
	if xe[0] != "C" || other[0] != "C" || xe[len(xe)-1] != "F" || !slices.Contains(other, "F") || !slices.Contains(l98Cells("iosxe1718"), "F") {
		t.Errorf("%v %v", xe, other)
	}
	if slices.Index(xe, "A") > slices.Index(xe, "A1") || slices.Index(xe, "A1") > slices.Index(xe, "A2") || slices.Index(xe, "B") > slices.Index(xe, "B1") {
		t.Errorf("a follow-up runs before its cell: %v", xe)
	}
}

// The note's sentences are the cells' words. Cells are made up at random and each sentence is checked against its cell.
func TestL98NoteSentencesAgreeWithTheirCells(t *testing.T) {
	for seed := int64(1); seed <= 200; seed++ {
		rng := rand.New(rand.NewSource(seed))
		var cells []l98Obs
		for _, id := range []string{"C", "B", "B1", "A", "A1", "A2", "D", "F"} {
			o := pasted(id, 6)
			for i := range o.Lines {
				switch rng.Intn(12) {
				case 0:
					o.Lines[i].Verdict, o.Lines[i].Said = "refused", "Command authorization failed."
				case 1:
					o.Lines[i].Verdict = "no_answer"
				}
			}
			o.StateOK = rng.Intn(10) > 0
			o.ReadBack = []string{"all", "all", "missing", ""}[rng.Intn(4)]
			o.PortUser = []string{"in", "refused", "unknown"}[rng.Intn(3)]
			o.Console = []string{"config", "level1", "unknown"}[rng.Intn(3)]
			cells = append(cells, o)
		}
		r := l98Run{Platform: "iosxe", Cells: cells}
		g := gradeL98(r)
		for i, o := range cells {
			c := g.Cells[i]
			s := l98Sentence(o, c)
			switch c.Outcome {
			case "PASS":
				if !strings.Contains(s, "pass") || len(o.refused()) > 0 && o.ID != "A1" && o.ID != "B" || len(o.noAnswer()) > 0 && o.ID != "A1" && o.ID != "B" {
					t.Fatalf("seed %d: %s says pass for %+v", seed, s, o)
				}
			case "FAIL":
				if !strings.Contains(s, "fail") {
					t.Fatalf("seed %d: %s", seed, s)
				}
				if o.ID != "A1" && o.ID != "D" && o.ID != "F" && len(o.refused()) == 0 {
					t.Fatalf("seed %d: %s fails with no refused line", seed, o.ID)
				}
			case l96NotMeasured:
				if !strings.Contains(s, "not measured ("+c.Why+")") {
					t.Fatalf("seed %d: %s", seed, s)
				}
			}
			if o.ID == "B" && c.Outcome != "OBSERVED" && c.Outcome != l96NotMeasured {
				t.Fatalf("seed %d: B is %s", seed, c.Outcome)
			}
			// A cell that was NOT MEASURED is never worded as a refusal.
			if c.Outcome == l96NotMeasured && strings.Contains(s, "refused") && !strings.Contains(c.Why, "refused") && c.Why != "control_failed" {
				t.Fatalf("seed %d: %s", seed, s)
			}
		}
		// Every row is one of the three and the verdict agrees with the required cells.
		if g.Verdict == "PASS" {
			for _, id := range l98Required {
				if c := g.Cells[slices.IndexFunc(cells, func(o l98Obs) bool { return o.ID == id })]; c.Outcome != "PASS" {
					t.Fatalf("seed %d: row PASS with %s %s", seed, id, c.Outcome)
				}
			}
		}
	}
}

func TestL98LineTableUsesTheDevicesWords(t *testing.T) {
	o := pasted("A", 2)
	o.Lines[1] = l98Line{N: 2, Text: "x", Verdict: "refused", Said: "Command  authorization\nfailed.", Took: 2500 * time.Millisecond, Records: []string{"deny authorization_denied"}}
	got := l98LineTable(o)
	if !strings.Contains(got, "2: refused (2.5 s): Command authorization failed. [port49: deny authorization_denied]") || !strings.Contains(got, "1: accepted (0.8 s)") {
		t.Errorf("%s", got)
	}
}

func TestL98InventoryProof(t *testing.T) {
	unadmitted := []string{"redeem deny unadmitted_source", "redeem deny unadmitted_source"}
	if ok, why := l98InventoryProved("out", unadmitted); !ok {
		t.Errorf("out with only unadmitted_source records: %s", why)
	}
	if ok, _ := l98InventoryProved("out", nil); ok {
		t.Error("out with no record at all is not proved: the router never reached port49")
	}
	if ok, _ := l98InventoryProved("out", append(slices.Clone(unadmitted), "authorize_command permit command_permitted")); ok {
		t.Error("out with a command decision is not proved")
	}
	in := []string{"redeem deny token_not_found", "authorize_command permit command_permitted"}
	if ok, why := l98InventoryProved("in", in); !ok {
		t.Errorf("in: %s", why)
	}
	if ok, _ := l98InventoryProved("in", unadmitted); ok {
		t.Error("in with unadmitted_source is not proved")
	}
	if ok, _ := l98InventoryProved("in", nil); ok {
		t.Error("in with no record is not proved")
	}
}

func TestL98MissingRecordAfterAuthorizationIsOn(t *testing.T) {
	o := pasted("D", 4)
	o.Inventory, o.Port49d = "in", "running"
	o.Lines[1].Text = "aaa authorization commands 15 default group port49 local"
	// Lines 3 and 4 came after command authorization was on and were accepted: each needs port49's record.
	if !l98MissingRecord(o) {
		t.Error("accepted lines with no authorize_command record must be flagged")
	}
	o.Lines[2].Records = []string{"authorize_command permit command_permitted"}
	o.Lines[3].Records = []string{"authorize_command permit command_permitted"}
	if l98MissingRecord(o) {
		t.Error("every later line has its record")
	}
	// A refused line is not accepted-by-the-router and needs no record to be a refusal, but a stopped port49d or a
	// router that is out of the inventory expects none.
	o.Lines[3].Records = nil
	o.Port49d = "stopped"
	if l98MissingRecord(o) {
		t.Error("port49d stopped: no record is expected")
	}
	o.Port49d, o.Inventory = "running", "out"
	if l98MissingRecord(o) {
		t.Error("router out of the inventory: no command decision is expected")
	}
}

// Measured on Catalyst 8000V 17.13.01a (L98 run 1, cell B): the file's lines are config-mode commands, and the router
// asked port49 for none of them until `aaa authorization config-commands` was applied; the first record is the line
// after it. So the line `config-commands` itself, and everything before it, need no record.
func TestL98MissingRecordWaitsForConfigCommandsOnIOSXE(t *testing.T) {
	o := pasted("B", 5)
	o.Inventory = "in"
	o.Lines[1].Text = "aaa authorization commands 15 default group port49 local"
	o.Lines[2].Text = "aaa authorization config-commands"
	// Lines 4 and 5 have records; line 3 (config-commands) and the line before it have none.
	o.Lines[3].Records = []string{"authorize_command deny context_missing"}
	o.Lines[4].Records = []string{"authorize_command deny context_missing"}
	if l98MissingRecord(o) {
		t.Error("the config-commands line itself is not asked about; only the lines after it are")
	}
	o.Lines[4].Records = nil
	if !l98MissingRecord(o) {
		t.Error("a line after config-commands with no record must still be flagged")
	}
}

func TestL98LineThatPort49DeniedIsRefused(t *testing.T) {
	deny := []string{"authorize_command deny context_missing"}
	if got := l98WithRecords("accepted", deny); got != "refused" {
		t.Errorf("a denied line the router echoed only a server message for: %s", got)
	}
	if got := l98WithRecords("accepted", []string{"authorize_command permit command_permitted"}); got != "accepted" {
		t.Errorf("a permitted line: %s", got)
	}
	if got := l98WithRecords("accepted", nil); got != "accepted" {
		t.Errorf("no record: %s", got)
	}
	// B on 17.13: lines 21-31 denied by port49 (words show no refusal), 32+ invalid input. The first refusal is now
	// line 21 and carries port49's denial, so B is OBSERVED instead of NOT MEASURED.
	lines := l98Rendered(t, "cisco_iosxe")
	o := linesObs("B", lines, "in")
	for i := range o.Lines {
		if i >= 20 {
			o.Lines[i].Records = deny
			o.Lines[i].Verdict = l98WithRecords("accepted", o.Lines[i].Records)
		}
	}
	if c := gradeL98B(o, l96Cell{}); c.Outcome != "OBSERVED" {
		t.Errorf("B: %+v", c)
	}
}

func TestGradeL98AcceptedWithoutARecordIsNotMeasured(t *testing.T) {
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{pasted("C", 5)}}
	o := pasted("D", 4)
	o.Inventory, o.Port49d = "in", "running"
	o.Lines[1].Text = "aaa authorization commands 15 default group port49 local"
	if c := gradeL98Cell(o, r); c.Outcome != l96NotMeasured || c.Why != "no_port49_record_for_an_accepted_line" {
		t.Errorf("%+v", c)
	}
}
