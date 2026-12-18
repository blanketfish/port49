package lab

import (
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/tests/deviceaaa"
)

func l98WithComments(t *testing.T, ref string) []string {
	t.Helper()
	lines, err := deviceaaa.RenderKeepingComments(ref, "tcp", l98Values(ref == "arista_eos"), "labsecret")
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

func isCommentOrBlank(s string) bool {
	t := strings.TrimSpace(s)
	return t == "" || strings.HasPrefix(t, "!") || strings.HasPrefix(t, "#")
}

func commandsOf(lines []string) []string {
	var out []string
	for _, l := range lines {
		if !isCommentOrBlank(l) {
			out = append(out, l)
		}
	}
	return out
}

// F pastes the file as a person would: with its comments, in order D. The comments travel with the block that follows
// them, and the file's closing comments stay last.
func TestL98OrderDWithCommentsKeepsEveryLineAndEachCommentWithItsBlock(t *testing.T) {
	for _, ref := range []string{"cisco_iosxe", "arista_eos"} {
		raw := l98WithComments(t, ref)
		out, err := l98OrderDWithComments(raw)
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		if len(out) != len(raw) {
			t.Errorf("%s: %d lines out, %d in", ref, len(out), len(raw))
		}
		want, err := l98OrderDFor(commandsOf(raw))
		if err != nil {
			t.Fatal(err)
		}
		if got := commandsOf(out); !slices.Equal(got, want) {
			t.Errorf("%s: the commands are not order D's", ref)
		}
		a, b := slices.Clone(raw), slices.Clone(out)
		slices.Sort(a)
		slices.Sort(b)
		if !slices.Equal(a, b) {
			t.Errorf("%s: a line was lost or added", ref)
		}
		if out[0] != raw[0] {
			t.Errorf("%s: the file's opening comments must stay first", ref)
		}
		if isCommentOrBlank(raw[len(raw)-1]) && out[len(out)-1] != raw[len(raw)-1] {
			t.Errorf("%s: comments after the last command must stay last", ref)
		}
		moved := 0
		for i := 1; i < len(raw); i++ {
			h := raw[i]
			if isCommentOrBlank(h) || strings.HasPrefix(h, " ") || strings.TrimSpace(h) == "exit" || isCommentOrBlank(raw[i-1]) == false {
				continue
			}
			j := slices.Index(out, h)
			if j < 1 || out[j-1] != raw[i-1] {
				t.Errorf("%s: the comment above %q did not travel with it", ref, h)
			}
			if j != i {
				moved++
			}
		}
		// The commands come out in another order than the file's (on EOS only the exec and enable lines swap, and neither
		// has a comment above it); on IOS XE a commented line moves too.
		if slices.Equal(commandsOf(out), commandsOf(raw)) {
			t.Errorf("%s: no command moved, so the order is not the shipped order", ref)
		}
		if ref == "cisco_iosxe" && moved == 0 {
			t.Errorf("%s: no commented line moved", ref)
		}
	}
	if _, err := l98OrderDWithComments([]string{"! x", "ip http server"}); err == nil {
		t.Error("a line order D does not know was placed silently")
	}
}

func TestL98RefusedInPasteNamesTheCommand(t *testing.T) {
	tr := "xe1(config)#aaa authentication login default group port49 local\r\n" +
		"xe1(config)#aaa authorization commands 15 default group port49 local\r\n" +
		"Command authorization failed.\r\n" +
		"xe1(config)#line con 0\r\n" +
		"xe1(config)#%Authorization without the global command 'aaa authorization console' is useless\r\n" +
		"xe1(config)#  login authentication CONSOLE\r\n" +
		"% Invalid input detected at '^' marker.\r\n" +
		"xe1(config)#"
	got := l98RefusedInPaste(tr, "xe1")
	if len(got) != 2 || got[0].Cmd != "aaa authorization commands 15 default group port49 local" || !strings.Contains(got[0].Words, "Command authorization failed") ||
		got[1].Cmd != "login authentication CONSOLE" {
		t.Errorf("%+v", got)
	}
	if got := l98RefusedInPaste("xe1(config)#aaa new-model\r\nxe1(config)#", "xe1"); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestGradeL98FNamesTheLineThatWasLostOrRefused(t *testing.T) {
	lines := l98Rendered(t, "cisco_iosxe")
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{linesObs("C", lines, "in")}}
	f := l98Obs{ID: "F", Platform: "iosxe", Port49d: "running", Inventory: "in", StateOK: true, Want: 1, ReadBack: "all", PortUser: "in", Console: "config", LastCmd: "refused",
		Lines: []l98Line{{N: 1, Text: "the whole file, in one write", Verdict: "accepted"}}}
	if c := gradeL98Cell(f, r); c.Outcome != "PASS" || !strings.Contains(c.How, "port49 user") || !strings.Contains(c.How, "last command") {
		t.Errorf("a clean F: %+v", c)
	}
	// A line the device refused is a FAIL that names it.
	g := f
	g.Lines = []l98Line{{N: 1, Text: "the whole file", Verdict: "refused"}}
	g.PasteRefused = []l98Refusal{{Cmd: "aaa authorization commands 15 default group port49 local", Words: "Command authorization failed."}}
	if c := gradeL98Cell(g, r); c.Outcome != "FAIL" || !strings.Contains(c.How, "aaa authorization commands 15") || !strings.Contains(c.How, "Command authorization failed") {
		t.Errorf("a refused line: %+v", c)
	}
	// A line accepted but not in the config is a FAIL for F, naming the line.
	h := f
	h.ReadBack, h.NotShown, h.NotShownText = "missing", []int{3}, []string{"tacacs server port49-2"}
	if c := gradeL98Cell(h, r); c.Outcome != "FAIL" || !strings.Contains(c.How, "tacacs server port49-2") || !strings.Contains(c.How, "lost") {
		t.Errorf("a lost line: %+v", c)
	}
	// F also needs D's checks.
	k := f
	k.PortUser = "refused"
	if c := gradeL98Cell(k, r); c.Outcome != "FAIL" {
		t.Errorf("a port49 user who cannot log in: %+v", c)
	}
	k = f
	k.Console = ""
	if c := gradeL98Cell(k, r); c.Outcome != l96NotMeasured {
		t.Errorf("console not read: %+v", c)
	}
}

func TestL98PlanRunsFOnTheFirstIOSXEImageAndEOS(t *testing.T) {
	if !slices.Contains(l98Cells("iosxe"), "F") || !slices.Contains(l98Cells("eos"), "F") || slices.Contains(l98Cells("iosxe1718"), "F") {
		t.Errorf("%v %v %v", l98Cells("iosxe"), l98Cells("eos"), l98Cells("iosxe1718"))
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// A new login, not an old one

func TestL98ConsoleWasReset(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before, after string
		want          bool
	}{
		{"an old prompt still waiting", "\r\nUsername: ", "\r\nUsername: ", false},
		{"a session left logged in", "xe1#", "xe1#", false},
		{"a session left logged in, and the line echoed", "xe1#", "xe1#\r\n", false},
		{"a new login after the line was cleared", "xe1#", "xe1#\r\n[OK]\r\n\r\nxe1 con0 is now available\r\n\r\nPress RETURN to get started.\r\n", true},
		{"a new login after exit", "xe1#", "xe1#exit\r\n\r\n\r\nxe1 con0 is now available\r\n\r\nPress RETURN to get started.\r\n", true},
		{"a new login prompt after exit on EOS", "leaf1#", "leaf1#exit\r\nlogout\r\n\r\nleaf1 login: ", true},
		{"the same prompt again with nothing between", "\r\nUsername: ", "\r\nUsername: \r\nUsername: ", false},
		{"only an old banner", "Press RETURN to get started.\r\n", "Press RETURN to get started.\r\n", false},
	} {
		if got := l98ConsoleWasReset("xe1", tc.before, tc.after); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if !l98ConsoleWasReset("leaf1", "leaf1#", "leaf1#exit\r\nlogout\r\n\r\nleaf1 login: ") {
		t.Error("EOS")
	}
}

// A step needs its state proved: port49 recorded something of the right kind, or nothing listened.
func TestL98StepProof(t *testing.T) {
	for _, tc := range []struct {
		need      string
		recs      []string
		listening bool
		want      bool
	}{
		{"port49_up", []string{"redeem deny token_not_found"}, true, true},
		{"port49_up", nil, true, false},
		{"port49_up", []string{"unvalidated deny unadmitted_source"}, true, false},
		{"port49_up", []string{"redeem deny token_not_found"}, false, false},
		{"port49_error", []string{"redeem error store_unavailable"}, true, true},
		{"port49_error", []string{"redeem deny token_not_found"}, true, false},
		{"port49_error", nil, true, false},
		{"stopped", nil, false, true},
		{"stopped", nil, true, false},
		{"stopped", []string{"redeem deny x"}, false, false},
		{"", nil, true, true},
	} {
		if got := l98StepProved(tc.need, tc.recs, tc.listening); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

func TestGradeL98StepsNeedTheirStateProved(t *testing.T) {
	r := l98Run{Platform: "iosxe", Cells: []l98Obs{linesObs("C", []string{"x"}, "in")}}
	g := l98Obs{ID: "G", Platform: "iosxe", StateOK: true, Steps: []l98Step{
		{Label: "a", Result: "in", Level: 15, Proved: true},
		{Label: "b", Result: "in", Level: 15, Proved: true},
		{Label: "c, port49d up", Result: "refused", Need: "port49_up", Proved: true},
		{Label: "d, port49d stopped", Result: "refused", Need: "stopped", Proved: true},
	}}
	if c := gradeL98Cell(g, r); c.Outcome != "OBSERVED" || !strings.Contains(c.How, "closes it") {
		t.Errorf("%+v", c)
	}
	g.Steps[2].Proved = false
	c := gradeL98Cell(g, r)
	if c.Outcome != l96NotMeasured || !strings.Contains(c.Why, "state_not_proved") {
		t.Errorf("an unproved step must not be published: %+v", c)
	}
	// A step that is in, with an unproved state, is also NOT MEASURED: a console open on a router that never asked port49.
	g.Steps[2].Proved = true
	g.Steps[0].Need, g.Steps[0].Proved = "port49_up", false
	if c := gradeL98Cell(g, r); c.Outcome != l96NotMeasured {
		t.Errorf("%+v", c)
	}
}
