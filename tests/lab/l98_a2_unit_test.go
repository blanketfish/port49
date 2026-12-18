package lab

import (
	"slices"
	"strings"
	"testing"
)

// The back-out proposed for EOS is the exact reverse of the new paste order (l98OrderDFor), one `no` per top-level line, no
// key typed. A break-glass login after any line is then in a configuration the paste itself passes through.
func TestL98EOSAAABackOutIsTheReverseOfTheNewPasteOrder(t *testing.T) {
	lines := l98Rendered(t, "arista_eos")
	d, err := l98OrderDFor(lines)
	if err != nil {
		t.Fatal(err)
	}
	var heads []string
	for _, b := range l98Blocks(d) {
		h := b[0]
		if i := strings.Index(h, " key "); i >= 0 {
			h = h[:i]
		}
		heads = append(heads, "no "+h)
	}
	slices.Reverse(heads)
	got := l98EOSAAABackOut(lines)
	if !slices.Equal(got, heads) {
		t.Fatalf("not the reverse of the paste order:\n got  %q\n want %q", got, heads)
	}
	// The spelled-out order, so a change of the paste order is a deliberate edit of this test too.
	for i, prefix := range []string{
		"no aaa authorization commands all ", "no aaa accounting ", "no aaa accounting ", "no aaa authentication enable ",
		"no aaa authorization exec ", "no aaa authentication login ", "no aaa group server tacacs+ ", "no tacacs-server host ",
		"no tacacs-server host ", "no ip tacacs ",
	} {
		if i >= len(got) || !strings.HasPrefix(got[i], prefix) {
			t.Errorf("line %d is %q, want it to start %q", i+1, got[i], prefix)
		}
	}
	for _, ln := range got {
		if strings.Contains(ln, " key ") {
			t.Errorf("a key is typed: %q", ln)
		}
	}
}

// The read-back after the back-out fails on any line that starts `aaa `, `tacacs-server` or `ip tacacs`, not only on the file's
// own lines: the switch had none before. A key is not repeated.
func TestL98AAAStillShown(t *testing.T) {
	config := "hostname leaf1\n!\n"
	if got := l98AAAStillShown(config); len(got) != 0 {
		t.Errorf("a config with none of them shows %q", got)
	}
	config += "aaa authorization exec default group port49 local\naaa authentication login default local\ntacacs-server host 172.100.100.1 key 7 " + l98Fresh(t) + "\nip tacacs source-interface Management1\n"
	got := l98AAAStillShown(config)
	if len(got) != 4 || got[0] != "aaa authorization exec default group port49 local" || got[1] != "aaa authentication login default local" ||
		got[2] != "tacacs-server host 172.100.100.1 key ..." || got[3] != "ip tacacs source-interface Management1" {
		t.Errorf("%q", got)
	}
}

func l98PassingControl(sel string) l98Obs {
	return l98Obs{ID: "C", Platform: sel, Port49d: "stopped", StateOK: true, Want: 1, ReadBack: "all", Lines: []l98Line{{Text: "x", Verdict: "accepted"}}}
}

// A2 says what it did and nothing else: on EOS the two console lines, on IOS XE the old enable line put back and the console
// authorization taken off, with the servers, group, default lists and accounting left.
func TestL98A2SentencePerPlatform(t *testing.T) {
	line := func(txt string) l98Line { return l98Line{Text: txt, Verdict: "accepted"} }
	eos := l98Obs{ID: "A2", Platform: "eos", Port49d: "running", Inventory: "out", StateOK: true, Want: 4, MidReadBack: "all", ReadBack: "all",
		Lines: []l98Line{line("a"), line("b"), line("c"), line("d")}}
	run := l98Run{Platform: "eos", Cells: []l98Obs{l98PassingControl("eos"), eos}}
	c := gradeL98Cell(eos, run)
	if c.Outcome != "PASS" || !strings.Contains(c.How, "the two console lines were turned on, read back as on, then taken off, the enable line first, and read back as gone") {
		t.Fatalf("EOS: %s %s %s", c.Outcome, c.How, c.Why)
	}
	for _, bad := range []string{"back-out", "step 1", "step 2"} {
		if strings.Contains(c.How, bad) {
			t.Errorf("EOS A2 says %q: %s", bad, c.How)
		}
	}
	xe := l98Obs{ID: "A2", Platform: "iosxe", Port49d: "running", Inventory: "out", StateOK: true, Want: 12, ReadBack: "all", Lines: make([]l98Line, 12)}
	for i := range xe.Lines {
		xe.Lines[i] = line("x")
	}
	xrun := l98Run{Platform: "iosxe", Cells: []l98Obs{l98PassingControl("iosxe"), xe}}
	c = gradeL98Cell(xe, xrun)
	if c.Outcome != "PASS" || !strings.Contains(c.How, "the old enable line was put back and the console authorization was taken off again (12 lines), and the config shows both. The servers, the group, the default lists and accounting stay: this doesn't remove port49") || strings.Contains(c.How, "every back-out line") {
		t.Errorf("IOS XE: %s %s", c.Outcome, c.How)
	}
}

// The EOS back-out is its own row, observed, and never moves L98: a refused line, a line left behind or a lockout is said in
// the row, a lockout first.
func TestL98BackOutRowIsObservedAndNamesALockoutFirst(t *testing.T) {
	line := func(n int, v string) l98Line { return l98Line{N: n, Text: "no x", Verdict: v, Said: "% Invalid input"} }
	ok := l98Obs{ID: "A2b", Platform: "eos", BackOutWant: 10, BackOutRead: "all", AfterSSH: "config", AfterConsole: "config"}
	for i := 1; i <= 10; i++ {
		ok.BackOutLines = append(ok.BackOutLines, line(i, "accepted"))
	}
	c := gradeL98Cell(ok, l98Run{Platform: "eos", Partial: false})
	if c.Outcome != "OBSERVED" || !strings.Contains(c.How, "10 of 10 lines were accepted") || !strings.Contains(c.How, "break-glass reached configuration mode over SSH") ||
		!strings.Contains(c.How, "break-glass reached configuration mode on the console") || !strings.Contains(c.How, "not part of L98's result") || strings.Contains(c.How, "LOCKED OUT") {
		t.Errorf("%s: %s", c.Outcome, c.How)
	}
	// Not in what the L98 row rests on.
	if slices.Contains(l98Required, "A2b") {
		t.Error("the back-out row is among the cells L98 rests on")
	}
	bad := ok
	bad.BackOutLines = slices.Clone(ok.BackOutLines)
	bad.BackOutLines[3] = line(4, "refused")
	bad.BackOutRead, bad.BackOutStill = "missing", []string{"aaa authorization exec default group port49 local"}
	c = gradeL98Cell(bad, l98Run{Platform: "eos"})
	if c.Outcome != "OBSERVED" || !strings.Contains(c.How, "9 of 10 lines were accepted") || !strings.Contains(c.How, "line 4") || !strings.Contains(c.How, "still shows aaa authorization exec") {
		t.Errorf("%s: %s", c.Outcome, c.How)
	}
	// One way in failed and the other worked: not a lockout, and the one that failed is named.
	one := ok
	one.AfterConsole = "no_config_mode"
	c = gradeL98Cell(one, l98Run{Platform: "eos"})
	if c.Outcome != "OBSERVED" || strings.Contains(c.How, "LOCKED OUT") || !strings.HasPrefix(c.How, "After the back-out one way in failed") ||
		!strings.Contains(c.How, "break-glass on the console did not reach configuration mode (no_config_mode)") || !strings.Contains(c.How, "break-glass reached configuration mode over SSH") {
		t.Errorf("%s: %s", c.Outcome, c.How)
	}
	// The other way in was not read: it is not said to have worked.
	unread := ok
	unread.AfterConsole, unread.AfterSSH = "unknown", "refused"
	if c := gradeL98Cell(unread, l98Run{Platform: "eos"}); strings.Contains(c.How, "the other worked") || !strings.Contains(c.How, "the other was not shown to work") {
		t.Errorf("%s", c.How)
	}
	sshOnly := ok
	sshOnly.AfterSSH = "refused"
	if c := gradeL98Cell(sshOnly, l98Run{Platform: "eos"}); strings.Contains(c.How, "LOCKED OUT") || !strings.Contains(c.How, "break-glass was refused over SSH") {
		t.Errorf("%s", c.How)
	}
	// Both failed: locked out, first.
	locked := ok
	locked.AfterSSH, locked.AfterConsole = "refused", "no_config_mode"
	c = gradeL98Cell(locked, l98Run{Platform: "eos"})
	if c.Outcome != "OBSERVED" || !strings.HasPrefix(c.How, "LOCKED OUT") || !strings.Contains(c.How, "on the console") || !strings.Contains(c.How, "over SSH") {
		t.Errorf("%s: %s", c.Outcome, c.How)
	}
	none := l98Obs{ID: "A2b", Platform: "eos", Missing: "back_out_not_run_session_refused"}
	if c := gradeL98Cell(none, l98Run{Platform: "eos"}); c.Outcome != l96NotMeasured || c.Why != "back_out_not_run_session_refused" {
		t.Errorf("%s %s", c.Outcome, c.Why)
	}
}

// "break-glass did not open a session: the SSH error was ..." is said only when the login really failed; where the switch took
// the login and then gave no prompt (EOS under ERROR) the sentence would contradict the result next to it.
func TestL98SSHKindFactIsLeftOutForNoPrompt(t *testing.T) {
	if got := l98SSHKindFact("up", "refused", "refused"); !strings.Contains(got, `the SSH error was "refused"`) {
		t.Errorf("%q", got)
	}
	if got := l98SSHKindFact("ERROR", "no_prompt", "timeout"); got != "" {
		t.Errorf("a login that was taken and gave no prompt still says the SSH failed: %q", got)
	}
	if got := l98SSHKindFact("ERROR", "unknown", "timeout"); !strings.Contains(got, `"timeout"`) {
		t.Errorf("%q", got)
	}
}

// Dstop pastes the new order up to, and not including, the last line, and says so; only EOS has a Dstop.
func TestL98DstopNote(t *testing.T) {
	if got := l98DstopNote("eos"); !strings.Contains(got, "Dstop pastes them up to, not including, the last line (`aaa authorization commands all ...`)") {
		t.Errorf("%q", got)
	}
	for _, sel := range []string{"iosxe", "iosxe1718"} {
		if got := l98DstopNote(sel); got != "" {
			t.Errorf("%s: %q", sel, got)
		}
	}
}
