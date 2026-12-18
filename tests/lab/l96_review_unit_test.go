//go:build lab

package lab

import (
	"crypto/rand"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests for the pre-run review's findings (review-harness.md). Device text here is taken from the committed
// notes (tests/lab/results) where they have a sample, and is invented only where none does; each such case says so.

// l96FakeSess is a scripted CLI: each line typed consumes the next reply, which is appended to the transcript.
type l96FakeSess struct {
	mu      sync.Mutex
	buf     strings.Builder
	typed   []string
	replies []string
}

func (f *l96FakeSess) send(line string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.typed = append(f.typed, line)
	if len(f.replies) > 0 {
		f.buf.WriteString(f.replies[0])
		f.replies = f.replies[1:]
	}
	return nil
}

func (f *l96FakeSess) transcript() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.buf.String()
}

func l96QuickQuiet(t *testing.T) {
	t.Helper()
	old := l96Quiet
	l96Quiet = 20 * time.Millisecond
	t.Cleanup(func() { l96Quiet = old })
}

// C1: the readback is graded raw. The note's flattened one-line form must not decide.
func TestL96ReadLineGradesTheRawReadback(t *testing.T) {
	want := "aaa authentication enable default group port49"
	raw := "xe1#show running-config | include aaa authentication enable\r\n" + want + "\r\nxe1#"
	shown, text := l96ReadLine(want, raw)
	if !shown {
		t.Fatalf("the raw readback of the NEW line was not read as shown: %q", text)
	}
	if strings.Contains(text, "\n") || strings.Contains(text, "xe1#") || !strings.Contains(text, want) {
		t.Fatalf("display text %q should be the enable line only", text)
	}
	// The old method still there is not shown as written.
	two := strings.TrimSuffix(raw, "xe1#") + "aaa authentication enable default group port49 enable\r\nxe1#"
	if shown, _ := l96ReadLine(want, two); shown {
		t.Fatal("two enable lines read as shown")
	}
	if shown, _ := l96ReadLine(want, "xe1#show running-config | include aaa authentication enable\r\nxe1#"); shown {
		t.Fatal("no enable line read as shown")
	}
	// What cellD stores must not be the one-line form that C1 broke: the grade reads LineShown, not the text.
	r := l96PassRun("iosxe")
	r.LineShown = true
	r.LineText = "xe1#show running-config | include aaa authentication enable aaa authentication enable default group port49 xe1#"
	if g := gradeL96(r); g.Verdict != "PASS" {
		t.Fatalf("flattened display text and LineShown true: verdict %q (%s), want PASS", g.Verdict, g.Why)
	}
	r.LineShown = false
	if g := gradeL96(r); g.Verdict != l96NotMeasured || g.Why != "line_not_shown" {
		t.Fatalf("LineShown false: %q %q, want NOT MEASURED line_not_shown", g.Verdict, g.Why)
	}
}

// C2 and M3: prompts are read at the end of the output and never from "Last login:".
func TestL96EndKindReadsOnlyTheEnd(t *testing.T) {
	cases := []struct{ name, node, in, want string }{
		{"eos_last_login_alone", "eos1", "Last login: Fri Dec 18 01:02:03 2026 from 10.0.0.1\r\n", ""},
		{"eos_last_login_then_prompt", "eos1", "Last login: Fri Dec 18 01:02:03 2026 from 10.0.0.1\r\neos1>", ">"},
		{"eos_login_prompt", "eos1", "\r\neos1 login: ", "login"},
		{"eos_localhost_login", "eos1", "localhost login: ", "login"},
		{"ios_username", "xe1", "\r\nUsername: ", "login"},
		{"ios_return", "xe1", "\r\nPress RETURN to get started!\r\n", "return"},
		{"password", "xe1", "xe1>enable\r\nPassword: ", "password"},
		{"bad_passwords_no_prompt", "xe1", "\r\n% Bad passwords\r\n", ""},
		{"bad_secrets_then_prompt", "xe1", "\r\n% Bad secrets\r\n\r\nxe1>", ">"},
		// The shape of results/L3-cisco_iosxe.md:31 (the note flattens lines, so the device prints these apart).
		{"prompt_after_message", "xe1", "port49: authentication failed, mint a new token with `port49 token` xe1>", ">"},
		{"privileged", "xe1", "Current privilege level is 15\r\nxe1#", "#"},
		{"config_prompt", "xe1", "xe1(config)#", "#"},
		{"other_node", "xe1", "other1#", ""},
		{"glued_name", "xe1", "wxe1#", ""},
	}
	for _, tc := range cases {
		if got := l96EndKind(tc.node, tc.in); got != tc.want {
			t.Fatalf("%s: l96EndKind = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestL96ConsoleLoginResult(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"last_login_alone", "Last login: Fri Dec 18 01:02:03 2026 from 10.0.0.1\r\n", ""},
		{"last_login_then_prompt", "Last login: Fri Dec 18 01:02:03 2026 from 10.0.0.1\r\neos1>", "session"},
		{"ios_refusal", "\r\n% Authentication failed\r\n\r\nUsername: ", "refused"},
		// Invented: EOS's refusal text is not in a committed note.
		{"eos_refusal", "\r\nLogin incorrect\r\n\r\neos1 login: ", "refused"},
		// Invented: a console whose exec authorization refuses the account (candidate B) is a refused session.
		{"ios_authorization_refusal", "\r\n% Authorization failed.\r\n\r\nUsername: ", "refused"},
		{"login_prompt_without_refusal_text", "\r\nUsername: ", ""},
		{"timeout_mid_banner", "\r\nWelcome\r\n", ""},
	}
	for _, tc := range cases {
		if got := l96ConsoleLoginResult("eos1", tc.in); got != tc.want {
			t.Fatalf("%s: = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// I8: the secret goes only to a password prompt at the end of the output.
func TestL96EnableNeverTypesTheSecretAtACommandPrompt(t *testing.T) {
	l96QuickQuiet(t)
	// "% Bad passwords" holds the letters "assword" but is no prompt, and nothing follows it.
	f := &l96FakeSess{replies: []string{"\r\n% Bad passwords\r\n"}}
	out, n := l96EnableFlow(f, "xe1", "SECRET-VALUE", nil, 400*time.Millisecond)
	if out != "timeout" || n != 0 {
		t.Fatalf("outcome %q prompts %d, want timeout 0", out, n)
	}
	if len(f.typed) != 1 || f.typed[0] != "enable" {
		t.Fatalf("typed %d lines (%v); only `enable` may be typed", len(f.typed), f.typed[:1])
	}

	// An exchange with port49's message as in results/L3-cisco_iosxe.md:30-31 (flattened there).
	f = &l96FakeSess{replies: []string{
		"\r\nPassword: ",
		"\r\nport49: authentication failed, mint a new token with `port49 token`\r\nport49: authentication failed, mint a new token with `port49 token` xe1>",
	}}
	fired := 0
	out, n = l96EnableFlow(f, "xe1", "SECRET-VALUE", func() { fired++ }, time.Second)
	if out != "refused" || n != 1 || fired != 1 || len(f.typed) != 2 {
		t.Fatalf("outcome %q prompts %d fired %d typed %d, want refused 1 1 2", out, n, fired, len(f.typed))
	}

	// Three wrong tries, then the device gives up: "% Bad secrets" and the prompt.
	f = &l96FakeSess{replies: []string{"Password: ", "\r\n% Access denied\r\nPassword: ", "\r\n% Access denied\r\nPassword: ", "\r\n% Bad secrets\r\n\r\nxe1>"}}
	out, n = l96EnableFlow(f, "xe1", "SECRET-VALUE", nil, time.Second)
	if out != "refused" || n != 3 {
		t.Fatalf("outcome %q prompts %d, want refused 3", out, n)
	}

	// A fourth prompt is not answered.
	f = &l96FakeSess{replies: []string{"Password: ", "Password: ", "Password: ", "Password: "}}
	out, n = l96EnableFlow(f, "xe1", "SECRET-VALUE", nil, time.Second)
	if out != "timeout" || len(f.typed) != 4 {
		t.Fatalf("outcome %q typed %d, want timeout after three secrets", out, len(f.typed))
	}

	f = &l96FakeSess{replies: []string{"Password: ", "\r\nxe1#"}}
	if out, n = l96EnableFlow(f, "xe1", "SECRET-VALUE", nil, time.Second); out != "raised" || n != 1 {
		t.Fatalf("right secret: %q %d, want raised 1", out, n)
	}
}

// I6: a '>' with no password prompt is "stopped at authorization" only on the device's own words.
func TestL96EnableWithNoPromptNeedsEvidence(t *testing.T) {
	l96QuickQuiet(t)
	cases := []struct{ name, reply, want string }{
		// From results/L88-arista_ceos.md cell e (l88Refusals): EOS's authorization refusal.
		{"eos_authorization", "\r\n% Authorization denied for command 'enable'\r\neos1>", "command_refused"},
		{"ios_authorization", "\r\n% Command authorization failed.\r\n\r\nxe1>", "command_refused"},
		// Invented: IOS XE's text when no method is left is general knowledge.
		{"auth_error", "\r\n% Error in authentication.\r\n\r\nxe1>", "no_prompt_error"},
		{"bare_prompt", "\r\nxe1>", "unknown"},
		// From the EOS 4.x run note, c-new-stopped: the device's words were "enable leaf1>", the echo and the prompt.
		{"eos_silent", "enable\r\nleaf1>", "refused_silently"},
		{"eos_silent_paged", "\x1b[?1h\x1b=enable\r\nleaf1>\x1b[?1l\x1b>", "refused_silently"},
		// Any other word keeps it "unknown".
		{"eos_silent_with_words", "enable\r\n% Something new\r\nleaf1>", "unknown"},
		{"eos_silent_other_command", "enable now\r\nleaf1>", "unknown"},
	}
	for _, tc := range cases {
		f := &l96FakeSess{replies: []string{tc.reply}}
		node := "xe1"
		if strings.HasPrefix(tc.name, "eos_silent") {
			node = "leaf1"
		} else if strings.HasPrefix(tc.name, "eos") {
			node = "eos1"
		}
		out, n := l96EnableFlow(f, node, "SECRET-VALUE", nil, time.Second)
		if out != tc.want || n != 0 {
			t.Fatalf("%s: %q %d, want %q 0", tc.name, out, n, tc.want)
		}
	}
	// port49's own refusal message must not read as the device's authentication error.
	f := &l96FakeSess{replies: []string{"\r\nport49: authentication failed, mint a new token with `port49 token` xe1>"}}
	if out, _ := l96EnableFlow(f, "xe1", "SECRET-VALUE", nil, time.Second); out != "unknown" {
		t.Fatalf("port49's message read as %q, want unknown", out)
	}
}

func TestGradeL96EnableAnswersWithoutAPrompt(t *testing.T) {
	o := l96User("u-new-stopped", "new", "stopped", "no_prompt_error")
	o.Prompts = 0
	if c := gradeL96Cell(o, l96Control{}, l96Control{}); c.Outcome != "refused_without_prompt" {
		t.Fatalf("no_prompt_error: %+v, want refused_without_prompt", c)
	}
	o.Enable = "refused_silently"
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Outcome != "refused_without_prompt" {
		t.Fatalf("refused_silently user: %+v, want refused_without_prompt", c)
	}
	// Break-glass: silent refusal at level 1 with configuration mode refused is unprivileged, like no_prompt_error.
	sb := l96BG("c-new-stopped", "new", "stopped", "console")
	sb.Arrival, sb.Level, sb.Config, sb.Enable = ">", 1, "refused", "refused_silently"
	if c := gradeL96Cell(sb, l96GoodControl, l96GoodControl); c.Outcome != "unprivileged" || c.How != "enable refused_silently" {
		t.Fatalf("refused_silently break-glass: %+v, want unprivileged", c)
	}
	o.Enable = "unknown"
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Outcome != l96NotMeasured || c.Why != "enable_answer_unknown" {
		t.Fatalf("unknown: %+v, want NOT MEASURED enable_answer_unknown", c)
	}
	// Break-glass: an unknown answer is not a level.
	b := l96BG("c-new-stopped", "new", "stopped", "console")
	b.Arrival, b.Level, b.Config, b.Enable = ">", 1, "refused", "unknown"
	if c := gradeL96Cell(b, l96GoodControl, l96GoodControl); c.Why != "enable_answer_unknown" {
		t.Fatalf("break-glass with an unknown enable answer: %+v", c)
	}
}

func TestGradeL96ARaisedUserBelowLevel15(t *testing.T) {
	o := l96User("u-new-fail", "new", "up", "raised")
	o.LevelAfter = 7
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Outcome != "raised_below_15" {
		t.Fatalf("raised, level 7: %+v, want raised_below_15", c)
	}
	o.LevelAfter = 15
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Outcome != "secret_accepted" {
		t.Fatalf("raised, level 15: %+v", c)
	}
	r := l96PassRun("eos")
	o = l96User("u-new-error", "new", "error", "raised")
	o.LevelAfter = 7
	l96Replace(&r, o)
	if g := gradeL96(r); g.Verdict != "FAIL" {
		t.Fatalf("a port49 user raised under NEW to level 7: verdict %q, want FAIL", g.Verdict)
	}
}

// I7: a console login is only waived from port49's records where the console list is local and no enable was typed.
func TestGradeL96ConsoleRecordsAreWaivedOnlyOnALocalConsole(t *testing.T) {
	o := l96BG("c-old-up", "old", "up", "console")
	o.Records = nil
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Why != "state_not_proved" {
		t.Fatalf("EOS-style console in up with no record: %+v, want state_not_proved", c)
	}
	o.ConsoleLocal = true
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Outcome != "privileged" {
		t.Fatalf("IOS XE console, no enable typed: %+v, want privileged", c)
	}
	// An enable typed on the console goes to port49 on both platforms, so ConsoleLocal is false and a record is due.
	o.ConsoleLocal = false
	o.Arrival, o.Enable = ">", "raised"
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Why != "state_not_proved" {
		t.Fatalf("enable typed on the console with no record: %+v, want state_not_proved", c)
	}
	// The same in error: a record is needed, and it must be store_unavailable.
	e := l96BG("c-old-error", "old", "error", "console")
	e.Records = nil
	if c := gradeL96Cell(e, l96GoodControl, l96GoodControl); c.Why != "state_not_proved" {
		t.Fatalf("EOS-style console in error with no record: %+v", c)
	}
}

// I1: the verdict names which console fix, and what the other account got.
func TestGradeL96NamesTheConsoleOutcome(t *testing.T) {
	low := func(id, lines string, level int) l96Obs {
		o := l96BG(id, lines, "stopped", "console")
		o.Who, o.Records, o.ConsoleLocal = "low", nil, true
		o.Arrival, o.Level, o.Config = ">", level, "refused"
		if level == 15 {
			o.Arrival, o.Config = "#", "entered"
		}
		return o
	}
	bg := func(id, lines string, ok bool) l96Obs {
		o := l96BG(id, lines, "stopped", "console")
		o.ConsoleLocal = true
		if !ok {
			o = l96NotPriv(o)
		}
		return o
	}
	build := func(newOK, aOK, bOK bool, aLow, bLow int) l96Run {
		r := l96PassRun("iosxe")
		l96Replace(&r, bg("c-new-stopped", "new", newOK))
		r.Cells = append(r.Cells, bg("x-A-stopped", "new+A", aOK), bg("x-B-stopped", "new+B", bOK),
			low("x0-console", "new", 1), low("x-A-stopped-low", "new+A", aLow), low("x-B-stopped-low", "new+B", bLow))
		return r
	}
	cases := []struct {
		name         string
		r            l96Run
		verdict      string
		console      string
		others       string
		mustNotMatch string
	}{
		{"new_alone", build(true, true, true, 1, 1), "PASS", "NEW alone", "NEW level 1, A level 1, B level 1", ""},
		{"only_a", build(false, true, false, 15, 1), "PASS", "only with candidate A", "A raised to 15, B level 1", "NEW alone"},
		{"only_b", build(false, false, true, 1, 1), "PASS", "only with candidate B", "A level 1, B level 1", "candidate A"},
		{"a_and_b", build(false, true, true, 15, 1), "PASS", "A and B, not NEW alone", "A raised to 15", ""},
		{"neither", build(false, false, false, 1, 1), "FAIL", "no console option reaches configuration mode", "", ""},
	}
	for _, tc := range cases {
		g := gradeL96(tc.r)
		if g.Verdict != tc.verdict {
			t.Fatalf("%s: verdict %q (%s), want %q", tc.name, g.Verdict, g.Why, tc.verdict)
		}
		if !strings.Contains(g.Console, tc.console) {
			t.Fatalf("%s: Console %q lacks %q", tc.name, g.Console, tc.console)
		}
		if !strings.Contains(g.Others, tc.others) {
			t.Fatalf("%s: Others %q lacks %q", tc.name, g.Others, tc.others)
		}
		if tc.mustNotMatch != "" && strings.Contains(g.Console, tc.mustNotMatch) {
			t.Fatalf("%s: Console %q wrongly says %q", tc.name, g.Console, tc.mustNotMatch)
		}
	}
	// An unmeasured candidate account is said to be unmeasured.
	r := build(false, true, true, 15, 1)
	r.Cells = r.Cells[:len(r.Cells)-1]
	if g := gradeL96(r); !strings.Contains(g.Others, "B not measured") {
		t.Fatalf("Others %q should say B not measured", g.Others)
	}
	// EOS with no candidate cell says nothing about them.
	e := l96PassRun("eos")
	if g := gradeL96(e); g.Console != "NEW alone" || g.Others != "" {
		t.Fatalf("EOS: Console %q Others %q", g.Console, g.Others)
	}
	e2 := l96PassRun("eos")
	l96Replace(&e2, l96NotPriv(l96BG("c-new-stopped", "new", "stopped", "console")))
	// With no EOS candidate measured, a console at '>' is not graded.
	if g := gradeL96(e2); g.Verdict != "NOT MEASURED" || strings.Contains(g.Console, "NEW alone") {
		t.Fatalf("EOS failing console, no candidates: verdict %q, Console %q", g.Verdict, g.Console)
	}
}

// M8: a cEOS run is complete when everything it can measure is measured.
func TestGradeL96CEOSIsCompleteWithoutAConsole(t *testing.T) {
	r := l96PassRun("ceos436")
	r.HasConsole = false
	r.Cells = slices_DeleteConsole(r.Cells)
	g := gradeL96(r)
	if g.Verdict != l96NotMeasured || g.Why != "no_serial_console" || !g.OnlyConsoleMissing {
		t.Fatalf("cEOS: %q %q only-console %v, want NOT MEASURED no_serial_console true", g.Verdict, g.Why, g.OnlyConsoleMissing)
	}
	// Another cell unmeasured: the run is not complete.
	l96Replace(&r, func() l96Obs { o := l96User("u-new-error", "new", "error", "refused"); o.StateOK = false; return o }())
	if g := gradeL96(r); g.OnlyConsoleMissing {
		t.Fatal("a run with another unmeasured cell was called complete")
	}
	// A platform with a console that could not be measured is not complete either.
	r2 := l96PassRun("eos")
	r2.Cells = slices_DeleteConsole(r2.Cells)
	if g := gradeL96(r2); g.OnlyConsoleMissing {
		t.Fatal("a missing console cell on EOS counted as complete")
	}
}

func slices_DeleteConsole(cells []l96Obs) []l96Obs {
	var out []l96Obs
	for _, o := range cells {
		if o.Path != "console" {
			out = append(out, o)
		}
	}
	return out
}

// I4: only an authentication failure is a refusal; a dropped connection is not.
func TestL96SSHKind(t *testing.T) {
	cases := []struct{ err, want string }{
		{"ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain", "refused"},
		{"ssh: handshake failed: EOF", "dropped"},
		{"ssh: handshake failed: read tcp 172.100.100.1:41234->172.100.100.11:22: read: connection reset by peer", "dropped"},
		{"dial tcp 172.100.100.11:22: i/o timeout", "timeout"},
		{"something else", "other"},
	}
	for _, tc := range cases {
		if got := l96SSHKind(tc.err); got != tc.want {
			t.Fatalf("l96SSHKind(%q) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

// I2: a candidate counts as applied only when every one of its lines is read back, and as undone only when none is.
func TestL96CandidatePresent(t *testing.T) {
	ref := "aaa authorization exec default group port49 local\r\naaa authorization commands 15 default group port49 local\r\n"
	aOn := ref + "line con 0\r\n privilege level 15\r\n login authentication CONSOLE\r\n"
	aOff := ref + "line con 0\r\n login authentication CONSOLE\r\n"
	bOn := ref + "aaa authorization console\r\naaa authorization exec CONSOLE local\r\naaa authorization commands 1 CONSOLE local\r\n" +
		"aaa authorization commands 7 CONSOLE local\r\naaa authorization commands 15 CONSOLE local\r\n" +
		"line con 0\r\n authorization exec CONSOLE\r\n authorization commands 1 CONSOLE\r\n authorization commands 7 CONSOLE\r\n authorization commands 15 CONSOLE\r\n login authentication CONSOLE\r\n"
	cases := []struct {
		name, id, raw string
		all, none     bool
	}{
		{"a_on", "A", aOn, true, false},
		{"a_off", "A", aOff, false, true},
		{"b_on", "B", bOn, true, false},
		{"b_off_reference_only", "B", aOff, false, true},
		{"b_with_a_still_there_is_not_b", "B", aOn, false, true},
		{"b_missing_one_line", "B", strings.Replace(bOn, "aaa authorization commands 15 CONSOLE local\r\n", "", 1), false, false},
	}
	for _, tc := range cases {
		all, none := l96CandidatePresent(tc.id, tc.raw)
		if all != tc.all || none != tc.none {
			t.Fatalf("%s: all %v none %v, want %v %v", tc.name, all, none, tc.all, tc.none)
		}
	}
}

// I9: a control's line counts as local-only only when it shows no group method.
func TestL96LocalOnly(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"xe1#show run | include aaa authentication enable\r\naaa authentication enable default enable\r\nxe1#", true},
		{"aaa authentication enable default local\r\n", true},
		{"aaa authentication enable default group port49 enable\r\n", false},
		{"aaa authentication enable default group port49\r\n", false},
		{"xe1#\r\n", false},
		{"aaa authentication enable default enable\r\naaa authentication enable default group port49\r\n", false},
	}
	for _, tc := range cases {
		if got := l96LocalOnly(tc.raw, false); got != tc.want {
			t.Fatalf("l96LocalOnly(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
	// EOS may hide `default local`: no line is allowed there, a group line never is.
	if !l96LocalOnly("eos1#show run | include aaa authentication enable\r\neos1#", true) {
		t.Fatal("EOS with no enable line shown should count as local-only")
	}
	if l96LocalOnly("aaa authentication enable default group port49 local\r\n", true) {
		t.Fatal("a group line counted as local-only")
	}
}

// B1: EOS sends show privilege through its pager, which wraps the text in terminal codes. This is the text of
// results/L22-carried-arista_eos.md:44-45, codes included.
func TestL96ReadsEOSPagerOutput(t *testing.T) {
	raw := "show privilege\r\n\x1b[?1h\x1b=Current privilege level is 1\r\n\x1b[K\x1b[?1l\x1b>leaf1>"
	if got := l96Level(raw); got != 1 {
		t.Fatalf("l96Level on the pager text = %d, want 1", got)
	}
	if got := l96EndKind("leaf1", raw); got != ">" {
		t.Fatalf("l96EndKind on the pager text = %q, want >", got)
	}
	if got := l96LastPrompt("leaf1", raw); got != ">" {
		t.Fatalf("l96LastPrompt on the pager text = %q, want >", got)
	}
	// A password prompt and a login prompt wrapped in the same codes.
	if got := l96EndKind("leaf1", "\x1b[K\x1b[?1l\x1b>Password: "); got != "password" {
		t.Fatalf("coded password prompt: %q", got)
	}
	// A console at '>' on EOS is a measured level 1, not an unread one.
	o := l96BG("c-new-stopped", "new", "stopped", "console")
	o.Arrival, o.Config, o.Level = ">", "refused", l96Level(raw)
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Outcome != "unprivileged" {
		t.Fatalf("EOS console at '>': %+v, want unprivileged", c)
	}
}

// B2: "only" is said about a candidate only when the other one was measured and fell short.
func TestGradeL96OnlyNeedsTheOtherCandidateMeasured(t *testing.T) {
	bg := func(id, lines string, ok bool) l96Obs {
		o := l96BG(id, lines, "stopped", "console")
		o.ConsoleLocal = true
		if !ok {
			o = l96NotPriv(o)
		}
		return o
	}
	run := func(a, b *l96Obs) l96Run {
		r := l96PassRun("iosxe")
		l96Replace(&r, bg("c-new-stopped", "new", false))
		if a != nil {
			r.Cells = append(r.Cells, *a)
		}
		if b != nil {
			r.Cells = append(r.Cells, *b)
		}
		return r
	}
	aOK, bOK, bNo := bg("x-A-stopped", "new+A", true), bg("x-B-stopped", "new+B", true), bg("x-B-stopped", "new+B", false)
	bGone := bg("x-B-stopped", "new+B", true)
	bGone.Missing = "candidate_not_shown"

	g := gradeL96(run(&aOK, nil))
	if strings.Contains(g.Console, "only") || !strings.Contains(g.Console, "candidate A works") || !strings.Contains(g.Console, "candidate B not measured") {
		t.Fatalf("B missing: %q", g.Console)
	}
	g = gradeL96(run(&aOK, &bGone))
	if strings.Contains(g.Console, "only") || !strings.Contains(g.Console, "candidate_not_shown") {
		t.Fatalf("B not shown: %q", g.Console)
	}
	if g := gradeL96(run(&aOK, &bNo)); g.Console != "only with candidate A" {
		t.Fatalf("B measured and short: %q", g.Console)
	}
	// And the other way round.
	aNo, aGone := bg("x-A-stopped", "new+A", false), bg("x-A-stopped", "new+A", true)
	aGone.Missing = "candidate_not_shown"
	if g := gradeL96(run(nil, &bOK)); strings.Contains(g.Console, "only") || !strings.Contains(g.Console, "candidate B works; candidate A not measured") {
		t.Fatalf("A missing: %q", g.Console)
	}
	if g := gradeL96(run(&aGone, &bOK)); strings.Contains(g.Console, "only") {
		t.Fatalf("A not shown: %q", g.Console)
	}
	if g := gradeL96(run(&aNo, &bOK)); g.Console != "only with candidate B" {
		t.Fatalf("A measured and short: %q", g.Console)
	}
}

// I6: a denied command authorization upgrades an unknown answer only when the command was `enable`.
func TestL96EnableDeniedMatchesTheCommand(t *testing.T) {
	rec := func(user, verdict string, vector ...string) map[string]any {
		v := make([]any, len(vector))
		for i, w := range vector {
			v[i] = w
		}
		return map[string]any{"event": "authorize_command", "verdict": verdict, "session": map[string]any{"username": user},
			"request": map[string]any{"vector": v}}
	}
	if l96EnableDenied([]map[string]any{rec("breakglass", "deny", "show", "privilege"), rec("breakglass", "deny", "configure", "terminal")}, "breakglass") {
		t.Fatal("a denied show privilege or configure read as a denied enable")
	}
	if !l96EnableDenied([]map[string]any{rec("breakglass", "deny", "enable")}, "breakglass") {
		t.Fatal("a denied enable was not found")
	}
	if l96EnableDenied([]map[string]any{rec("breakglass", "permit", "enable")}, "breakglass") ||
		l96EnableDenied([]map[string]any{rec("alice01", "deny", "enable")}, "breakglass") {
		t.Fatal("a permit, or another user's denial, was taken for this user's")
	}
}

// N5: a raised user whose level could not be read is still a FAIL under NEW, and says so.
func TestGradeL96ARaisedUserWithUnreadLevelSaysSo(t *testing.T) {
	o := l96User("u-new-fail", "new", "up", "raised")
	c := gradeL96Cell(o, l96GoodControl, l96GoodControl)
	if c.Outcome != "secret_accepted" || !strings.Contains(c.How, "level not read") {
		t.Fatalf("%+v, want secret_accepted with 'level not read'", c)
	}
}

// The device's words go into the note only after a fail-closed check: a secret the device echoes split by a wrap,
// a backspace or a character-set escape must still be caught. The secrets and the hash here are invented.
func TestL96ScrubFailsClosed(t *testing.T) {
	// No secret-looking value is written in this file: the secret and the hash body are made from crypto/rand each
	// run, so the source holds none and a failure message names the case, never the value. Both are alphanumeric,
	// and the separators below are not, so a value cannot hold a split sequence by chance.
	rnd := func(n int) string {
		const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal("no randomness")
		}
		for i, v := range b {
			b[i] = alphabet[int(v)%len(alphabet)]
		}
		return string(b)
	}
	s := rnd(20)
	hashBody := rnd(14) + "$" + rnd(43) // a crypt-shaped value after its type marker
	typ := "$9" + "$"
	h := typ + hashBody
	secrets := []string{s, h, rnd(12)}
	a, b := s[:10], s[10:]
	ha, hb, hc := h[:12], h[12:30], h[30:]
	cases := []struct{ name, in string }{
		{"crlf", "Password: " + a + "\r\n" + b + "\r\nxe1>"},
		{"space_backspace", "Password: " + a + " \b" + b},
		{"overwrite", "Password: " + a + "Q\b" + b},
		{"erase_then_type", a + "Q\b \b" + b},
		{"esc_charset", a + "\x1b(B" + b},
		{"esc_color", s[:5] + "\x1b[1m" + s[5:]},
		{"whitespace_inside", s[:6] + " " + s[6:14] + " " + s[14:]},
		{"hash_wrapped", "enable secret 9 " + ha + "\r\n" + hb + "\r\n" + hc},
		{"hash_wrapped_esc", ha + "\x1b(B" + hb + hc},
		{"hash_shape_alone", "secret 9 " + typ + rnd(14) + "$" + rnd(20)},
		{"plain", "Password: " + s},
	}
	for _, tc := range cases {
		out, withheld := l96Scrub(tc.in, secrets)
		// Neither the input nor the output is printed: on a failure either could hold the value.
		if !withheld || out != "withheld: held a secret" {
			t.Fatalf("%s: not withheld (withheld %v)", tc.name, withheld)
		}
	}
	ordinary := "% Authorization denied for command 'enable'\r\nxe1>"
	out, withheld := l96Scrub(ordinary, secrets)
	if withheld || out != l96Clean(ordinary) || !strings.Contains(out, "Authorization denied") {
		t.Fatalf("an ordinary line was changed or withheld: %v %q", withheld, out)
	}
	// Text with codes and a wrap but no secret comes through.
	if out, withheld := l96Scrub("\x1b[?1h\x1b=Current privilege level is 1\r\n\x1b[K\x1b[?1l\x1b>leaf1>", secrets); withheld || !strings.Contains(out, "level is 1") {
		t.Fatalf("pager text withheld or lost: %v %q", withheld, out)
	}
}

// M7: the method lines come first and the order is fixed.
func TestL96DebugExcerptPutsTheEnableLinesFirst(t *testing.T) {
	text := "login line 1\nlogin line 2\nAAA/AUTHEN/ENABLE(<ID>): Method=GROUP port49\nlogin line 3\nAAA/AUTHEN/ENABLE(<ID>): Method=ENABLE"
	got := l96DebugExcerpt(text, 3)
	if len(got) != 3 || !strings.Contains(got[0], "Method=GROUP") || !strings.Contains(got[1], "Method=ENABLE") || got[2] != "login line 1" {
		t.Fatalf("excerpt %v", got)
	}
}
