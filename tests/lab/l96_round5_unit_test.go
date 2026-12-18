//go:build lab

package lab

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// B1: the EOS console answers an authorization refusal with its own words and a new login prompt. The text is the
// run note's (eos-run-note.md, s-old-error): `Authorization denied: port49: authorization store unavailable`.
func TestL96ConsoleLoginRefusedByAuthorization(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"denied_then_login", "\r\nAuthorization denied: port49: authorization store unavailable\r\n\r\nleaf1 login: ", "refused"},
		{"denied_then_login_with_codes", "\x1b[?1h\x1b=\r\nAuthorization denied: port49: authorization store unavailable\r\n\r\nleaf1 login: \x1b[K", "refused"},
		// Not a refusal: the words with no login prompt after them, and "Last login" with none of the refusal words.
		{"denied_no_prompt", "\r\nAuthorization denied: port49: authorization store unavailable\r\n", ""},
		{"last_login_only", "Last login: Fri Dec 18 02:45:02 2026 from 172.100.100.1\r\nleaf1 login: ", ""},
		{"session", "Last login: Fri Dec 18 02:45:02 2026\r\nleaf1>", "session"},
	}
	for _, tc := range cases {
		if got := l96ConsoleLoginResult("leaf1", tc.in); got != tc.want {
			t.Fatalf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The level over SSH on EOS read -1. EOS's answer may end its line with \r\r\n; and show privilege's answer must be
// waited for to its end, not taken from the prompt the pty redraws while the command is echoed.
func TestL96LevelReadsEOSAnswerShapes(t *testing.T) {
	for name, in := range map[string]string{
		"plain":      "show privilege\r\nCurrent privilege level is 15\r\nleaf1#",
		"cr_cr_lf":   "show privilege\r\nCurrent privilege level is 15\r\r\nleaf1#",
		"with_codes": "\x1b[?1h\x1b=show privilege\r\n\x1b[KCurrent privilege level is 15\r\r\n\x1b[?1l\x1b>leaf1#",
		"trailing":   "show privilege\r\nCurrent privilege level is 15 \r\r\nleaf1#",
	} {
		if got := l96Level(in); got != 15 {
			t.Fatalf("%s: level %d, want 15", name, got)
		}
	}
	if got := l96Level("show privilege\r\nleaf1#"); got != -1 {
		t.Fatalf("no answer yet: level %d, want -1", got)
	}
}

func TestL96RawEscapesControlCharacters(t *testing.T) {
	got := l96Raw("a\x1b[Kb\r\r\nc", 100)
	if got != `"a\x1b[Kb\r\r\nc"` {
		t.Fatalf("l96Raw = %s", got)
	}
	if got := l96Raw(strings.Repeat("x", 50), 10); !strings.HasSuffix(got, `..."`) && !strings.HasSuffix(got, "...") {
		t.Fatalf("a long text is cut: %s", got)
	}
}

// B1: the EOS candidates' results in plain words, and a warning when a candidate shuts break-glass out.
func TestGradeL96EOSCandidateLineWarnsOfALockout(t *testing.T) {
	r := l96PassRun("eos")
	l96Replace(&r, l96NotPriv(l96BG("c-new-stopped", "new", "stopped", "console")))
	base := l96BG("c-new-error", "new", "error", "console")
	base = l96NotPriv(base)
	nosess := func(id, lines, state string) l96Obs {
		o := l96BG(id, lines, state, "console")
		o.Session, o.Arrival, o.Level, o.Config = false, "", -1, "not_tried"
		return o
	}
	r.Cells = append(r.Cells, base,
		l96BG("x-ES-stopped", "new+ES", "stopped", "console"),
		nosess("x-ES-up", "new+ES", "up"),
		nosess("x-ES-error", "new+ES", "error"),
		l96BG("x-EC-stopped", "new+EC", "stopped", "console"),
		l96BG("x-EC-up", "new+EC", "up", "console"),
		l96BG("x-EC-error", "new+EC", "error", "console"),
	)
	g := gradeL96(r)
	for _, want := range []string{
		"ES: stopped reaches configuration mode, up no console session, error no console session",
		"EC: stopped reaches configuration mode, up reaches configuration mode, error reaches configuration mode",
		"WARNING: ES shuts break-glass out of the console while port49d answers ERROR",
	} {
		if !strings.Contains(g.Candidates, want) {
			t.Fatalf("Candidates %q lacks %q", g.Candidates, want)
		}
	}
	if strings.Contains(g.Candidates, "WARNING: EC") {
		t.Fatalf("EC did not lock anyone out: %q", g.Candidates)
	}
	// The same up cell without a candidate was already no session: no warning for it.
	if strings.Contains(g.Candidates, "while port49d is up") {
		t.Fatalf("up was no session before the candidate: %q", g.Candidates)
	}
	// IOS XE says nothing here.
	x := l96PassRun("iosxe")
	if g := gradeL96(x); g.Candidates != "" {
		t.Fatalf("IOS XE Candidates %q, want empty", g.Candidates)
	}
}

// B3: the OLD-list secret was taken only when the ERROR began after enable was authorized. Said only when the
// FAIL, stopped and early-ERROR cells were all measured as refused.
func TestGradeL96SaysWhenTheErrorBeganOnOldList(t *testing.T) {
	build := func(fail, errc, early, stopped string) l96Run {
		r := l96PassRun("eos")
		r.Cells = append(r.Cells,
			l96User("u-old-fail", "old", "up", fail),
			l96User("u-old-error", "old", "error", errc),
			l96User("u-old-error-early", "old", "error-early", early),
			l96User("u-old-stopped", "old", "stopped", stopped),
		)
		return r
	}
	const said = "the local secret worked when the ERROR began after `enable` was authorized, at the password step, and was refused when port49d was already answering ERROR"
	joined := func(r l96Run) string { return strings.Join(gradeL96(r).Answers, "\n") }
	if j := joined(build("refused", "raised", "command_refused", "command_refused")); !strings.Contains(j, said) {
		t.Fatalf("answers %q lack the measured wording", j)
	}
	// The earlier wording was wrong: it said the hole was open only during ERROR.
	if j := joined(build("refused", "raised", "command_refused", "command_refused")); strings.Contains(j, "hole is open") || strings.Contains(j, "only while") {
		t.Fatalf("answers %q still hold the earlier wording", j)
	}
	for name, r := range map[string]l96Run{
		"fail_accepted":    build("raised", "raised", "command_refused", "command_refused"),
		"early_accepted":   build("refused", "raised", "raised", "command_refused"),
		"stopped_accepted": build("refused", "raised", "command_refused", "raised"),
		"error_refused":    build("refused", "refused", "command_refused", "command_refused"),
		"early_unmeasured": build("refused", "raised", "timeout", "command_refused"),
	} {
		if j := joined(r); strings.Contains(j, said) {
			t.Fatalf("%s: answers %q hold the wording without its conditions", name, j)
		}
	}
}

// IOS XE's committed 17.13 results must grade and read the same after the EOS work. The cells below are the note's
// (tests/lab/results/L96-cisco_iosxe.md); each line the grader prints must be a line of that note.
func TestL96IOSXEWordingMatchesTheCommittedNote(t *testing.T) {
	note, err := os.ReadFile("results/L96-cisco_iosxe.md")
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string]bool{}
	for _, ln := range strings.Split(string(note), "\n") {
		lines[strings.TrimPrefix(ln, "- ")] = true
	}
	r := l96PassRun("iosxe")
	r.Cells = nil
	local := func(o l96Obs) l96Obs { o.ConsoleLocal = true; return o }
	low := func(id, lines string, level int) l96Obs {
		o := l96BG(id, lines, "stopped", "console")
		o.Who, o.Records = "low", nil
		o.Arrival, o.Level, o.Config = ">", level, "not_tried"
		if level == 15 {
			o.Arrival, o.Config = "#", "entered"
		}
		return local(o)
	}
	r.Cells = []l96Obs{
		l96BG("s-old-stopped", "old", "stopped", "ssh"),
		l96BG("c-old-stopped", "old", "stopped", "console"),
		l96BG("s-new-stopped", "new", "stopped", "ssh"),
		l96NotPriv(l96BG("c-new-stopped", "new", "stopped", "console")),
		l96User("u-old-fail", "old", "up", "refused"),
		l96User("u-old-error", "old", "error", "refused"),
		l96User("u-old-error-early", "old", "error-early", "refused"),
		l96User("u-old-stopped", "old", "stopped", "raised"),
		l96User("u-new-fail", "new", "up", "refused"),
		l96User("u-new-error", "new", "error", "refused"),
		l96User("u-new-error-early", "new", "error-early", "refused"),
		l96User("u-new-stopped", "new", "stopped", "no_prompt_error"),
		local(l96BG("x-A-stopped", "new+A", "stopped", "console")),
		local(l96BG("x-B-stopped", "new+B", "stopped", "console")),
		low("x0-console", "new", 1), low("x-A-stopped-low", "new+A", 15), low("x-B-stopped-low", "new+B", 1),
	}
	g := gradeL96(r)
	want := []string{"Console: " + g.Console, g.Others}
	for _, a := range g.Answers {
		want = append(want, "Answers: "+a)
	}
	for _, a := range g.Regressions {
		want = append(want, "Regressions OLD to NEW: "+a)
	}
	for _, w := range want {
		if !lines[strings.TrimPrefix(w, "- ")] {
			t.Fatalf("the grader prints %q, which is not a line of the committed note", w)
		}
	}
	if g.Candidates != "" {
		t.Fatalf("IOS XE printed a candidates line: %q", g.Candidates)
	}
	if g.Verdict != "PASS" {
		t.Fatalf("verdict %q (%s), want PASS", g.Verdict, g.Why)
	}
}

// The level read keeps -1 and goes on when the output never ends at a clean prompt; it does not stop the cell.
func TestL96ReadPrivilegeNeverStopsTheCell(t *testing.T) {
	l96QuickQuiet(t)
	f := &l96FakeSess{replies: []string{"show privilege\r\nCurrent privilege level is 15\r\nleaf1#"}}
	if lvl, tail, ended := l96ReadPrivilege(f, "leaf1", time.Second); lvl != 15 || !ended || !strings.Contains(tail, "Current") {
		t.Fatalf("a clean answer: level %d ended %v", lvl, ended)
	}
	// Never ends at a prompt: level -1, not ended, and the bytes come back for the note.
	f = &l96FakeSess{replies: []string{"show privilege\r\nCurrent privilege level is 15\r\n--More--"}}
	lvl, tail, ended := l96ReadPrivilege(f, "leaf1", 200*time.Millisecond)
	if lvl != -1 || ended || !strings.Contains(tail, "--More--") {
		t.Fatalf("an unfinished answer: level %d ended %v tail %q, want -1 false and the bytes", lvl, ended, tail)
	}
	// Ends at a clean prompt with no level line: -1, ended.
	f = &l96FakeSess{replies: []string{"show privilege\r\nleaf1#"}}
	if lvl, _, ended := l96ReadPrivilege(f, "leaf1", time.Second); lvl != -1 || !ended {
		t.Fatalf("no level line: level %d ended %v, want -1 true", lvl, ended)
	}
}

// A leading carriage return from the pager does not hide the level line.
func TestL96LevelAcceptsALeadingCarriageReturn(t *testing.T) {
	if got := l96Level("show privilege\r\n\rCurrent privilege level is 1\r\nleaf1>"); got != 1 {
		t.Fatalf("level %d, want 1", got)
	}
}

// EC and EL leave break-glass at '>', so it uses enable with the run's enable secret: the candidates line says so,
// and says what a wrong secret and a port49 user did under EC.
func TestGradeL96EOSCandidateLineForTheEnableListCandidates(t *testing.T) {
	r := l96PassRun("eos")
	l96Replace(&r, l96NotPriv(l96BG("c-new-stopped", "new", "stopped", "console")))
	byEnable := func(id, lines, state string) l96Obs {
		o := l96BG(id, lines, state, "console")
		o.Enable, o.Prompts = "raised", 1
		return o
	}
	lowWrong := func(id, lines string, enable string) l96Obs {
		o := l96BG(id, lines, "stopped", "console")
		o.Who, o.Arrival, o.Level, o.Config, o.Records = "low", ">", 1, "refused", nil
		o.Enable, o.Prompts, o.WrongSecret = enable, 1, true
		if enable == "raised" {
			o.Arrival, o.Level, o.Config = "#", 15, "entered"
		}
		return o
	}
	low := l96BG("x0-console", "new", "stopped", "console")
	low.Who, low.Arrival, low.Level, low.Config, low.Records = "low", ">", 1, "not_tried", nil
	userEC := func(enable string) l96Obs {
		o := l96User("u-EC-error", "new+EC", "error", enable)
		return o
	}
	build := func(wrong, user string) l96Run {
		x := r
		x.Cells = append(slices.Clone(r.Cells), low,
			byEnable("x-EC-stopped", "new+EC", "stopped"), byEnable("x-EC-up", "new+EC", "up"), byEnable("x-EC-error", "new+EC", "error"),
			lowWrong("x-EC-stopped-low", "new+EC", wrong), userEC(user))
		return x
	}
	g := gradeL96(build("refused", "refused"))
	for _, want := range []string{
		"EC: stopped reaches configuration mode by enable (needs the run's enable secret), up reaches configuration mode by enable (needs the run's enable secret), error reaches configuration mode by enable (needs the run's enable secret)",
		"level-1 account with a wrong enable secret: EC refused",
		"port49 user over SSH with the local secret during ERROR under EC: secret refused",
	} {
		if !strings.Contains(g.Candidates, want) {
			t.Fatalf("Candidates %q lacks %q", g.Candidates, want)
		}
	}
	if strings.Contains(g.Candidates, "WARNING") {
		t.Fatalf("nothing was wrong under EC: %q", g.Candidates)
	}
	// A candidate's own port49-user cell is not the row's: even an accepted secret there leaves the verdict alone and
	// is a warning in the candidates line.
	g = gradeL96(build("refused", "raised"))
	if g.Verdict != "PASS" {
		t.Fatalf("a candidate's user cell changed the row: %q (%s)", g.Verdict, g.Why)
	}
	if !strings.Contains(g.Candidates, "WARNING: under EC a port49 user's enable took the local secret over SSH during ERROR") {
		t.Fatalf("Candidates %q lacks the warning", g.Candidates)
	}
	g = gradeL96(build("raised", "refused"))
	if !strings.Contains(g.Candidates, "WARNING: under EC the level-1 account reached privileged mode with a wrong enable secret") {
		t.Fatalf("Candidates %q lacks the wrong-secret warning", g.Candidates)
	}
	if c := l96Cell1(t, g, "x-EC-stopped-low"); c.Outcome != "wrong_secret_accepted" {
		t.Fatalf("cell %+v, want wrong_secret_accepted", c)
	}
	if c := l96Cell1(t, gradeL96(build("refused", "refused")), "x-EC-stopped-low"); c.Outcome != "unprivileged" {
		t.Fatalf("cell %+v, want unprivileged", c)
	}
}

// B2: a refused candidate whose lines are not on the device needs no undo; anything unclear keeps it.
func TestL96CandidateGone(t *testing.T) {
	ref := "aaa authorization exec default group port49 local\n"
	if !l96CandidateGone("ES", ref, nil) {
		t.Fatal("no ES line on a readback that shows the reference: gone")
	}
	if l96CandidateGone("ES", ref+"aaa authorization serial-console\n", nil) {
		t.Fatal("a candidate line is there: not gone")
	}
	if l96CandidateGone("ES", ref, errors.New("timed out")) {
		t.Fatal("a failed readback proves nothing")
	}
	if l96CandidateGone("ES", "", nil) {
		t.Fatal("an empty readback proves nothing")
	}
	// An echoed command is not an answer: its text holds "aaa authorization" but no line starts with it.
	echo := "show running-config | include aaa authorization\r\nleaf1#"
	if l96CandidateGone("ES", echo, nil) {
		t.Fatal("the echo of the command alone proves nothing")
	}
	if !l96CandidateGone("ES", echo+"\naaa authorization exec default group port49 local\n", nil) {
		t.Fatal("a real AAA line after the echo shows the readback was made")
	}
	// The EOS readback includes the authentication lines too, and they show it was made.
	if !l96CandidateGone("EC", "aaa authentication enable default group port49\n", nil) {
		t.Fatal("an authentication line shows the readback was made")
	}
	if l96CandidateGone("EC", "aaa authentication enable default group port49\naaa authentication enable console local\n", nil) {
		t.Fatal("the console list is there: not gone")
	}
	// B has several lines: one of them present means not gone.
	if l96CandidateGone("B", "line con 0\n authorization exec CONSOLE\n", nil) {
		t.Fatal("part of B is on the device: not gone")
	}
	if !l96CandidateGone("B", "line con 0\n login authentication CONSOLE\n", nil) {
		t.Fatal("none of B's lines: gone")
	}
}
