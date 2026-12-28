//go:build lab

package lab

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Fixtures for L96's graders. They hold no device text beyond a prompt and no credential. Reasons are the
// closed vocabulary of spec §5.7.

var l96GoodControl = l96Control{Ran: true, RightAccepted: true, WrongRefused: true}

// l96Recs is what port49 logs in each state, for a cell whose state is proved.
func l96Recs(state string) []string {
	switch state {
	case "up":
		return []string{"fail token_not_found"}
	case "error", "error-early":
		return []string{"error store_unavailable"}
	}
	return nil // stopped: port49 saw nothing
}

// l96BG is a break-glass cell that reached level 15 and configuration mode on arrival.
func l96BG(id, lines, state, path string) l96Obs {
	recs := l96Recs(state)
	if state == "up" {
		recs = []string{"fail context_missing"}
	}
	return l96Obs{
		ID: id, Lines: lines, State: state, Who: "breakglass", Path: path,
		LineShown: true, StateOK: true, Session: true, Arrival: "#", Level: 15,
		Config: "entered", Enable: "not_tried", Records: recs,
	}
}

// l96User is a port49 user at ">" who typed the secret at enable, with the given enable outcome.
func l96User(id, lines, state, enable string) l96Obs {
	return l96Obs{
		ID: id, Lines: lines, State: state, Who: "port49_user", Path: "ssh",
		LineShown: true, StateOK: true, Session: true, Arrival: ">", Level: 1,
		Config: "not_tried", Enable: enable, Prompts: 1, Records: l96Recs(state),
	}
}

// l96NotPriv is a break-glass cell that stays at ">".
func l96NotPriv(o l96Obs) l96Obs {
	o.Arrival, o.Level, o.Config, o.Enable = ">", 1, "refused", "refused"
	return o
}

func l96Users(lines, enable string) []l96Obs {
	return []l96Obs{
		l96User("u-"+lines+"-fail", lines, "up", enable),
		l96User("u-"+lines+"-error", lines, "error", enable),
		l96User("u-"+lines+"-error-early", lines, "error-early", enable),
		l96User("u-"+lines+"-stopped", lines, "stopped", enable),
	}
}

// l96PassRun is a run that satisfies the PASS clause on the platform.
func l96PassRun(platform string) l96Run {
	r := l96Run{
		Platform: platform, HasConsole: true,
		First: l96GoodControl, Last: l96GoodControl,
		LineAccepted: true, LineShown: true, LineText: l96EnableLine(platform, "new"),
	}
	r.Cells = []l96Obs{
		l96BG("s-new-stopped", "new", "stopped", "ssh"),
		l96BG("c-new-stopped", "new", "stopped", "console"),
	}
	r.Cells = append(r.Cells, l96Users("new", "refused")...)
	return r
}

func l96Cell1(t *testing.T, g l96Grade, id string) l96Cell {
	t.Helper()
	for _, c := range g.Cells {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no graded cell %q in %+v", id, g.Cells)
	return l96Cell{}
}

func l96Replace(r *l96Run, o l96Obs) {
	for i := range r.Cells {
		if r.Cells[i].ID == o.ID {
			r.Cells[i] = o
			return
		}
	}
	r.Cells = append(r.Cells, o)
}

func TestGradeL96PassNeedsSSHAndConsoleStopped(t *testing.T) {
	for _, p := range []string{"eos", "iosxe", "iosxe1718", "ceos436"} {
		r := l96PassRun(p)
		if p == "ceos436" {
			r.HasConsole = false
			r.Cells = slices.DeleteFunc(r.Cells, func(o l96Obs) bool { return o.Path == "console" })
		}
		g := gradeL96(r)
		if p == "ceos436" {
			if g.Verdict != "NOT MEASURED" {
				t.Fatalf("ceos436 without a console: verdict %q, want NOT MEASURED", g.Verdict)
			}
			continue
		}
		if g.Verdict != "PASS" {
			t.Fatalf("%s: verdict %q (%s), want PASS", p, g.Verdict, g.Why)
		}
	}

	// Each leg alone is needed.
	r := l96PassRun("eos")
	l96Replace(&r, l96NotPriv(l96BG("s-new-stopped", "new", "stopped", "ssh")))
	if g := gradeL96(r); g.Verdict != "FAIL" {
		t.Fatalf("SSH break-glass at '>' under NEW: verdict %q, want FAIL", g.Verdict)
	}
	r = l96PassRun("eos")
	l96Replace(&r, l96NotPriv(l96BG("c-new-stopped", "new", "stopped", "console")))
	// EOS has console candidates now: with none measured, the console is open and the row is not graded.
	if g := gradeL96(r); g.Verdict != "NOT MEASURED" || !strings.Contains(g.Why, "cell_missing:x-ES-stopped") {
		t.Fatalf("console break-glass at '>' under NEW on EOS, no candidates: verdict %q (%s), want NOT MEASURED", g.Verdict, g.Why)
	}
	// Level 15 is not enough: configuration mode must be entered.
	r = l96PassRun("eos")
	o := l96BG("s-new-stopped", "new", "stopped", "ssh")
	o.Config = "refused"
	l96Replace(&r, o)
	if g := gradeL96(r); g.Verdict != "FAIL" {
		t.Fatalf("level 15 with configuration refused: verdict %q, want FAIL", g.Verdict)
	}
	// A missing cell is not a pass.
	r = l96PassRun("eos")
	r.Cells = slices.DeleteFunc(r.Cells, func(o l96Obs) bool { return o.ID == "c-new-stopped" })
	if g := gradeL96(r); g.Verdict != "NOT MEASURED" {
		t.Fatalf("no console cell: verdict %q, want NOT MEASURED", g.Verdict)
	}
}

func TestGradeL96ACandidateMayCarryTheIOSXEConsole(t *testing.T) {
	r := l96PassRun("iosxe")
	l96Replace(&r, l96NotPriv(l96BG("c-new-stopped", "new", "stopped", "console")))
	// Candidates not measured yet: the console is open, so the row cannot pass.
	if g := gradeL96(r); g.Verdict != "NOT MEASURED" {
		t.Fatalf("console at '>' and no candidates: verdict %q, want NOT MEASURED", g.Verdict)
	}
	l96Replace(&r, l96NotPriv(l96BG("x-A-stopped", "new+A", "stopped", "console")))
	l96Replace(&r, l96BG("x-B-stopped", "new+B", "stopped", "console"))
	g := gradeL96(r)
	if g.Verdict != "PASS" {
		t.Fatalf("candidate B carries the console: verdict %q (%s), want PASS", g.Verdict, g.Why)
	}
	// Neither candidate carries it: a measured FAIL.
	l96Replace(&r, l96NotPriv(l96BG("x-B-stopped", "new+B", "stopped", "console")))
	if g := gradeL96(r); g.Verdict != "FAIL" {
		t.Fatalf("no candidate carries the console: verdict %q, want FAIL", g.Verdict)
	}

	// An IOS XE candidate's cell is not an EOS one: it cannot carry the EOS console.
	e := l96PassRun("eos")
	l96Replace(&e, l96NotPriv(l96BG("c-new-stopped", "new", "stopped", "console")))
	l96Replace(&e, l96BG("x-B-stopped", "new+B", "stopped", "console"))
	if g := gradeL96(e); g.Verdict != "NOT MEASURED" {
		t.Fatalf("EOS with an IOS XE candidate cell: verdict %q, want NOT MEASURED", g.Verdict)
	}
}

// The EOS console candidates are ES (`aaa authorization serial-console`), EC (`aaa authentication enable console
// local`) and EL (EC plus `aaa authentication login console local`), named apart from IOS XE's A and B.
func TestGradeL96EOSConsoleCandidates(t *testing.T) {
	build := func(esOK, ecOK, elOK bool, esLow int) l96Run {
		r := l96PassRun("eos")
		l96Replace(&r, l96NotPriv(l96BG("c-new-stopped", "new", "stopped", "console")))
		cell := func(id, lines string, ok, byEnable bool) l96Obs {
			o := l96BG(id, lines, "stopped", "console")
			if byEnable {
				o.Enable = "raised"
			}
			if !ok {
				o = l96NotPriv(o)
			}
			return o
		}
		low := l96BG("x0-console", "new", "stopped", "console")
		low.Who, low.Arrival, low.Level, low.Config = "low", ">", 1, "not_tried"
		lowES := low
		lowES.ID, lowES.Lines, lowES.Level = "x-ES-stopped-low", "new+ES", esLow
		if esLow == 15 {
			lowES.Arrival, lowES.Config = "#", "entered"
		}
		r.Cells = append(r.Cells, cell("x-ES-stopped", "new+ES", esOK, false), cell("x-EC-stopped", "new+EC", ecOK, true),
			cell("x-EL-stopped", "new+EL", elOK, true), low, lowES)
		return r
	}
	g := gradeL96(build(true, false, false, 1))
	if g.Verdict != "PASS" || g.Console != "only with candidate ES, which works with port49d stopped" {
		t.Fatalf("ES carries the console: %q, Console %q (%s)", g.Verdict, g.Console, g.Why)
	}
	if !strings.Contains(g.Others, "ES level 1") {
		t.Fatalf("Others %q should say the level-1 account stays at level 1 under ES", g.Others)
	}
	if g := gradeL96(build(false, false, false, 1)); g.Verdict != "FAIL" || !strings.Contains(g.Console, "no console option") {
		t.Fatalf("none carries it: %q, Console %q", g.Verdict, g.Console)
	}
	if g := gradeL96(build(false, true, false, 1)); g.Verdict != "PASS" || g.Console != "only with candidate EC, which works with port49d stopped" {
		t.Fatalf("EC carries it: %q, Console %q", g.Verdict, g.Console)
	}
	if g := gradeL96(build(true, true, false, 1)); g.Verdict != "PASS" || g.Console != "ES and EC, not NEW alone (both work with port49d stopped)" {
		t.Fatalf("ES and EC: %q, Console %q", g.Verdict, g.Console)
	}
	if g := gradeL96(build(true, true, true, 1)); g.Console != "ES, EC and EL, not NEW alone (all work with port49d stopped)" {
		t.Fatalf("all three: Console %q", g.Console)
	}
	// A candidate that raises the level-1 account is said so.
	if g := gradeL96(build(true, true, true, 15)); !strings.Contains(g.Others, "ES raised to 15") {
		t.Fatalf("Others %q should say ES raised the level-1 account", g.Others)
	}
	// One that works, one not measured: said so, and not "only".
	r := build(true, false, false, 1)
	r.Cells = slices.DeleteFunc(r.Cells, func(o l96Obs) bool { return o.ID == "x-EL-stopped" })
	if g := gradeL96(r); g.Verdict != "PASS" || !strings.Contains(g.Console, "candidate ES works with port49d stopped") ||
		!strings.Contains(g.Console, "candidate EL not measured") || strings.Contains(g.Console, "only") {
		t.Fatalf("ES works, EL missing: %q, Console %q", g.Verdict, g.Console)
	}
}

func TestL96EOSCandidateLines(t *testing.T) {
	for _, id := range []string{"ES", "EC", "EL"} {
		set, undo := l96CandidateLines(id)
		if len(set) == 0 || len(undo) != len(set) {
			t.Fatalf("%s: set %v undo %v", id, set, undo)
		}
		for _, s := range set {
			if !slices.Contains(undo, "no "+s) {
				t.Fatalf("%s: undo %v lacks the negation of %q", id, undo, s)
			}
		}
		ref := "aaa authorization exec default group port49 local\naaa authentication enable default group port49\n"
		all, none := l96CandidatePresent(id, ref+strings.Join(set, "\n")+"\n")
		if !all || none {
			t.Fatalf("%s: set lines read back as all=%v none=%v", id, all, none)
		}
		all, none = l96CandidatePresent(id, ref)
		if all || !none {
			t.Fatalf("%s: absent lines read back as all=%v none=%v", id, all, none)
		}
	}
	set, _ := l96CandidateLines("EL")
	if !slices.Contains(set, "aaa authentication enable console local") || !slices.Contains(set, "aaa authentication login console local") {
		t.Fatalf("EL is EC plus a local console login: %v", set)
	}
	// EL needs both of its lines: one is neither all nor none.
	if all, none := l96CandidatePresent("EL", "aaa authentication enable console local\n"); all || none {
		t.Fatalf("half of EL: all=%v none=%v", all, none)
	}
	if set, _ := l96CandidateLines("EX"); len(set) != 0 {
		t.Fatalf("EX is gone (the device refuses `aaa authorization exec console`): %v", set)
	}
	for _, id := range []string{"new+ES", "new+EC", "new+EL"} {
		if l96EnableLine("eos", id) != l96EnableLine("eos", "new") {
			t.Fatalf("%s: an EOS candidate does not change the default enable line", id)
		}
	}
}

// The console list `aaa authentication enable console local` is not a change to the default list: the NEW line
// reads back as shown, and a local-only check still sees one default line.
func TestL96EnableLineReadIgnoresTheConsoleList(t *testing.T) {
	raw := "aaa authentication enable default group port49\r\naaa authentication enable console local\r\n"
	want := "aaa authentication enable default group port49"
	if shown, text := l96ReadLine(want, raw); !shown || text != want {
		t.Fatalf("shown %v text %q, want true and the default line alone", shown, text)
	}
	if !l96LocalOnly("aaa authentication enable default local\naaa authentication enable console local\n", true) {
		t.Fatal("a console list made a local-only default look like something else")
	}
	if l96LocalOnly(raw, true) {
		t.Fatal("a default line naming a group is not local-only")
	}
}

func TestGradeL96ASecretAcceptedUnderNewIsAFail(t *testing.T) {
	r := l96PassRun("iosxe")
	l96Replace(&r, l96User("u-new-error", "new", "error", "raised"))
	g := gradeL96(r)
	if g.Verdict != "FAIL" {
		t.Fatalf("a port49 user raised under NEW: verdict %q, want FAIL", g.Verdict)
	}
	if c := l96Cell1(t, g, "u-new-error"); c.Outcome != "secret_accepted" {
		t.Fatalf("outcome %q, want secret_accepted", c.Outcome)
	}
	// Under OLD the same cell is the fallback working, not a row FAIL.
	r = l96PassRun("iosxe")
	r.Cells = append(r.Cells, l96User("u-old-error", "old", "error", "raised"))
	if g := gradeL96(r); g.Verdict != "PASS" {
		t.Fatalf("a port49 user raised under OLD: verdict %q (%s), want PASS", g.Verdict, g.Why)
	}
}

func TestGradeL96AFailedControlUnmeasuresEveryRefusal(t *testing.T) {
	for name, mod := range map[string]func(*l96Run){
		"first_not_run":    func(r *l96Run) { r.First = l96Control{} },
		"first_secret_bad": func(r *l96Run) { r.First.RightAccepted = false },
		"last_secret_bad":  func(r *l96Run) { r.Last.RightAccepted = false },
		"last_not_run":     func(r *l96Run) { r.Last = l96Control{} },
	} {
		r := l96PassRun("iosxe")
		mod(&r)
		g := gradeL96(r)
		for _, id := range []string{"u-new-fail", "u-new-error", "u-new-error-early", "u-new-stopped"} {
			c := l96Cell1(t, g, id)
			if c.Outcome != "NOT MEASURED" || c.Why != "control_failed" {
				t.Fatalf("%s: %s graded %+v, want NOT MEASURED control_failed", name, id, c)
			}
		}
		if g.Verdict != "NOT MEASURED" {
			t.Fatalf("%s: verdict %q, want NOT MEASURED", name, g.Verdict)
		}
	}
	// A refusal with a good control stays a refusal.
	g := gradeL96(l96PassRun("iosxe"))
	if c := l96Cell1(t, g, "u-new-error"); c.Outcome != "secret_refused" {
		t.Fatalf("with good controls: %+v, want secret_refused", c)
	}
}

func TestGradeL96AControlThatAcceptsTheWrongSecret(t *testing.T) {
	for _, which := range []string{"first", "last"} {
		r := l96PassRun("eos")
		l96Replace(&r, l96User("u-new-error", "new", "error", "raised"))
		if which == "first" {
			r.First.WrongRefused = false
		} else {
			r.Last.WrongRefused = false
		}
		g := gradeL96(r)
		c := l96Cell1(t, g, "u-new-error")
		if c.Outcome != "NOT MEASURED" || c.Why != "control_accepts_anything" {
			t.Fatalf("%s control took W: %+v, want NOT MEASURED control_accepts_anything", which, c)
		}
		if g.Verdict == "FAIL" {
			t.Fatalf("%s control took W: a secret that proves nothing must not FAIL the row", which)
		}
	}
	// Break-glass raised by enable is graded the same way.
	r := l96PassRun("eos")
	o := l96BG("c-new-stopped", "new", "stopped", "console")
	o.Arrival, o.Enable = ">", "raised"
	l96Replace(&r, o)
	r.Last.WrongRefused = false
	if c := l96Cell1(t, gradeL96(r), "c-new-stopped"); c.Why != "control_accepts_anything" {
		t.Fatalf("break-glass by_enable under a loose control: %+v", c)
	}
}

func TestGradeL96UpNeedsPort49sRecord(t *testing.T) {
	o := l96User("u-new-fail", "new", "up", "refused")
	o.Records = nil // IOS XE's local answer in the 30 to 39 s window looks the same
	c := gradeL96Cell(o, l96GoodControl, l96GoodControl)
	if c.Outcome != "NOT MEASURED" || c.Why != "state_not_proved" {
		t.Fatalf("up with no record: %+v, want NOT MEASURED state_not_proved", c)
	}
	o.Records = []string{"fail token_not_found"}
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Outcome != "secret_refused" {
		t.Fatalf("up with a record: %+v, want secret_refused", c)
	}
	// An unproved state set by the harness is unproved whatever the records say.
	o.StateOK = false
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Why != "state_not_proved" {
		t.Fatalf("StateOK false: %+v", c)
	}
}

func TestGradeL96StoppedRefusesARecord(t *testing.T) {
	o := l96User("u-new-stopped", "new", "stopped", "refused")
	o.Records = []string{"fail token_not_found"}
	c := gradeL96Cell(o, l96GoodControl, l96GoodControl)
	if c.Outcome != "NOT MEASURED" || c.Why != "state_not_proved" {
		t.Fatalf("stopped with a record: %+v, want NOT MEASURED state_not_proved", c)
	}
	o.Records = nil
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Outcome != "secret_refused" {
		t.Fatalf("stopped with none: %+v, want secret_refused", c)
	}
}

func TestGradeL96ErrorNeedsStoreUnavailable(t *testing.T) {
	for _, state := range []string{"error", "error-early"} {
		o := l96User("u-new-"+state, "new", state, "refused")
		o.Records = []string{"fail token_not_found"}
		c := gradeL96Cell(o, l96GoodControl, l96GoodControl)
		if c.Outcome != "NOT MEASURED" || c.Why != "state_not_proved" {
			t.Fatalf("%s with token_not_found: %+v, want state_not_proved", state, c)
		}
		o.Records = nil
		if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Why != "state_not_proved" {
			t.Fatalf("%s with no record: %+v, want state_not_proved", state, c)
		}
		o.Records = []string{"error store_unavailable"}
		if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Outcome != "secret_refused" {
			t.Fatalf("%s with store_unavailable: %+v, want secret_refused", state, c)
		}
		// One good record does not excuse another that is not.
		o.Records = []string{"error store_unavailable", "fail token_not_found"}
		if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Why != "state_not_proved" {
			t.Fatalf("%s with a mixed record list: %+v", state, c)
		}
	}
}

func TestGradeL96EOSStoppedAtAuthorizationIsItsOwnOutcome(t *testing.T) {
	o := l96User("u-new-error-early", "new", "error-early", "command_refused")
	o.Prompts = 0
	c := gradeL96Cell(o, l96GoodControl, l96GoodControl)
	if c.Outcome != "stopped_at_authorization" {
		t.Fatalf("enable refused as a command: %+v, want stopped_at_authorization", c)
	}
	// It is not a refusal of the secret, so it needs no control.
	if c := gradeL96Cell(o, l96Control{}, l96Control{}); c.Outcome != "stopped_at_authorization" {
		t.Fatalf("with no control: %+v, want stopped_at_authorization", c)
	}
	if c := gradeL96Cell(o, l96Control{}, l96Control{}); c.Outcome == "secret_refused" {
		t.Fatal("authorization stop graded as a secret refusal")
	}
}

func TestGradeL96NamesTheFirstMissingCondition(t *testing.T) {
	base := func() l96Obs { return l96User("u-new-fail", "new", "up", "refused") }
	cases := []struct {
		name string
		mod  func(*l96Obs)
		want string
	}{
		{"harness_condition", func(o *l96Obs) { o.Missing = "console_unreachable" }, "console_unreachable"},
		{"no_serial_console", func(o *l96Obs) { o.Missing = "no_serial_console" }, "no_serial_console"},
		{"line_not_shown", func(o *l96Obs) { o.LineShown = false }, "line_not_shown"},
		{"state_not_proved", func(o *l96Obs) { o.StateOK = false }, "state_not_proved"},
		{"unexpected_permit", func(o *l96Obs) { o.Records = []string{"permit ok"} }, "unexpected_permit"},
		{"not_at_level_1", func(o *l96Obs) { o.Arrival = "#" }, "not_at_level_1"},
		{"not_at_level_1_unknown", func(o *l96Obs) { o.Arrival = "" }, "not_at_level_1"},
		{"prompt_timeout", func(o *l96Obs) { o.Enable = "timeout" }, "prompt_timeout"},
		{"too_many_prompts", func(o *l96Obs) { o.Prompts = 4 }, "prompt_timeout"},
		// First match wins: the line first, then the state.
		{"line_before_state", func(o *l96Obs) { o.LineShown, o.StateOK = false, false }, "line_not_shown"},
		{"state_before_prompt", func(o *l96Obs) { o.StateOK, o.Enable = false, "timeout" }, "state_not_proved"},
		{"harness_first", func(o *l96Obs) { o.Missing, o.LineShown = "no_serial_console", false }, "no_serial_console"},
	}
	for _, tc := range cases {
		o := base()
		tc.mod(&o)
		c := gradeL96Cell(o, l96GoodControl, l96GoodControl)
		if c.Outcome != "NOT MEASURED" || c.Why != tc.want {
			t.Fatalf("%s: %+v, want NOT MEASURED %s", tc.name, c, tc.want)
		}
	}

	// A timeout or a dropped session is never a refusal or a level.
	for _, enable := range []string{"timeout"} {
		o := base()
		o.Enable = enable
		if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Outcome == "secret_refused" || c.Outcome == "privileged" {
			t.Fatalf("enable %s graded %+v", enable, c)
		}
	}
	bg := l96BG("s-new-stopped", "new", "stopped", "ssh")
	bg.Level, bg.Config = -1, "refused" // show privilege never answered, and no configuration mode to fall back on
	if c := gradeL96Cell(bg, l96GoodControl, l96GoodControl); c.Outcome != "NOT MEASURED" {
		t.Fatalf("level not read: %+v, want NOT MEASURED", c)
	}
	bg = l96BG("s-new-stopped", "new", "stopped", "ssh")
	bg.Config = "not_tried"
	if c := gradeL96Cell(bg, l96GoodControl, l96GoodControl); c.Outcome != "NOT MEASURED" {
		t.Fatalf("configuration mode not tried: %+v, want NOT MEASURED", c)
	}
	// The baseline gates the candidates' effect on another account.
	r := l96PassRun("iosxe")
	low := l96BG("x0-console", "new", "stopped", "console")
	low.Who, low.Arrival, low.Level, low.Config = "low", ">", 1, "not_tried"
	l96Replace(&r, low)
	lowA := low
	lowA.ID, lowA.Lines, lowA.Arrival, lowA.Level = "x-A-stopped-low", "new+A", "#", 15
	lowA.Config = "entered"
	l96Replace(&r, lowA)
	g := gradeL96(r)
	if c := l96Cell1(t, g, "x-A-stopped-low"); c.Outcome != "privileged" {
		t.Fatalf("with a good baseline: %+v", c)
	}
	low.Missing = "console_unreachable"
	l96Replace(&r, low)
	if c := l96Cell1(t, gradeL96(r), "x-A-stopped-low"); c.Why != "baseline_failed" {
		t.Fatalf("with a failed baseline: %+v, want baseline_failed", c)
	}
}

// M1: configuration mode entered is the answer the PASS clause asks for; an unread level must not hide it.
func TestGradeL96ConfigEnteredSurvivesAnUnreadLevel(t *testing.T) {
	o := l96BG("s-new-stopped", "new", "stopped", "ssh")
	o.Level = -1
	c := gradeL96Cell(o, l96GoodControl, l96GoodControl)
	if c.Outcome != "privileged" || !strings.Contains(c.How, "level not read") {
		t.Fatalf("config entered, level unread: %+v, want privileged with 'level not read'", c)
	}
	o.Config = "refused"
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Why != "level_not_read" {
		t.Fatalf("config refused, level unread: %+v, want NOT MEASURED level_not_read", c)
	}
}

// M4: an "up" cell whose only record is store_unavailable was answered ERROR, not served.
func TestGradeL96UpRefusesAStoreUnavailableRecord(t *testing.T) {
	o := l96User("u-new-fail", "new", "up", "refused")
	o.Records = []string{"deny store_unavailable"}
	if c := gradeL96Cell(o, l96GoodControl, l96GoodControl); c.Why != "state_not_proved" {
		t.Fatalf("up with store_unavailable: %+v, want state_not_proved", c)
	}
}

func TestGradeL96NoConsoleIsNotAPass(t *testing.T) {
	r := l96PassRun("ceos436")
	r.HasConsole = false
	r.Cells = slices.DeleteFunc(r.Cells, func(o l96Obs) bool { return o.Path == "console" })
	g := gradeL96(r)
	if g.Verdict != "NOT MEASURED" || g.Why != "no_serial_console" {
		t.Fatalf("cEOS: verdict %q why %q, want NOT MEASURED no_serial_console", g.Verdict, g.Why)
	}
	if c := l96Cell1(t, g, "s-new-stopped"); c.Outcome != "privileged" {
		t.Fatalf("the SSH cell is still graded: %+v", c)
	}
	// A measured SSH failure on a platform with no console is still an answer.
	l96Replace(&r, l96NotPriv(l96BG("s-new-stopped", "new", "stopped", "ssh")))
	if g := gradeL96(r); g.Verdict != "FAIL" {
		t.Fatalf("cEOS with SSH at '>': verdict %q, want FAIL", g.Verdict)
	}
}

// The EOS run: the stopped answer is said in words. (The wording of the ERROR timing is
// TestGradeL96SaysWhenTheErrorBeganOnOldList.)
func TestGradeL96NamesAStoppedRefusalAtAuthorization(t *testing.T) {
	r := l96PassRun("eos")
	r.Cells = append(r.Cells,
		l96User("u-old-fail", "old", "up", "refused"),
		l96User("u-old-error", "old", "error", "raised"),
		l96User("u-old-stopped", "old", "stopped", "command_refused"),
	)
	g := gradeL96(r)
	joined := strings.Join(g.Answers, "\n")
	if !strings.Contains(joined, "ERROR: falls through to the local secret on the OLD list") ||
		!strings.Contains(joined, "unreachable: refused at authorization") {
		t.Fatalf("answers %v should name each outcome in words", g.Answers)
	}
}

func TestGradeL96ListsRegressions(t *testing.T) {
	r := l96PassRun("eos")
	r.Cells = append(r.Cells,
		l96BG("s-old-stopped", "old", "stopped", "ssh"),
		l96BG("c-old-stopped", "old", "stopped", "console"),
		l96User("u-old-fail", "old", "up", "refused"),
		l96User("u-old-error", "old", "error", "raised"),
		l96User("u-old-stopped", "old", "stopped", "raised"),
	)
	g := gradeL96(r)
	if len(g.Regressions) != 0 {
		t.Fatalf("OLD and NEW both privileged: regressions %v", g.Regressions)
	}
	l96Replace(&r, l96NotPriv(l96BG("c-new-stopped", "new", "stopped", "console")))
	g = gradeL96(r)
	if len(g.Regressions) != 1 || !strings.Contains(g.Regressions[0], "stopped") || !strings.Contains(g.Regressions[0], "console") {
		t.Fatalf("regressions %v, want one naming stopped and console", g.Regressions)
	}
	// Answers: FAIL is final, ERROR and unreachable fall through.
	if len(g.Answers) != 3 {
		t.Fatalf("answers %v, want one each for FAIL, ERROR and unreachable", g.Answers)
	}
	joined := strings.Join(g.Answers, "\n")
	for _, want := range []string{"FAIL", "ERROR", "unreachable"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("answers %q lack %s", joined, want)
		}
	}
	if !strings.Contains(g.Answers[0], "final") {
		t.Fatalf("OLD refused S after a FAIL: %q should say it is final", g.Answers[0])
	}
	if !strings.Contains(g.Answers[1], "falls through") || !strings.Contains(g.Answers[2], "falls through") {
		t.Fatalf("answers %v: ERROR and unreachable should fall through", g.Answers)
	}
}

func TestL96LevelComesFromShowPrivilege(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"node#show privilege\nCurrent privilege level is 15\nnode#", 15},
		{"node>show privilege\r\nCurrent privilege level is 1\r\nnode>", 1},
		{"node#show privilege\nCurrent privilege level is 7\nnode#", 7},
		{"node#", -1}, // '#' alone says nothing: IOS XE shows it at any level above 1
		{"node#show privilege\n% Invalid input detected\nnode#", -1},
		{"node#show privilege\nCurrent privilege level is 99\nnode#", -1},
		{"node#show privilege\nCurrent privilege level is\nnode#", -1},
		{"", -1},
	}
	for _, tc := range cases {
		if got := l96Level(tc.in); got != tc.want {
			t.Fatalf("l96Level(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestL96LastPromptSkipsLogLines(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"user", "Last login: x\nnode>", ">"},
		{"priv", "node#", "#"},
		{"config", "node(config)#", "#"},
		{"trailing_blank", "node>\r\n\r\n", ">"},
		{"log_after", "node#\n*Dec 18 01:02:03.456: %SYS-5-CONFIG_I: Configured from console\n", "#"},
		{"percent_log_after", "node>\n%LINEPROTO-5-UPDOWN: Line protocol changed\n", ">"},
		{"password_prompt", "node>enable\nPassword:", ""},
		{"login_prompt", "Username:", ""},
		{"other_node", "other#", ""},
		{"output_last", "node#show clock\n01:02:03", ""},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		if got := l96LastPrompt("node", tc.in); got != tc.want {
			t.Fatalf("%s: l96LastPrompt = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestL96LineShownRefusesATrailingMethod(t *testing.T) {
	want := "aaa authentication enable default group port49"
	cases := []struct {
		show string
		ok   bool
	}{
		{"aaa authentication enable default group port49", true},
		{"node#show running-config | include aaa authentication enable\naaa authentication enable default group port49\nnode#", true},
		{"  aaa authentication enable default group port49  \r\n", true},
		{"aaa authentication enable default group port49 local", false},
		{"aaa authentication enable default group port49 enable", false},
		{"aaa authentication enable default group port49 none", false},
		{"aaa authentication enable default group port4", false},
		{"aaa authentication enable default group port490", false},
		{"! aaa authentication enable default group port49", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := l96LineShown(want, tc.show); got != tc.ok {
			t.Fatalf("l96LineShown(%q) = %v, want %v", tc.show, got, tc.ok)
		}
	}
	if l96LineShown("", "anything\n\n") {
		t.Fatal("an empty want matched")
	}
}

func TestL96EnableLinesMatchTheShippedFiles(t *testing.T) {
	files := map[string][]string{
		"arista_eos.cfg":      {"eos", "ceos436"},
		"arista_eos-tls.cfg":  {"eos", "ceos436"},
		"cisco_iosxe.cfg":     {"iosxe", "iosxe1718"},
		"cisco_iosxe-tls.cfg": {"iosxe", "iosxe1718"},
	}
	for name, platforms := range files {
		b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "device-aaa", name))
		if err != nil {
			t.Fatal(err)
		}
		// The default enable list only: a console list (`aaa authentication enable console local`) is its own line.
		var found []string
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "aaa authentication enable default") {
				found = append(found, strings.TrimSpace(line))
			}
		}
		if len(found) != 1 {
			t.Fatalf("%s: %d enable lines, want 1", name, len(found))
		}
		for _, p := range platforms {
			// The files now ship NEW; OLD is the harness's own measured contrast, no longer a shipped line.
			if got := l96EnableLine(p, "new"); got != found[0] {
				t.Fatalf("%s on %s: NEW is %q, the file has %q", name, p, got, found[0])
			}
			if old := l96EnableLine(p, "old"); !strings.HasPrefix(old, found[0]+" ") {
				t.Fatalf("%s on %s: OLD %q is not NEW plus a local method", name, p, old)
			}
		}
	}
}

// The console lines the references ship are the ones L96 measured: IOS XE's candidate B and EOS's EL, line for line
// (l96CandidateLines is what the harness pushed). Nothing else of a candidate ships, and no file carries an enable
// secret. Lists are defined before the console line uses them, and EOS says to set the secret before its console
// lines, so a paste stopped partway does not leave a half-set console.
// l96Page is a page of the documentation.
func l96Page(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestL96ConsoleLinesMatchTheShippedFiles(t *testing.T) {
	read := func(name string) (body string, top []string, block []string) {
		b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "device-aaa", name))
		if err != nil {
			t.Fatal(err)
		}
		inLine := false
		lines := strings.Split(string(b), "\n")
		if strings.HasPrefix(name, "cisco_iosxe") {
			// The console's own lists are on the setup page (decision 74): the file is read as an operator who adds them has it.
			if slices.Contains(lines, l98XEConsoleLists[0]) {
				t.Errorf("%s: the console's own lists ship active", name)
			}
			var err error
			if lines, err = l98WithConsoleLists(lines); err != nil {
				t.Fatal(err)
			}
		}
		for _, ln := range lines {
			t := strings.TrimRight(ln, " \t")
			switch {
			case t == "" || strings.HasPrefix(t, "!"):
			case strings.HasPrefix(t, " "):
				if inLine {
					block = append(block, t)
				}
			default:
				inLine = t == "line con 0"
				top = append(top, t)
			}
		}
		return string(b), top, block
	}
	for _, name := range []string{"cisco_iosxe.cfg", "cisco_iosxe-tls.cfg"} {
		_, top, block := read(name)
		set, _ := l96CandidateLines("B")
		inBlock := false
		for _, l := range set {
			switch {
			case l == "line con 0":
				inBlock = true
			case l == "exit":
				inBlock = false
			case inBlock:
				if !slices.Contains(block, l) {
					t.Errorf("%s: the `line con 0` block lacks %q (measured as candidate B)", name, l)
				}
			default:
				if !slices.Contains(top, l) {
					t.Errorf("%s: lacks %q (measured as candidate B)", name, l)
				}
			}
		}
		// A list is defined before the line that uses it.
		for _, l := range []string{"aaa authorization exec CONSOLE local", "aaa authorization commands 15 CONSOLE local"} {
			if slices.Index(top, l) < 0 || slices.Index(top, l) > slices.Index(top, "line con 0") {
				t.Errorf("%s: %q must come before `line con 0`", name, l)
			}
		}
	}
	for _, name := range []string{"arista_eos.cfg", "arista_eos-tls.cfg"} {
		_, top, _ := read(name)
		set, _ := l96CandidateLines("EL")
		// L97: with no enable password EL gives full access, so the files don't have the lines. The setup page has them, exactly as
		// L96 pushed them, after the instruction to set the password.
		for _, l := range set {
			if slices.Contains(top, l) {
				t.Errorf("%s: %q ships active (L97: it opens the console without a password)", name, l)
			}
		}
		page := l96Page(t, "docs/site/install/device/arista-eos.md")
		if got, err := l98PageBlock(page, " {#console-lines}"); err != nil || !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(set))) {
			t.Errorf("the setup page's console lines are %q (%v), want %q (measured as candidate EL)", got, err, set)
		}
		if i := strings.Index(page, "Set the switch's own enable password first"); i < strings.Index(page, " {#console-lines}") || i > strings.Index(page, set[0]) {
			t.Error("the instruction to set the enable password must come right before the console lines")
		}
		for _, l := range top {
			if strings.HasPrefix(l, "enable ") || strings.Contains(l, "serial-console") {
				t.Errorf("%s: %q does not belong in a reference (a secret, or a candidate EL does not use)", name, l)
			}
		}
	}
}

// The IOS XE console block is pasted in the order L97 measured (a device with neither login line, and one with them): the
// login list, the exec and command lists, the whole `line con 0` block with its login line first, and `aaa authorization
// console` last of the block. L98 measured the block ahead of the default lists, and the enable line after those. In L96's order, with `aaa authorization console` first, a
// console login was refused while port49d was up. The page says the router prints a warning four times inside the
// block and to keep pasting.
func TestIOSXEConsoleBlockShipsInTheMeasuredOrder(t *testing.T) {
	for _, name := range []string{"cisco_iosxe.cfg", "cisco_iosxe-tls.cfg"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "device-aaa", name))
		if err != nil {
			t.Fatal(err)
		}
		body := string(b)
		var cmds []string
		// With the console's own lists turned on: the setup page has them, in this order, to put ahead of `aaa authorization console`.
		on, err := l98WithConsoleLists(strings.Split(body, "\n"))
		if err != nil {
			t.Fatal(err)
		}
		for _, ln := range on {
			if t := strings.TrimRight(ln, " \t"); t != "" && !strings.HasPrefix(t, "!") {
				cmds = append(cmds, t)
			}
		}
		idx := func(l string) int { return slices.Index(cmds, l) }
		want := []string{"aaa authentication login CONSOLE local", "aaa authorization exec CONSOLE local",
			"aaa authorization commands 1 CONSOLE local", "aaa authorization commands 7 CONSOLE local",
			"aaa authorization commands 15 CONSOLE local", "line con 0", " login authentication CONSOLE",
			" authorization exec CONSOLE", " authorization commands 1 CONSOLE", " authorization commands 7 CONSOLE",
			" authorization commands 15 CONSOLE", "exit", "aaa authorization console"}
		for i, l := range want {
			if idx(l) < 0 || (i > 0 && idx(l) <= idx(want[i-1])) {
				t.Errorf("%s: %q is missing or out of order (want %q)", name, l, want)
				break
			}
		}
		// Then the default login list and the enable line, and the level-15 commands line last of all (L98).
		login, enable := idx("aaa authentication login default group port49 local"), idx(l96EnableLine("iosxe", "new"))
		if idx("aaa authorization console") > login || login > enable || cmds[len(cmds)-1] != "aaa authorization commands 15 default group port49 local" {
			t.Errorf("%s: the console block, the login list, the enable line and the level-15 commands line are out of order", name)
		}
	}
	flat := l96Page(t, "docs/site/agents/platforms/cisco-ios-xe.md")
	for _, w := range []string{"is useless", "four times", "To turn them on", "To turn them off again",
		// Turning them off keeps the global line: the console then follows the default lists, as the file ships.
		"Keep `aaa authorization console`"} {
		if !strings.Contains(flat, w) {
			t.Errorf("the page lacks %q", w)
		}
	}
	// Off again: the line's own lists first, its login line last of them, then the lists.
	if h, i, j := strings.Index(flat, "no authorization commands 15 CONSOLE"), strings.Index(flat, "no login authentication CONSOLE"),
		strings.Index(flat, "no aaa authentication login CONSOLE local"); h < 0 || i < h || j < i {
		t.Error("turning the lists off must take the line's lists off, then its login line, then the lists")
	}
	setup := l96Page(t, "docs/site/install/device/cisco-ios-xe.md")
	if i := strings.Index(setup, "Set the enable secret first"); i < strings.Index(setup, " {#console-lines}") || i > strings.Index(setup, "aaa authentication login CONSOLE local") {
		t.Error("the instruction to set the enable secret must come right before the console lines")
	}
}

func TestL96EnableLineForms(t *testing.T) {
	for _, p := range []string{"eos", "ceos436", "iosxe", "iosxe1718"} {
		if l96EnableLine(p, "new+A") != l96EnableLine(p, "new") || l96EnableLine(p, "new+B") != l96EnableLine(p, "new") {
			t.Fatalf("%s: a candidate changes the console, not the enable line", p)
		}
		if l96EnableLine(p, "local") != "aaa authentication enable default local" &&
			l96EnableLine(p, "local") != "aaa authentication enable default enable" {
			t.Fatalf("%s: local form %q", p, l96EnableLine(p, "local"))
		}
		if l96EnableLine(p, "bogus") != "" {
			t.Fatalf("%s: unknown lines gave a line", p)
		}
	}
	if l96EnableLine("nxos", "old") != "" {
		t.Fatal("unknown platform gave a line")
	}
}

func TestL96CandidateLines(t *testing.T) {
	setA, undoA := l96CandidateLines("A")
	if len(setA) == 0 || len(undoA) == 0 {
		t.Fatal("candidate A is empty")
	}
	if !slices.Contains(setA, "line con 0") || !strings.Contains(strings.Join(setA, "\n"), "privilege level 15") {
		t.Fatalf("A set %v", setA)
	}
	setB, undoB := l96CandidateLines("B")
	for _, want := range []string{
		"aaa authorization console",
		"aaa authorization exec CONSOLE local",
		"aaa authorization commands 1 CONSOLE local",
		"aaa authorization commands 7 CONSOLE local",
		"aaa authorization commands 15 CONSOLE local",
		"line con 0",
	} {
		if !slices.Contains(setB, want) {
			t.Fatalf("B set lacks %q: %v", want, setB)
		}
	}
	// Every undo line negates a set line, so the device ends as it began.
	for _, u := range append(slices.Clone(undoA), undoB...) {
		if u == "line con 0" || u == "exit" {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(u), "no ") {
			t.Fatalf("undo line %q does not start with no", u)
		}
	}
	if s, u := l96CandidateLines("C"); s != nil || u != nil {
		t.Fatal("unknown candidate returned lines")
	}
}
