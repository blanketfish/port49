package lab

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every cell name the grading or the answer looks up is one the harness plans, and every planned cell has a case in the
// harness that makes it, under that name. The names are read from the sources, so a rename in one place fails here.
func TestL98EveryCellNameIsOneTheHarnessMakes(t *testing.T) {
	var planned []string
	for _, sel := range []string{"iosxe", "iosxe1718", "eos"} {
		for _, id := range l98Cells(sel) {
			if !slices.Contains(planned, id) {
				planned = append(planned, id)
			}
		}
	}
	src, err := os.ReadFile("l98_cells.go")
	if err != nil {
		t.Fatal(err)
	}
	looked := map[string]bool{}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`byID\["([A-Za-z0-9]+)"\]`),
		regexp.MustCompile(`\b(?:pass|is)\("([A-Za-z0-9]+)"`),
		regexp.MustCompile(`\.ID (?:==|!=) "([A-Za-z0-9]+)"`),
		regexp.MustCompile(`ID: "([A-Za-z0-9]+)"`),
		regexp.MustCompile(`\bcell\("([A-Za-z0-9]+)"\)`),
	} {
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			looked[m[1]] = true
		}
	}
	if len(looked) < 8 {
		t.Fatalf("read only %d names from l98_cells.go: %v", len(looked), looked)
	}
	// A2b is the EOS back-out: a row of its own that A2 makes after it, with no place in l98Cells and no case in run().
	extra := []string{"A2b", "XB", "XBfile"} // rows made inside other cells or by the stop pass: no place in l98Cells, no case in run()
	for id := range looked {
		if !slices.Contains(planned, id) && id != "L98" && !slices.Contains(extra, id) {
			t.Errorf("the grading looks up cell %q, which no plan makes (plans: %v)", id, planned)
		}
	}
	harness, err := os.ReadFile("l98_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range planned {
		if !strings.Contains(string(harness), `case "`+id+`":`) {
			t.Errorf("the plan has cell %q and the harness's run() has no case for it", id)
		}
	}
	// The names the harness gives its cells.
	for _, m := range regexp.MustCompile(`v\.(?:base|skip|cell)\("([A-Za-z0-9]+)"`).FindAllStringSubmatch(string(harness), -1) {
		if !slices.Contains(planned, m[1]) && !slices.Contains(extra, m[1]) {
			t.Errorf("the harness makes cell %q, which no plan lists", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`id: +"([A-Za-z0-9]+)"`).FindAllStringSubmatch(string(harness), -1) {
		if !slices.Contains(planned, m[1]) {
			t.Errorf("the harness pastes cell %q, which no plan lists", m[1])
		}
	}
}

// The order of teardown: the lab is destroyed from its staged topology, and only then is the staged file removed.
func TestL98TearDownDestroysBeforeItRemoves(t *testing.T) {
	var order []string
	l98TearDown(func() bool { order = append(order, "down"); return true }, func() { order = append(order, "remove") })
	if !slices.Equal(order, []string{"down", "remove"}) {
		t.Errorf("%v", order)
	}
	// A destroy that failed keeps the files: the topology is what a later destroy by hand needs.
	order = nil
	l98TearDown(func() bool { order = append(order, "down"); return false }, func() { order = append(order, "remove") })
	if !slices.Equal(order, []string{"down"}) {
		t.Errorf("the files were removed after a failed destroy: %v", order)
	}
}

// The harness calls the two rules the functions above test: a source scan, since the harness code needs a device.
func TestL98HarnessCallsItsRules(t *testing.T) {
	src, err := os.ReadFile("l98_test.go")
	if err != nil {
		t.Fatal(err)
	}
	body := func(name string) string {
		s := string(src)
		i := strings.Index(s, "func (v *l98Env) "+name+"(")
		if i < 0 {
			t.Fatalf("no %s", name)
		}
		rest := s[i:]
		if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
			rest = rest[:j+1]
		}
		return rest
	}
	if b := body("clearConsoleLine"); !strings.Contains(b, "l98AtExecPrompt(") || strings.Count(b, "l98AtExecPrompt(") < 2 {
		t.Error("clearConsoleLine no longer checks for the exec prompt before and after `end`")
	}
	if b := body("accessChecks"); !strings.Contains(b, "l98PortUserFor(v.portLogins)") || strings.Contains(b, `"alice01"`) || !strings.Contains(b, "v.portLogins++") {
		t.Error("accessChecks no longer takes a new port49 user for each login")
	}
	// A denied command can print only port49's message, so these read port49's record, not the router's words alone.
	for _, name := range []string{"paste", "lockout", "cellA1"} {
		if b := body(name); !strings.Contains(b, "l98WithRecords(") {
			t.Errorf("%s reads a refusal from the router's words alone", name)
		}
	}
	for _, name := range []string{"cellB1", "cellA2"} {
		if b := body(name); !strings.Contains(b, "time.Sleep(l98RouterOwnWait)") {
			t.Errorf("%s no longer waits for the router's own 30 to 39 s after the restart", name)
		}
	}
	if b := body("cellA1"); strings.Contains(b, "for a while") || !strings.Contains(b, "limits.malformed_backoff_max") {
		t.Error("A1's strike fact gives no number")
	}
	if b := body("emptyStart"); !strings.Contains(b, `v.halt("console_not_held"`) || !strings.Contains(b, `v.cell("C") == nil`) {
		t.Error("emptyStart no longer stops the run in cell C when the IOS XE console cannot be held")
	}
	if !strings.Contains(string(src), "the console line has `login local` and `exec-timeout 0 0`") {
		t.Error("the IOS XE note no longer says what the console line had before the paste")
	}
	if b := body("accessChecks"); !strings.Contains(b, `"in_user_mode"`) || !strings.Contains(b, `c.send("terminal length 0")`) ||
		strings.Contains(b, "enableAt(") {
		t.Error("accessChecks must stop at the user prompt, turn the pager off, and keep the bytes when no prompt comes back")
	}
	// The mark for the command's record comes after the commands typed before it, or their permits would count for it.
	if b := body("accessChecks"); !(strings.Index(b, `"terminal length 0"`) < strings.Index(b, "off = v.l.mark()") &&
		strings.Index(b, "off = v.l.mark()") < strings.Index(b, `c.send("show running-config | include hostname")`)) {
		t.Error("accessChecks takes the mark for the port49 user's command before `terminal length 0` and `show privilege`")
	}
	// The first command gets its own check, the log settles before the mark, and the note takes the bytes, not `said`.
	if b := body("accessChecks"); !strings.Contains(b, "time.Sleep(l98Settle) // their records are in the log before the mark is taken") ||
		!strings.Contains(b, "words := c.transcript()[from:]") || !strings.Contains(b, "the port49 user's `terminal length 0`") {
		t.Error("accessChecks must check `terminal length 0`, let the log settle before the mark, and keep the bytes")
	}
	if b := body("accessChecks"); !strings.Contains(b, `"authorize_session permit"`) || !strings.Contains(b, `"in_user_mode_unproved"`) {
		t.Error("accessChecks blames the file for an arrival at the user prompt without port49's session permit")
	}
	if b := body("waitPrompt"); !strings.Contains(b, "l98PromptOf(") {
		t.Error("waitPrompt no longer takes terminal codes off before it looks for a prompt")
	}
	if b := body("cellDstop"); !strings.Contains(b, "l98ConsoleStepProof(") || !strings.Contains(b, "l98StepFact(") || strings.Contains(b, "ShareProof") || !strings.Contains(b, "l98StepFact(step, consRecs, listening)") || !strings.Contains(b, "l98StepFact(step, sshRecs, listening)") {
		t.Error("Dstop no longer grades a console step by its own records (one narrow ERROR rule) or no longer writes each step as a fact")
	}
	if b := body("cellDstop"); !strings.Contains(b, "l98SSHResult(sshKind, st.need, step.Proved)") {
		t.Error("Dstop no longer reads a missing prompt from port49's own record")
	}
	if b := body("dAfter"); !strings.Contains(b, "case deny:") {
		t.Error("dAfter no longer lets port49's denial decide the last command")
	}
	if b := body("resetConsole"); !strings.Contains(b, "l98ConsoleWasReset(") {
		t.Error("resetConsole no longer proves the reset from the console's text")
	}
}

// Run 1: the console was silent in every IOS XE cell. The launcher holds the serial console until it reads
// CVAC-4-CONFIG_DONE there, so console logging must stay on until the router has started.
func TestL98StartupFileLeavesConsoleLoggingOn(t *testing.T) {
	raw, err := os.ReadFile("configs/l98-iosxe-startup.cfg")
	if err != nil {
		t.Fatal(err)
	}
	for _, ln := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(ln) == "no logging console" {
			t.Error("the IOS XE startup file turns console logging off before the launcher has finished with the console")
		}
	}
	src, err := os.ReadFile("l98_test.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "func (v *l98Env) fresh(")
	j := strings.Index(s[i:], "\nfunc ")
	if !strings.Contains(s[i:i+j], "v.quietConsole()") {
		t.Error("fresh no longer pushes `no logging console` after the deploy")
	}
	if !l98StartupComplete("x\nStartup complete in: 0:01:21\n") || l98StartupComplete("booting") {
		t.Error("l98StartupComplete does not read the launcher's line")
	}
}

func TestL98MaskHashesHidesACryptHashInALauncherLine(t *testing.T) {
	// A hash made now, with a salt of its own: no hash is committed, not even a made-up one.
	hash := "$" + "6" + "$" + l98Fresh(t) + l98Fresh(t)[:4] + "$" + l98Fresh(t) + l98Fresh(t)
	line := "2026-12-18 launch: typing: enable password sha512 " + hash + " done"
	got := l98MaskHashes(line)
	if strings.Contains(got, hash) || !strings.Contains(got, "enable password sha512 <hash> done") {
		t.Errorf("%q", got)
	}
	if l98MaskHashes("hostname leaf1") != "hostname leaf1" {
		t.Error("a line with no hash changed")
	}
}

func TestL98CommentFactSaysOnlyWhatTheCountsShow(t *testing.T) {
	if l98CommentFact(0, 5, 0, true) != "" {
		t.Error("IOS XE's file ends on its last command: no sentence")
	}
	if f := l98CommentFact(47, 1, 0, true); !strings.Contains(f, "did NOT ask") || strings.Contains(f, "ASKED") {
		t.Errorf("one record may be the line that turns authorization on: %s", f)
	}
	if f := l98CommentFact(47, 0, 0, true); !strings.Contains(f, "did NOT ask") {
		t.Errorf("%s", f)
	}
	if f := l98CommentFact(47, 48, 3, true); !strings.Contains(f, "ASKED") || !strings.Contains(f, "47 comment lines") || !strings.Contains(f, "3 of them not permitted") {
		t.Errorf("%s", f)
	}
	// A paste that stopped early or was refused measured nothing about comments: no conclusion either way.
	for _, asked := range []int{0, 1} {
		f := l98CommentFact(47, asked, 0, false)
		if !strings.Contains(f, "NOT MEASURED") || strings.Contains(f, "did NOT ask") || strings.Contains(f, "ASKED") {
			t.Errorf("an unfinished paste, %d asked: %s", asked, f)
		}
	}
	// More than one record is proof by itself: all 47 comments asked about and refused (the paste is break-glass's, so a
	// refused comment is what F is there to find) is ASKED, though the paste did not finish cleanly.
	for _, tc := range [][2]int{{48, 47}, {48, 0}, {2, 1}} {
		f := l98CommentFact(47, tc[0], tc[1], false)
		if !strings.Contains(f, "ASKED") || strings.Contains(f, "NOT MEASURED") || strings.Contains(f, "did NOT ask") {
			t.Errorf("%d asked, %d refused, unfinished: %s", tc[0], tc[1], f)
		}
	}
}

func TestL98PasteFinishedNeedsThePromptAndNoRefusal(t *testing.T) {
	for _, tc := range []struct {
		verdict string
		refused int
		want    bool
	}{{"accepted", 0, true}, {"no_answer", 0, false}, {"refused", 0, false}, {"accepted", 1, false}} {
		if got := l98PasteFinished(tc.verdict, tc.refused); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}
