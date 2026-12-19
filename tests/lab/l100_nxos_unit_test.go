//go:build lab

package lab

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// scriptedConn is a device that answers each line the cell types with what answer returns (its words and then its prompt, or a
// question with no prompt after it). It echoes the line first, as a device does.
func scriptedConn(answer func(line string) string) (*cliConn, *[]string, *sync.Mutex) {
	out := &syncBuf{}
	pr, pw := io.Pipe()
	var mu sync.Mutex
	var seen []string
	go func() {
		br := bufio.NewReader(pr)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			mu.Lock()
			seen = append(seen, line)
			mu.Unlock()
			_, _ = out.Write([]byte(line + "\r\n" + answer(line)))
		}
	}()
	return &cliConn{out: out, in: pw, close: func() { _ = pw.Close() }}, &seen, &mu
}

// nxosEnv is the L98 environment with the NX-OS hooks of l100_dialect.go, and no device behind it.
func nxosEnv() *l98Env {
	v := &l98Env{l88Env: &l88Env{n: newL88Note(platform{name: "cisco_nxos"}, "tcp"), l: &lab{}}, node: "nx1"}
	v.promptOf = l100NXPromptOf
	v.classify = l100Classify("nxos")
	v.answerAsked = v.l100NXAnswerNo
	return v
}

// A yes/no question leaves no prompt, so a wait that ends only at a prompt waits for ever: for NX-OS it also ends at the question,
// and the question is in the words it returns (that is what grades the line as asked).
func TestWaitPromptEndsOnAQuestionForNXOS(t *testing.T) {
	out := &syncBuf{}
	_, _ = out.Write([]byte("aaa authorization config-commands default group port49 local\r\nThis changes how every command is checked. Do you want to continue? (yes/no) [n] "))
	c := &cliConn{out: out}
	v := nxosEnv()
	said, prompt, ok := v.waitPrompt(c, 0, time.Second)
	if !ok || !strings.Contains(prompt, "(yes/no)") || !strings.Contains(said, "Do you want to continue?") {
		t.Fatalf("the question did not end the wait: %q %q %v", said, prompt, ok)
	}
	if got := v.classifyLine(said); got != "asked" {
		t.Errorf("graded %q", got)
	}
	v.promptOf = nil
	if _, _, ok := v.waitPrompt(c, 0, 300*time.Millisecond); ok {
		t.Fatal("L98's matcher read a question as a prompt: the hook is not needed")
	}
}

// Through paste: the line that is asked is graded asked, the harness answers no once, the next line is typed at the prompt, and
// nothing is typed as an answer by chance.
func TestPasteGradesAQuestionAsAskedAndAnswersNo(t *testing.T) {
	c, seen, mu := scriptedConn(func(line string) string {
		switch line {
		case "aaa authorization config-commands default group port49 local":
			return "Do you want to continue? (yes/no) [n] "
		case "no":
			return "\r\nnx1(config)#"
		case "aaa bogus":
			return "% Invalid command at '^' marker.\r\nnx1(config)#"
		}
		return "nx1(config)#"
	})
	defer c.Close()
	v := nxosEnv()
	o := &l98Obs{Port49d: "stopped"}
	v.paste(c, []string{"aaa accounting default group port49", "aaa authorization config-commands default group port49 local", "aaa bogus", "feature nxapi"}, o)
	var got []string
	for _, l := range o.Lines {
		got = append(got, l.Verdict)
	}
	if want := "accepted asked refused accepted"; strings.Join(got, " ") != want {
		t.Fatalf("verdicts %v, want %s", got, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := strings.Count(strings.Join(*seen, "|"), "|no|") + btoi((*seen)[len(*seen)-1] == "no"); n != 1 {
		t.Errorf("the harness typed no %d times, want once: %v", n, *seen)
	}
	if !strings.Contains(o.Lines[1].Said, "answered no") {
		t.Errorf("the note does not say the harness answered no: %q", o.Lines[1].Said)
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// The file's order D: the accounting line comes before config-commands, nothing else moves, comments stay where they are.
func TestL100NXOSOrderDMovesOnlyTheAccountingLine(t *testing.T) {
	in := []string{"feature tacacs+", "aaa authentication login default group port49 local", "aaa authorization commands default group port49 local", "! about config-commands", "aaa authorization config-commands default group port49 local", "aaa accounting default group port49", "! the end"}
	got, err := l100NXOrderD(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"feature tacacs+", "aaa authentication login default group port49 local", "aaa authorization commands default group port49 local", "! about config-commands", "aaa accounting default group port49", "aaa authorization config-commands default group port49 local", "! the end"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("order D: %v", got)
	}
	if again, _ := l100NXOrderD(got); strings.Join(again, "|") != strings.Join(want, "|") {
		t.Errorf("order D of order D changed it: %v", again)
	}
	if _, err := l100NXOrderD([]string{"feature tacacs+"}); err == nil {
		t.Error("a file with neither line was reordered")
	}
}

// The stops are the numbers of lines typed after the login list, after `commands` and after `config-commands`, in order D.
func TestL100NXOSStopsFollowOrderD(t *testing.T) {
	v, _ := fakeNXEnv(t)
	d, err := l100NXOrderD(v.lines)
	if err != nil {
		t.Fatal(err)
	}
	stops, err := l100NXStops(d)
	if err != nil {
		t.Fatal(err)
	}
	if !(stops["login"] < stops["commands"] && stops["commands"] < stops["config"] && stops["config"] == len(d)) {
		t.Errorf("stops %v of %d lines", stops, len(d))
	}
	if !strings.HasPrefix(d[stops["login"]-1], "aaa authentication login") || !strings.HasPrefix(d[stops["config"]-1], "aaa authorization config-commands") {
		t.Errorf("the stops do not end at their lines: %q %q", d[stops["login"]-1], d[stops["config"]-1])
	}
}

func TestL100NXCellCOnAFakeNX(t *testing.T) {
	v, r := fakeNXEnv(t)
	v.nxC()
	o := v.cell100("C")
	if o == nil || o.Missing != "" {
		t.Fatalf("cell C did not run: %+v", o)
	}
	got := strings.Join(o.Facts, "; ")
	for _, want := range []string{"0 refused", "the config read back: all", "the save was answered: accepted"} {
		if !strings.Contains(got, want) {
			t.Errorf("the facts lack %q: %s", want, got)
		}
	}
	if len(r.startup) == 0 {
		t.Error("nothing was saved")
	}
}

// B on a switch that asks a question at config-commands: that line is asked and answered no, so it is not in the config, and the
// lines after it are typed (and refused by port49 from then on, the pasting session being break-glass).
func TestL100NXCellBWithAQuestionOnAFakeNX(t *testing.T) {
	v, r := fakeNXEnv(t)
	r.ask = "aaa authorization config-commands"
	v.nxB()
	o := v.cell100("B")
	if o == nil || o.Missing != "" {
		t.Fatalf("cell B did not run: %+v", o)
	}
	var asked, said bool
	for _, l := range o.Lines {
		if l.Verdict == "asked" {
			asked = true
			said = strings.Contains(l.Said, "answered no")
		}
	}
	if !asked || !said {
		t.Errorf("no asked line, or the answer was not noted: %+v", o.Lines)
	}
	if r.has("aaa authorization config-commands") {
		t.Error("a line that was answered no was applied")
	}
	if got := strings.Join(o.Facts, "; "); !strings.Contains(got, "1 asked a question (answered no)") {
		t.Errorf("the facts do not count the question: %s", got)
	}
}

// B: with config-commands in, the accounting line after it is refused for break-glass (port49 answers), as the plan expects. B pastes
// the order the file shipped until 2026-12-19 (l100OldNXOrder), whatever the file in the tree has: the one the lab measured losing the line.
func TestL100NXCellBShowsTheRefusedLineOnAFakeNX(t *testing.T) {
	v, _ := fakeNXEnv(t)
	v.nxB()
	o := v.cell100("B")
	if o == nil || o.Missing != "" {
		t.Fatalf("cell B did not run: %+v", o)
	}
	r, _, _ := o.notAccepted()
	if r != 1 {
		t.Errorf("%d refused, want the accounting line only: %+v", r, o.Lines)
	}
	last := o.Lines[len(o.Lines)-1]
	if last.Verdict != "refused" || !strings.HasPrefix(last.Text, "aaa accounting") {
		t.Errorf("the last line: %+v", last)
	}
	if !strings.Contains(strings.Join(o.Facts, "; "), "the config read back by a port49 user") {
		t.Errorf("break-glass was refused after the paste; a port49 user should have read: %v", o.Facts)
	}
}

func TestL100NXCellAOnAFakeNX(t *testing.T) {
	v, _ := fakeNXEnv(t)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	v.nxA()
	o := v.cell100("A")
	if o == nil || o.Missing != "" {
		t.Fatalf("cell A did not run: %+v", o)
	}
	got := strings.Join(o.Facts, "; ")
	for _, want := range []string{"0 refused", "the save before the router was added was answered: accepted", "a probe in the pasting session: refused_with_record", "a port49 user's save was answered: accepted", "break-glass's try at saving in the pasting session was answered: refused (port49 recorded a denial)"} {
		if !strings.Contains(got, want) {
			t.Errorf("the facts lack %q: %s", want, got)
		}
	}
}

func TestL100NXCellsB0AndB1OnAFakeNX(t *testing.T) {
	for _, id := range []string{"B0", "B1"} {
		t.Run(id, func(t *testing.T) {
			v, r := fakeNXEnv(t)
			if id == "B0" {
				v.nxB0()
			} else {
				v.nxB1()
			}
			o := v.cell100(id)
			if o == nil || o.Missing != "" {
				t.Fatalf("the cell did not run: %+v", o)
			}
			if got := strings.Join(o.Facts, "; "); !strings.Contains(got, "second paste of") || !strings.Contains(got, "save was answered: accepted") {
				t.Errorf("the second paste and the save are not in the facts: %s", got)
			}
			if !r.has("aaa accounting default group port49") {
				t.Error("the whole file was not on the switch after the second paste")
			}
			if len(r.startup) == 0 {
				t.Error("nothing was saved")
			}
		})
	}
}

// D on 10.6: order D is accepted whole, a port49 user saves, the switch reloads, and the lines are still there with port49d
// stopped, and a port49 user logs in after it.
func TestL100NXCellDReloadsAndFindsTheLinesOnAFakeNX(t *testing.T) {
	v, r := fakeNXEnv(t)
	d, err := l100NXOrderD(v.lines)
	if err != nil {
		t.Fatal(err)
	}
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	v.nxD(d)
	o := v.cell100("D")
	if o == nil || o.Missing != "" {
		t.Fatalf("cell D did not run: %+v", o)
	}
	got := strings.Join(o.Facts, "; ")
	for _, want := range []string{"0 refused", "a port49 user's save was answered: accepted", "with port49d stopped, break-glass read the config: all", "a port49 user logged in after the reload"} {
		if !strings.Contains(got, want) {
			t.Errorf("the facts lack %q: %s", want, got)
		}
	}
	if !r.has("aaa authorization config-commands") {
		t.Error("the lines did not survive the reload")
	}
}

// If the port49 user's save was not saved, there is no reload and the claim is saved, not survives a reload.
func TestL100NXCellDDoesNotReloadWhatWasNotSaved(t *testing.T) {
	v, r := fakeNXEnv(t)
	d, _ := l100NXOrderD(v.lines)
	r.saveFails = true
	v.nxD(d)
	o := v.cell100("D")
	if o == nil {
		t.Fatal("no cell D")
	}
	if strings.Contains(strings.Join(o.Facts, "; "), "after the reload") {
		t.Errorf("the switch was reloaded: %v", o.Facts)
	}
}

func TestL100NXCellsFAndStopsOnAFakeNX(t *testing.T) {
	v, _ := fakeNXEnv(t)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	d, _ := l100NXOrderD(v.lines)
	dRaw, _ := l100NXOrderD(v.dRaw)
	stops, _ := l100NXStops(d)
	v.nxF(dRaw)
	f := v.cell100("F")
	if f == nil || f.Missing != "" || len(f.Lines) != 1 || f.Lines[0].Verdict != "accepted" {
		t.Fatalf("cell F: %+v", f)
	}
	v.nxStop("Stop-login", d, stops["login"])
	s := v.cell100("Stop-login")
	if s == nil || s.Missing != "" {
		t.Fatalf("the stop did not run: %+v", s)
	}
	got := strings.Join(s.Facts, "; ")
	for _, want := range []string{"port49d up: a new break-glass SSH login: no session (port49 recorded", "port49d stopped: a new break-glass SSH login: a session"} {
		if !strings.Contains(got, want) {
			t.Errorf("the facts lack %q: %s", want, got)
		}
	}
}

func TestL100WholeNXRunOnAFakeNX(t *testing.T) {
	v, _ := fakeNXEnv(t)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	v.run()
	out, err := v.n.render()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"S", "C", "A", "B", "B0", "B1", "D", "F", "Stop-login", "Stop-commands", "Stop-config-commands"} {
		if !strings.Contains(out, "| "+id+" | ") {
			t.Errorf("the note has no row for cell %s", id)
		}
	}
	if strings.Contains(out, "labsecret") {
		t.Error("the lab key is in the note")
	}
}

// The shipped file has the accounting line before config-commands, so pasting it as it ships loses no line.
func TestL100NXShippedFileHasAccountingBeforeConfigCommands(t *testing.T) {
	v, _ := fakeNXEnv(t)
	acc, cfg := -1, -1
	for i, ln := range v.lines {
		switch {
		case strings.HasPrefix(ln, "aaa accounting "):
			acc = i
		case strings.HasPrefix(ln, "aaa authorization config-commands "):
			cfg = i
		}
	}
	if acc < 0 || cfg < 0 || acc > cfg {
		t.Fatalf("accounting at %d, config-commands at %d", acc, cfg)
	}
	v.fileOrder = true // a switch that accepts every line: paste the file as it stands, not the old order B pastes
	v.nxB()
	if o := v.cell100("B"); o == nil || o.Missing != "" {
		t.Fatalf("%+v", o)
	} else if r, a, n := o.notAccepted(); r+a+n != 0 {
		t.Errorf("a line was not accepted: %+v", o.Lines)
	}
}

// A save that the switch never answers is not "accepted": C does not pass and the run halts (rev-l96 points 3 and 5).
func TestL100NXCellCDoesNotPassWhenTheSaveIsNeverAnswered(t *testing.T) {
	v, r := fakeNXEnv(t)
	r.saveSilent = true
	v.nxC()
	o := v.cell100("C")
	if o == nil || o.OK {
		t.Fatalf("C passed with a save that never answered: %+v", o)
	}
	if got := strings.Join(o.Facts, "; "); !strings.Contains(got, "the save was answered: no_answer") {
		t.Errorf("the facts do not say the save had no answer: %s", got)
	}
}

// The reload counts only when the switch shows it started again. A reload that leaves the uptime running proves nothing.
func TestL100NXReloadIsNotProvedByAnOpenSwitch(t *testing.T) {
	v, r := fakeNXEnv(t)
	r.noRestart = true
	d, _ := l100NXOrderD(v.lines)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	v.nxD(d)
	o := v.cell100("D")
	if o == nil {
		t.Fatal("no cell D")
	}
	got := strings.Join(o.Facts, "; ")
	if !strings.Contains(got, "cannot be shown to have restarted") || !strings.Contains(got, "the claim stays \"saved\"") {
		t.Errorf("an unproved reload was claimed: %s", got)
	}
	if strings.Contains(got, "break-glass read the config") {
		t.Errorf("the config after an unproved reload was reported as after the reload: %s", got)
	}
}

// A proved reload names the uptime and says SSH authentication stopped answering.
func TestL100NXReloadIsProvedByTheUptimeAndTheGap(t *testing.T) {
	v, _ := fakeNXEnv(t)
	d, _ := l100NXOrderD(v.lines)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	v.nxD(d)
	o := v.cell100("D")
	got := strings.Join(o.Facts, "; ")
	for _, want := range []string{"uptime 1s", "SSH authentication stopped answering", "order D: all 4 conditions held"} {
		if !strings.Contains(got, want) {
			t.Errorf("the facts lack %q: %s", want, got)
		}
	}
	if !o.OK {
		t.Error("D held every condition but is not OK")
	}
}

// D says which condition did not hold.
func TestL100NXCellDSaysWhichConditionFailed(t *testing.T) {
	v, r := fakeNXEnv(t)
	r.saveFails = true
	d, _ := l100NXOrderD(v.lines)
	v.nxD(d)
	o := v.cell100("D")
	got := strings.Join(o.Facts, "; ")
	if !strings.Contains(got, "the conditions did not all hold; missing: a port49 user's save accepted") || o.OK {
		t.Errorf("D: ok=%v %s", o.OK, got)
	}
}

func TestL100NXUptimeIsRead(t *testing.T) {
	d, ok := l100Uptime("Kernel uptime is 0 day(s), 0 hour(s), 3 minute(s), 12 second(s)")
	if !ok || d != 3*time.Minute+12*time.Second {
		t.Errorf("%v %v", d, ok)
	}
	if _, ok := l100Uptime("no such line"); ok {
		t.Error("read an uptime out of nothing")
	}
}

// B0 and B1 on a B that had nothing refused say so and make no second paste.
func TestL100NXCellsB0AndB1SayNothingToRepair(t *testing.T) {
	for _, id := range []string{"B0", "B1"} {
		t.Run(id, func(t *testing.T) {
			v, _ := fakeNXEnv(t)
			v.lines, _ = l100NXOrderD(v.lines) // every line is accepted in this order
			v.fileOrder = true
			if id == "B0" {
				v.nxB0()
			} else {
				v.nxB1()
			}
			o := v.cell100(id)
			got := strings.Join(o.Facts, "; ")
			if !strings.Contains(got, "nothing to repair") || strings.Contains(got, "second paste of") {
				t.Errorf("%s", got)
			}
		})
	}
}

// The stops are measured with port49d answering ERROR as well.
func TestL100NXStopsAreMeasuredWithPort49dAnsweringERROR(t *testing.T) {
	v, _ := fakeNXEnv(t)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	d, _ := l100NXOrderD(v.lines)
	stops, _ := l100NXStops(d)
	v.nxStop("Stop-commands", d, stops["commands"])
	o := v.cell100("Stop-commands")
	got := strings.Join(o.Facts, "; ")
	if !strings.Contains(got, "port49d answering ERROR: a new break-glass SSH login: a session, with its own store_unavailable record; `show version` refused (port49 recorded a denial") || !strings.Contains(got, "port49d answering ERROR: break-glass on the console: console_unreachable") {
		t.Errorf("no ERROR survey: %s", got)
	}
	if o.Port49d != "answering ERROR" {
		t.Errorf("port49d state: %s", o.Port49d)
	}
}

// Which order F and the stops use: the shipped one if B took every line, order D if D passed, none if neither.
func TestL100NXChooseTheOrder(t *testing.T) {
	v, _ := fakeNXEnv(t)
	d, _ := l100NXOrderD(v.lines)
	dRaw, _ := l100NXOrderD(v.dRaw)
	v.cells = append(v.cells, l100Obs{ID: "B", Missing: "router_not_empty_at_start"})
	order, _, why := v.l100NXChoose(d, dRaw)
	if order == nil || v.cell100("D") == nil || v.cell100("D").Missing == "not_needed: B ran and had no line refused, asked or unanswered" {
		t.Errorf("a B that did not run was taken for a B with no refused line: %q %+v", why, v.cell100("D"))
	}
	v2, _ := fakeNXEnv(t)
	v2.cells = append(v2.cells, l100Obs{ID: "B", Lines: []l98Line{{Verdict: "accepted"}}})
	order, _, why = v2.l100NXChoose(d, dRaw)
	if order == nil || !strings.Contains(why, "order B pasted") {
		t.Errorf("B took every line: %q", why)
	}
	if c := v2.cell100("D"); c == nil || !strings.HasPrefix(c.Missing, "not_needed") {
		t.Errorf("D: %+v", c)
	}
	v3, r3 := fakeNXEnv(t)
	r3.refuseLine = "aaa authentication login"
	v3.cells = append(v3.cells, l100Obs{ID: "B", Lines: []l98Line{{Verdict: "refused"}}})
	if order, _, why := v3.l100NXChoose(d, dRaw); order != nil || !strings.Contains(why, "no order passed") {
		t.Errorf("a refused line in D left an order: %q", why)
	}
}

// A switch that is new shows a few minutes of uptime without having restarted: that is not a reload. The uptime before the reload
// is read and the one after must be smaller than it.
func TestL100NXReloadIsNotProvedByAnUptimeUnderThirtyMinutes(t *testing.T) {
	v, r := fakeNXEnv(t)
	r.noRestart = true
	r.startUp = "0 day(s), 0 hour(s), 14 minute(s), 0 second(s)"
	d, _ := l100NXOrderD(v.lines)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	v.nxD(d)
	got := strings.Join(v.cell100("D").Facts, "; ")
	if !strings.Contains(got, "cannot be shown to have restarted") || strings.Contains(got, "after the reload (uptime") {
		t.Errorf("a 14 minute uptime with no restart was taken for a reload: %s", got)
	}
}

// With no uptime to compare with, no reload is made.
func TestL100NXReloadIsNotMadeWithoutAnUptimeToCompare(t *testing.T) {
	v, r := fakeNXEnv(t)
	r.startUp = "unreadable"
	d, _ := l100NXOrderD(v.lines)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	v.nxD(d)
	got := strings.Join(v.cell100("D").Facts, "; ")
	if !strings.Contains(got, "could not be proved and was not made") || r.reloaded {
		t.Errorf("reloaded=%v %s", r.reloaded, got)
	}
}

// NX-OS's serial console is read by its own prompts (`nx1 login:`, `Password:`, `nx1#`), the login is proved, and a command typed
// there is recorded by port49 with rem_addr console when port49 is asked.
func TestL100NXConsoleStepOnAFakeNXConsole(t *testing.T) {
	v, r := fakeNXEnv(t)
	withFakeConsole(t, v, r)
	o := &l100Obs{Port49d: "stopped"}
	r.port49d = "stopped"
	if got := v.consoleStep(o, "console", false, l100Probe); got != "session" {
		t.Fatalf("the console result: %q (%+v)", got, o.Steps)
	}
	if st := v.stepNamed(o, "console: logout"); st == nil || !st.Answered {
		t.Errorf("no proved logout: %+v", st)
	}
	if v.conUnproved {
		t.Error("a proved logout left the console unproved")
	}
}

func TestL100NXConsoleKindsReadNXOSPrompts(t *testing.T) {
	v, _ := fakeNXEnv(t)
	for text, want := range map[string]string{"\r\nnx1 login: ": "username", "Password: ": "password", "\r\nnx1# ": "prompt", "\r\nnx1(config)# ": "config", "nx1(config-if)#": "config"} {
		if got := v.l100ConsoleKind(text); got != want {
			t.Errorf("%q read as %q, want %q", text, got, want)
		}
	}
}

// On NX-OS the login lands on ERROR and port49 refuses the commands: the cell types the probe, says what became of it, and never
// calls a session refused.
func TestL100NXSSHOnERRORTypesTheCommandAndNeverCallsASessionRefused(t *testing.T) {
	v, _ := fakeNXEnv(t)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	d, _ := l100NXOrderD(v.lines)
	stops, _ := l100NXStops(d)
	v.nxStop("Stop-commands", d, stops["commands"])
	got := strings.Join(v.cell100("Stop-commands").Facts, "; ")
	if strings.Contains(got, "answering ERROR: a new break-glass SSH login: a session") && strings.Contains(got, "the login itself was refused") {
		t.Errorf("a session was called refused: %s", got)
	}
	if !strings.Contains(got, "answering ERROR: a new break-glass SSH login: a session, with its own store_unavailable record; `show version` refused") {
		t.Errorf("the command's verdict is not in the fact: %s", got)
	}
}

// An NX-OS console that pages: `terminal length 0` is typed as its own step first, the logout is proved, the console's commands
// get their verdict in the fact, and the typed lines are kept.
func TestL100NXConsolePagesUntilTerminalLengthZeroIsTyped(t *testing.T) {
	v, r := fakeNXEnv(t)
	withFakeConsole(t, v, r)
	r.pager = true
	r.port49d = "stopped"
	o := &l100Obs{ID: "X", Port49d: "stopped", Inventory: "in", off: v.l.mark()}
	if got := v.consoleStep(o, "console", false, l100Probe); got != "session" {
		t.Fatalf("%q", got)
	}
	if v.stepNamed(o, "console: on the console") == nil {
		t.Error("terminal length 0 was not a step")
	}
	var shown, typed bool
	for _, st := range o.Steps {
		shown = shown || (st.Cmd == l100Probe && st.Answered && strings.Contains(st.Said, "Cisco Nexus") && !strings.Contains(st.Said, "More"))
		typed = typed || (strings.HasSuffix(st.Label, "typed on the console") && strings.Contains(st.Said, "terminal length 0"))
	}
	if !shown || v.conUnproved {
		t.Errorf("show version did not complete or the logout is unproved (unproved=%v): %+v", v.conUnproved, o.Steps)
	}
	if !typed {
		t.Error("the typed lines of the NX-OS console are not kept")
	}
}

func TestL100NXUptimeLineIsShownAsItsShape(t *testing.T) {
	if got := l100UptimeLine("hostname x\r\nKernel uptime is 3 day(s), 4 hour(s), 5 minute(s), 6 second(s)\r\nother text"); got != "Kernel uptime is N day(s), N hour(s), N minute(s), N second(s)" {
		t.Errorf("%q", got)
	}
	if got := l100UptimeLine("nothing here"); got != "" {
		t.Errorf("%q", got)
	}
}

// The uptime is read once, after the first boot, in the first cell of the run, whichever cell that is.
func TestL100NXReadsTheUptimeOnceBeforeTheFirstCell(t *testing.T) {
	v, _ := fakeNXEnv(t)
	c, o := v.begin("X", true, true)
	if c == nil {
		t.Fatalf("%+v", o)
	}
	c.Close()
	n := 0
	for _, st := range o.Steps {
		if strings.Contains(st.Label, "the uptime line, read once") {
			n++
		}
	}
	if n != 1 || !v.uptimeRead {
		t.Fatalf("read %d times, uptimeRead=%v", n, v.uptimeRead)
	}
	c2, o2 := v.begin("Y", true, true)
	if c2 != nil {
		c2.Close()
	}
	for _, st := range o2.Steps {
		if strings.Contains(st.Label, "read once") {
			t.Error("the uptime was read a second time")
		}
	}
}

// PORT49_L100_CELLS runs only the cells named.
func TestL100NXCellsFilterRunsOnlyThose(t *testing.T) {
	t.Setenv("PORT49_L100_CELLS", "D")
	v, _ := fakeNXEnv(t)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	v.run()
	if len(v.cells) != 1 || v.cells[0].ID != "D" {
		ids := []string{}
		for _, c := range v.cells {
			ids = append(ids, c.ID)
		}
		t.Fatalf("cells run: %v", ids)
	}
}

// A partial run is named after its cells (for the note, the capture, the evidence and the kept records); a name that is no cell, or
// the filter on XR, is INVALID, never a run that does nothing or everything.
func TestL100CellsTag(t *testing.T) {
	if tag, err := l100CellsTag("nxos", ""); tag != "" || err != nil {
		t.Errorf("the whole run: %q %v", tag, err)
	}
	if tag, err := l100CellsTag("nxos", "D, Stop-login"); tag != "-cells-D-Stop-login" || err != nil {
		t.Errorf("%q %v", tag, err)
	}
	if _, err := l100CellsTag("nxos", "d"); err == nil || !strings.Contains(err.Error(), "Stop-config-commands") {
		t.Errorf("a name that is no cell: %v", err)
	}
	if _, err := l100CellsTag("nxos", "D,"); err == nil {
		t.Error("an empty entry was accepted")
	}
	if _, err := l100CellsTag("xr", "D"); err == nil {
		t.Error("the filter was accepted on XR")
	}
}

// What NX-OS sends as the rem_addr of its console is not known. A console record counts whatever it holds, an empty value
// included, and the fact shows what was seen; and a console record no step shows is UNEXPLAINED.
func TestL100NXConsoleRecordsAreFoundWhateverTheirRemAddr(t *testing.T) {
	for _, addr := range []string{"", "ttyS0", "console"} {
		t.Run("rem_addr "+addr, func(t *testing.T) {
			v, r := fakeNXEnv(t)
			r.nxConsoleAddr = addr
			withFakeConsole(t, v, r)
			c, o := v.begin("X", true, true)
			if c == nil {
				t.Fatalf("%+v", o)
			}
			// A cell that logs in on the console with the lists in: break-glass's command is refused by port49.
			c.Close()
			r.running = append(r.running, "aaa authentication login default group port49 local", "aaa authorization commands default group port49 local")
			before, off := len(o.Steps), v.l.mark()
			got := v.consoleStep(o, "ERROR-free console", false, l100Probe)
			count := v.consoleRecordCount(off)
			if got != "session" || !strings.Contains(count, "port49 decisions recorded from the console: 1") || !strings.Contains(count, `rem_addr "`+addr+`"`) {
				t.Errorf("%s: %s (%s)", got, count, v.consoleVerdicts(o, before))
			}
			// A console record in no step is said so.
			r.console = true
			r.record("authorize_command", "deny", "context_missing", breakglassUser)
			r.console = false
			v.consoleRecordFacts(o)
			if f := strings.Join(o.Facts, "; "); !strings.Contains(f, "UNEXPLAINED: port49 recorded 1 decision(s)") {
				t.Errorf("no UNEXPLAINED: %s", f)
			}
		})
	}
}

// What NX-OS sends over SSH is not the console's: `vsh_cli_<address>` for a configuration change and the harness's own address
// for a session. The switch's own message after a refused login has no user and no address: it is counted apart, never as the
// console's; a decision with an empty address still is.
func TestL100NXAccountingOverSSHIsNotTheConsoles(t *testing.T) {
	v, r := fakeNXEnv(t)
	write := func(event, rem, user string) {
		rec := map[string]any{"ts": time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00"), "event": event,
			"device": map[string]any{"nas": r.node, "name": r.node}, "session": map[string]any{"username": user, "rem_addr": rem, "port": "x"}}
		b, _ := json.Marshal(rec)
		f, err := os.OpenFile(r.logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_, _ = f.Write(append(b, '\n'))
	}
	off := v.l.mark()
	write("account", "vsh_cli_172.100.100.1", "breakglass")
	write("account", "172.100.100.1", "breakglass")
	write("account", "", "")
	write("account", "", "")
	d, a, own := v.consoleRecs(off)
	if len(d) != 0 || len(a) != 0 || len(own) != 2 {
		t.Fatalf("an SSH-only cell: %d decisions, %d accounting, %d the switch's own", len(d), len(a), len(own))
	}
	if got := v.consoleRecordCount(off); !strings.Contains(got, "accounting records, not counted: 0") || !strings.Contains(got, "and 2 accounting records of the switch's own") {
		t.Errorf("%s", got)
	}
	off = v.l.mark()
	write("authorize_command", "", "breakglass") // a decision with an empty address is the console's
	write("account", "ttyS0", "breakglass")
	d, a, _ = v.consoleRecs(off)
	if len(d) != 1 || len(a) != 1 {
		t.Errorf("console records: %d decisions, %d accounting", len(d), len(a))
	}
}

// The lab sets the boot variable before every cell and reads `show boot` back; the note says so once, and the file's lines are not
// touched by it.
func TestL100NXBootVariableIsSetAndReadBack(t *testing.T) {
	v, r := fakeNXEnv(t)
	c, o := v.begin("X", true, true)
	if c == nil {
		t.Fatalf("%+v", o)
	}
	c.Close()
	if !v.bootOK || r.bootVar != "bootflash:/nxos64-cs.10.6.2.F.bin" {
		t.Fatalf("bootOK=%v bootVar=%q", v.bootOK, r.bootVar)
	}
	if got := strings.Join(o.Facts, "; "); !strings.Contains(got, "lab preparation: `show boot` shows nxos64-cs.10.6.2.F.bin") {
		t.Errorf("%s", got)
	}
	if len(o.Lines) != 0 {
		t.Errorf("the preparation was counted as lines of the file: %d", len(o.Lines))
	}
	out, _ := v.n.render()
	if strings.Count(out, "the lab sets `boot nxos") != 1 {
		t.Errorf("the note says it %d times", strings.Count(out, "the lab sets `boot nxos"))
	}
}

// With no image line in `show version` the name is read from the flash; with neither, no boot variable is set and no reload is made.
func TestL100NXBootNameFallsBackToTheFlashAndGivesUp(t *testing.T) {
	v, r := fakeNXEnv(t)
	r.noImageLine = true
	c, _ := v.begin("X", true, true)
	if c != nil {
		c.Close()
	}
	if !v.bootOK {
		t.Error("the flash listing was not used")
	}
	if l100NXImageName("nothing useful here") != "" || l100NXImageName("NXOS image file is: bootflash:///nxos64-cs.10.4.2.F.bin") != "nxos64-cs.10.4.2.F.bin" {
		t.Error("the image name is read wrongly")
	}
}

// A switch whose boot variable was not proved is not reloaded; one that is reloaded and does not come back is looked at on its
// serial console.
func TestL100NXReloadNeedsTheBootVariableAndLooksAtTheConsoleWhenTheSwitchIsGone(t *testing.T) {
	v, r := fakeNXEnv(t)
	o := &l100Obs{ID: "X", Port49d: "running"}
	v.bootOK = false
	if got := v.reloadCheck(o); !strings.Contains(got, "no reload was made") || r.reloaded {
		t.Errorf("reloaded=%v %s", r.reloaded, got)
	}
	v.bootOK = true
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	r.bootVar = "" // the proof was wrong: the switch stops at the loader
	got := v.reloadCheck(o)
	if !strings.Contains(got, "no break-glass login worked within") || !strings.Contains(got, "serial console") {
		t.Errorf("%s", got)
	}
}

// The note says only what port49 saw: on NX-OS an accounting record with a user and no address is named by user and address, and the
// sentence says the test does not show where it came from; it never says "console" for a cell with no console step. XR's console
// records (address "console") may say so.
func TestL100AccountingFactSaysOnlyWhatWasSeen(t *testing.T) {
	v, _ := fakeNXEnv(t)
	got := v.accountingFact([]l100ConRec{{User: "admin"}, {User: "admin"}, {User: "x", RemAddr: "ttyS0"}})
	for _, w := range []string{"3 accounting record(s)", "user admin and no address x2", "user x and address ttyS0 x1", "does not show where they came from"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %s", w, got)
		}
	}
	if strings.Contains(got, "from the console") {
		t.Errorf("NX-OS says console: %s", got)
	}
	xr, _ := fakeXREnv(t)
	if g := xr.accountingFact([]l100ConRec{{RemAddr: "console"}}); !strings.Contains(g, "from the console") {
		t.Errorf("%s", g)
	}
	if o := v.consoleRecordCount(v.l.mark()); strings.Contains(o, "not the console's") {
		t.Errorf("%s", o)
	}
}

// `boot nxos` that is not answered (the switch is still verifying the image) leaves the cell NOT MEASURED, and the note says so.
func TestL100NXBootNotAnsweredMeansNotMeasured(t *testing.T) {
	v, r := fakeNXEnv(t)
	r.bootSilent = true
	old := l100BootWait
	l100BootWait = 800 * time.Millisecond
	t.Cleanup(func() { l100BootWait = old })
	c, o := v.begin("X", true, true)
	if c != nil {
		c.Close()
		t.Fatal("the cell went on")
	}
	if o.Missing != "boot_variable_not_answered" {
		t.Errorf("Missing = %q", o.Missing)
	}
	if got := strings.Join(o.Facts, "; "); !strings.Contains(got, "NOT MEASURED") || !strings.Contains(got, "was not answered") {
		t.Errorf("%s", got)
	}
}

// A switch that did not come back is looked at on the serial console after a line ending: `loader >` is named; otherwise the last
// line's shape; a console that shows nothing says so.
func TestL100NXSerialLook(t *testing.T) {
	old := l100SerialWait
	l100SerialWait = 50 * time.Millisecond
	t.Cleanup(func() { l100SerialWait = old })
	for _, tc := range []struct{ shows, want string }{
		{"\r\nloader > ", "at the boot loader, `loader >`"},
		{"Booting nxos\r\nChecking image\r\n", "the serial console's last line: Checking image"},
		{"", "showed nothing"},
	} {
		v := nxosEnv()
		l := &lab{p: platform{name: "cisco_nxos"}}
		out := &syncBuf{}
		_, _ = out.Write([]byte(tc.shows))
		pr, pw := io.Pipe()
		go func() { _, _ = io.Copy(io.Discard, pr) }()
		l.simConsole = func() (*cliConn, error) { return &cliConn{out: out, in: pw, close: func() { _ = pw.Close() }}, nil }
		v.l = l
		l100 := &l100Env{l98Env: v, fam: "nxos"}
		if got := l100.nxSerialLook(); !strings.Contains(got, tc.want) {
			t.Errorf("shows %q: %q", tc.shows, got)
		}
	}
}

// The NX-OS note says what was measured about the console login: port49 is asked, with a record that has no address and port 3000;
// it never says port49 does not see it.
func TestL100NXNoteClaimsNothingAboutTheConsoleLogin(t *testing.T) {
	v, _ := fakeNXEnv(t)
	v.finish100nx()
	out, _ := v.n.render()
	if strings.Contains(out, "never sees a console login") || strings.Contains(out, "login list is local") {
		t.Error("the note still says port49 never sees a console login")
	}
	if strings.Contains(out, "asks port49 about a console login") || strings.Contains(out, "never asks") {
		t.Error("the note states a result about the console login")
	}
	for _, w := range []string{"sets no list of its own for the console", "is in the records of each console step"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q", w)
		}
	}
}

func TestL100NXConsoleLinesPutTheListAfterTheLoginList(t *testing.T) {
	d := []string{"feature tacacs+", "aaa authentication login default group port49 local", "aaa authorization commands default group port49 local"}
	got, err := l100NXConsoleLines(d)
	if err != nil || len(got) != 4 || got[2] != l100NXConsoleList || got[1] != d[1] || got[3] != d[2] {
		t.Fatalf("%v %v", got, err)
	}
	if len(d) != 3 {
		t.Error("the file's own slice was changed")
	}
	if _, err := l100NXConsoleLines([]string{"feature tacacs+"}); err == nil {
		t.Error("a file with no login list was accepted")
	}
	if tag, err := l100CellsTag("nxos", "L"); tag != "-cells-L" || err != nil {
		t.Errorf("%q %v", tag, err)
	}
}

// Cell L on a fake switch: the switch is asked about console lists first, the file and the console line go in, the read-back says the
// console line is there, and the console is tried in the three states with the commands the lab lists, and with a port49 user.
func TestL100NXConsoleListCellOnAFakeNX(t *testing.T) {
	v, r := fakeNXEnv(t)
	withFakeConsole(t, v, r)
	d, _ := l100NXOrderD(v.lines)
	v.nxConsoleList(d)
	o := v.cell100("L")
	if o == nil || o.Missing != "" {
		t.Fatalf("%+v", o)
	}
	facts := strings.Join(o.Facts, "\n")
	for _, w := range []string{"the console line is in it: true", "that line is the lab's candidate and not part of the shipped file",
		"port49d answering: break-glass on the console", "port49d answering: a port49 user's token on the console", "port49d stopped: break-glass on the console",
		"port49d answering ERROR: break-glass on the console"} {
		if !strings.Contains(facts, w) {
			t.Errorf("missing %q in:\n%s", w, facts)
		}
	}
	helps := 0
	for _, st := range o.Steps {
		if st.Label == "asking the switch" {
			helps++
		}
	}
	if helps != 6 {
		t.Errorf("%d help steps", helps)
	}
}

// "The console line acted" is yes only for a session with no redeem record, no only for a refusal with one; any other mix, or no
// step at all, is "not shown". The fake console always lets break-glass in, so the other two are played here on the steps.
func TestL100ConsoleLineActedYesNoNotShown(t *testing.T) {
	for _, tc := range []struct {
		st   *l100Step
		want string
	}{
		{&l100Step{Said: "session: nx1#"}, "yes"},
		{&l100Step{Said: "refused: Login incorrect", Records: []string{"redeem deny context_missing [rem_addr \"\", port 3000]"}}, "no"},
		{&l100Step{Said: "session: nx1#", Records: []string{"redeem deny context_missing"}}, "not shown"},
		{&l100Step{Said: "refused: Login incorrect"}, "not shown"},
		{&l100Step{Said: "no_prompt"}, "not shown"},
		{nil, "not shown"},
	} {
		if got := l100ConsoleLineActed(tc.st); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.st, got, tc.want)
		}
	}
}

// Cell L's note ends with the sentence, shows the switch's own `show aaa authentication` before the file (break-glass) and after it
// (a port49 user), names the port49 user's console step as that, and the cells before D paste the old order.
func TestL100NXConsoleListCellFacts(t *testing.T) {
	v, r := fakeNXEnv(t)
	withFakeConsole(t, v, r)
	d, _ := l100NXOrderD(v.lines)
	v.nxConsoleList(d)
	o := v.cell100("L")
	if o == nil || o.Missing != "" {
		t.Fatalf("%+v", o)
	}
	if last := o.Facts[len(o.Facts)-1]; !strings.HasPrefix(last, "the console line acted: ") {
		t.Errorf("the last fact: %s", last)
	}
	var labels []string
	for _, st := range o.Steps {
		labels = append(labels, st.Label)
	}
	all := strings.Join(labels, "\n")
	for _, w := range []string{"before the file: show aaa authentication (break-glass)", "after the file: show aaa authentication (port49 user ", ": a port49 user on the console"} {
		if !strings.Contains(all, w) {
			t.Errorf("no step %q in:\n%s", w, all)
		}
	}
	if strings.Contains(all, "a port49 user: break-glass on the console") {
		t.Error("the port49 user's step is called break-glass")
	}
}

func TestL100OldNXOrderPutsAccountingLastAndCellsBeforeDPasteIt(t *testing.T) {
	in := []string{"feature tacacs+", "aaa authentication login default group port49 local", "aaa accounting default group port49", "aaa authorization config-commands default group port49 local"}
	got := l100OldNXOrder(in)
	if got[2] != in[3] || got[3] != in[2] || len(got) != 4 {
		t.Errorf("%v", got)
	}
	if again := l100OldNXOrder(got); strings.Join(again, "|") != strings.Join(got, "|") {
		t.Errorf("the old order changed again: %v", again)
	}
	v, r := fakeNXEnv(t)
	v.lines = in
	v.nxB()
	if o := v.cell100("B"); o == nil || o.Lines[len(o.Lines)-1].Text != in[2] {
		t.Errorf("B did not paste the old order: %+v", o)
	}
	_ = r
}
