//go:build lab

package lab

import (
	"bufio"
	"io"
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

// l100OldNXOrder is the file as it shipped before the accounting line moved up: config-commands, then accounting.
func l100OldNXOrder(lines []string) []string {
	acc, cfg := -1, -1
	for i, ln := range lines {
		switch t := strings.TrimSpace(ln); {
		case strings.HasPrefix(t, "aaa accounting "):
			acc = i
		case strings.HasPrefix(t, "aaa authorization config-commands "):
			cfg = i
		}
	}
	if acc < 0 || cfg < 0 || cfg < acc {
		return append([]string(nil), lines...)
	}
	out := append([]string(nil), lines[:acc]...)
	out = append(out, lines[acc+1:cfg+1]...)
	out = append(out, lines[acc])
	return append(out, lines[cfg+1:]...)
}

// B: with config-commands in, the accounting line after it is refused for break-glass (port49 answers), as the plan expects. The file
// that ships now has accounting first, so the test pastes the old order, the one the lab measured losing the line.
func TestL100NXCellBShowsTheRefusedLineOnAFakeNX(t *testing.T) {
	v, _ := fakeNXEnv(t)
	v.lines = l100OldNXOrder(v.lines)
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
	for _, want := range []string{"0 refused", "a port49 user's save was answered: accepted", "after the reload, with port49d stopped, break-glass read the config: all", "a port49 user logged in after the reload"} {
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
	for _, want := range []string{"port49d up: a new break-glass SSH login was refused", "port49d stopped: a new break-glass SSH login was let in"} {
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
	v.nxB()
	if o := v.cell100("B"); o == nil || o.Missing != "" {
		t.Fatalf("%+v", o)
	} else if r, a, n := o.notAccepted(); r+a+n != 0 {
		t.Errorf("a line was not accepted: %+v", o.Lines)
	}
}
