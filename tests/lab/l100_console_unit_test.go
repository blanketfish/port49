//go:build lab

package lab

import (
	"bufio"
	"crypto/rand"
	"io"
	"strings"
	"testing"
	"time"
)

// openConsole is the fake router's console. Its words for a refused login are the ones measured by hand on XRd 26.1.1 without
// AAA, 2026-12-19: tries 1 and 2 print only the router's log line, "User Access Verification" and "Username:" again; try 3 prints
// the log line, "% Authentication failed", a second log line, "xrd1 con0/RP0/CPU0 is now available" and "Press RETURN to get
// started."; Enter then gives a new "Username:". The count carries over between attaches (the console line stays the same). After a
// login the console is a session like SSH's, and `exit` leaves configuration mode or, at the top, logs out to "Press RETURN".
// The fake is here to find a mistake in the harness, not to say what XRd does with the lists in.
func (r *fakeXR) openConsole() (*cliConn, error) {
	out := &syncBuf{}
	pr, pw := io.Pipe()
	c := &cliConn{name: "fake xr console", in: pw, out: out, close: func() { _ = pw.Close() }}
	const (
		banner  = "\r\nUser Access Verification\r\n\r\nUsername: "
		failLog = "RP/0/RP0/CPU0:Dec 19 05:40:56.623 UTC: exec[66198]: %SECURITY-LOGIN-4-AUTHEN_FAILED : Failed authentication attempt by user '<unknown>' from 'console' on 'con0_RP0_CPU0'\r\n"
		endLog  = "RP/0/RP0/CPU0:Dec 19 05:40:59.388 UTC: exec[66198]: %MGBL-exec-3-LOGIN_AUTHEN : Login Authentication failed. Exiting...\r\n"
	)
	go func() {
		br := bufio.NewReader(pr)
		state, user := "idle", ""
		var sess *fakeXRSess
		var buf []byte
		for {
			b, err := br.ReadByte()
			if err != nil {
				return
			}
			if b != '\n' && b != '\r' {
				buf = append(buf, b)
				continue
			}
			line := strings.TrimRight(string(buf), "\r")
			buf = nil
			r.mu.Lock()
			switch state {
			case "idle", "return":
				out.Write([]byte(banner))
				state = "user"
			case "user":
				user = line
				out.Write([]byte("\r\nPassword: "))
				state = "pass"
			case "pass":
				if ok, port := r.login(user, line); ok {
					sess = &fakeXRSess{r: r, user: user, portUser: port, mode: "exec", out: out}
					out.Write([]byte("\r\n" + sess.prompt()))
					state = "session"
				} else {
					r.conAttempts++
					out.Write([]byte("\r\n" + failLog))
					if r.conAttempts%3 == 0 {
						out.Write([]byte("\r\n% Authentication failed\r\n" + endLog + "\r\n" + r.node + " con0/RP0/CPU0 is now available\r\n\r\nPress RETURN to get started.\r\n"))
						state = "return"
					} else {
						out.Write([]byte(banner))
						state = "user"
					}
				}
			case "session":
				if line == "exit" && sess.mode == "exec" {
					if sess.authorized("exit") {
						out.Write([]byte("exit\r\n\r\nPress RETURN to get started.\r\n"))
						state = "return"
					} else {
						out.Write([]byte("exit\r\n% This command is not authorized\r\n" + sess.prompt()))
					}
				} else {
					sess.handle(line)
				}
			}
			r.mu.Unlock()
		}
	}()
	return c, nil
}

// withFakeConsole points the fake router's console at the harness.
func withFakeConsole(t *testing.T, v *l100Env, r *fakeXR) {
	t.Helper()
	v.l.simConsole = r.openConsole
	old, oldW := l100ConQuiet, l100ConWake
	l100ConQuiet, l100ConWake = 20*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { l100ConQuiet, l100ConWake = old, oldW })
}

// The reader takes the measured refusals: tries 1 and 2 end at "Username:" again with no words of the device's own, try 3 at
// "Press RETURN"; all three are refused, never prompt_timeout. A log line comes before each.
func TestL100ConsoleReaderReadsTheMeasuredRefusals(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	r.refuseLogin = true
	for try := 1; try <= 3; try++ {
		c, outcome, said, _ := v.conLogin()
		if outcome != "refused" {
			t.Errorf("try %d: %q (%s)", try, outcome, said)
		}
		if c != nil {
			c.Close()
		}
	}
	if r.conAttempts != 3 {
		t.Errorf("%d wrong passwords reached the console, want 3", r.conAttempts)
	}
}

// A log line that holds the words of a refusal, after the prompt or between a command and its answer, is neither a prompt nor an
// answer: the command is answered and not read as refused.
func TestL100ConsoleReaderIgnoresALogLineAfterThePrompt(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	r.logAfterPrompt = "RP/0/RP0/CPU0:Dec 19 05:41:00.000 UTC: sshd[1]: %SECURITY-X : Authorization failed for user nobody"
	o := &l100Obs{Port49d: "stopped"}
	r.port49d = "stopped"
	got := v.consoleStep(o, "no AAA", false, l100Probe)
	if got != "session" {
		t.Fatalf("the login with a log line after the prompt: %q: %+v", got, o.Steps)
	}
	var ran bool
	for _, s := range o.Steps {
		if s.Label == "no AAA: on the console" {
			ran = true
			if v.classifyLine(s.Said) != "accepted" || !strings.Contains(s.Said, "Cisco IOS XR Software") {
				t.Errorf("the command was not read as answered: %+v", s)
			}
		}
	}
	if !ran {
		t.Error("the command was not typed on the console")
	}
}

// The console steps prove the logout: `exit` and the login prompt again, as a step.
func TestL100ConsoleStepProvesTheLogout(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	o := &l100Obs{Port49d: "stopped"}
	r.port49d = "stopped"
	if got := v.consoleStep(o, "no AAA", false, l100Probe); got != "session" {
		t.Fatalf("%q", got)
	}
	if st := v.stepNamed(o, "console: logout"); st == nil || !st.Answered || !strings.Contains(st.Said, "login prompt came back") {
		t.Errorf("no proved logout: %+v", st)
	}
	if v.conUnproved {
		t.Error("a proved logout left the console marked unproved")
	}
}

// When the console cannot be proved logged out (port49 refuses `exit`), the next console result is not measured, and the cell says so.
func TestL100ConsoleAfterAnUnprovedLogoutIsNotMeasured(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	// Lists in, port49d answering, the router in the inventory: a port49 user's console is let in, break-glass's `exit` is refused.
	v.fresh(true)
	r.running = []string{"aaa authentication login default group port49 local", "aaa authorization commands default group port49 local"}
	o := &l100Obs{Port49d: "running"}
	// break-glass cannot log in with the login list in; log it in before the lists, then put them in.
	r.running = nil
	c, outcome, _, _ := v.conLogin()
	if outcome != "session" {
		t.Fatalf("the login before the lists: %q", outcome)
	}
	r.running = []string{"aaa authentication login default group port49 local", "aaa authorization commands default group port49 local"}
	cc := *c
	v.conLogout(c, o, &cc)
	c.Close()
	if !v.conUnproved {
		t.Fatal("a console that stayed logged in was taken for logged out")
	}
	r.running = nil
	if got := v.consoleStep(o, "later", false, l100Probe); got != "not_measured_after_an_unproved_logout" {
		t.Errorf("the next console result: %q", got)
	}
}

// Secrets that a router prints after a command never reach the note, on the console: the made-up values below stand for a key
// and a secret in the shapes XR prints them.
func TestL100ConsoleOutputNeverKeepsASecret(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	typ, val := "key 7 ", madeUpHex(t, 12)
	typ2, val2 := "secret 10 $6$", madeUpHex(t, 8)+"$"+madeUpHex(t, 16)
	r.leak = []string{" " + typ + val, " username x " + typ2 + val2}
	o := &l100Obs{ID: "S", Port49d: "stopped", Inventory: "in"}
	r.port49d = "stopped"
	_ = v.consoleStep(o, "no AAA", false, l100Probe)
	v.cells = append(v.cells, *o)
	v.noteCells()
	out, err := v.n.render()
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{val, val2} {
		if strings.Contains(out, secret) {
			t.Errorf("a secret reached the note: %q", secret)
		}
	}
}

// Cell B on the fake with the console: the commit is read back with port49d stopped before the console results count, and the
// console is refused when port49d answers and let in when it is stopped, then used to undo the paste.
func TestL100CellBUsesTheConsoleToUndoThePaste(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	v.cellB()
	o := v.cell100("B")
	if o == nil || o.Missing != "" {
		t.Fatalf("cell B did not run: %+v", o)
	}
	got := strings.Join(o.Facts, "; ")
	for _, want := range []string{
		"break-glass on the console after the commit, port49d answering: refused",
		"break-glass on the console after the commit, port49d stopped: session",
		"command authorization still on: false",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the facts lack %q: %s", want, got)
		}
	}
	if r.cmdAuth() {
		t.Error("the undo on the console did not take off command authorization")
	}
}

// A console that cannot be reached leaves cell S not measured, with the reason.
func TestL100ConsoleCellSaysWhenTheConsoleCannotBeReached(t *testing.T) {
	v, _ := fakeXREnv(t)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	v.cellS()
	o := v.cell100("S")
	if o == nil || !strings.Contains(o.Missing, "console_not_reached") || !strings.Contains(o.Missing, "console_unreachable") {
		t.Fatalf("the reason was not kept: %+v", o)
	}
}

func madeUpHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	const hexd = "0123456789abcdef"
	out := make([]byte, 0, 2*n)
	for _, x := range b {
		out = append(out, hexd[x>>4], hexd[x&15])
	}
	return string(out)
}

// Each cell gets a new router, so a console that could not be proved logged out in an earlier cell does not spoil the next one.
func TestL100BeginForgetsAnEarlierUnprovedLogout(t *testing.T) {
	v, _ := fakeXREnv(t)
	v.conUnproved = true
	c, _ := v.begin("X", true, false)
	if c != nil {
		c.Close()
	}
	if v.conUnproved {
		t.Error("conUnproved survived the new router")
	}
}

// With port49d answering ERROR the console counts only with a store_unavailable record; the note says so.
func TestL100CellBMeasuresTheConsoleWithPort49dAnsweringERROR(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	v.cellB()
	o := v.cell100("B")
	got := strings.Join(o.Facts, "; ")
	if !strings.Contains(got, "port49d answering ERROR (counted only with a store_unavailable record): session") {
		t.Errorf("no ERROR result: %s", got)
	}
	if !v.consoleError || v.conWantRec != "" {
		t.Errorf("consoleError=%v conWantRec=%q", v.consoleError, v.conWantRec)
	}
	if st := v.stepNamed(o, "after the commit, port49d answering ERROR: break-glass on the console"); st == nil || len(st.Records) == 0 || !strings.Contains(strings.Join(st.Records, " "), "store_unavailable") {
		t.Errorf("the step has no store_unavailable record: %+v", st)
	}
}

// B with a console left logged in while port49d answered: with port49d stopped the console is walked out and proved, and then the
// stopped console is measured.
func TestL100ConsoleAfterIsRecoveredWhenPort49dIsStopped(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	c, o := v.begin("B", true, true)
	if c == nil {
		t.Fatalf("no cell: %+v", o)
	}
	defer c.Close()
	if !v.commitFile(c, o, v.lines) {
		t.Fatal("no commit")
	}
	v.conUnproved = true
	v.consoleAfter(o, true)
	got := strings.Join(o.Facts, "; ")
	if v.conUnproved || !strings.Contains(got, "walked out again: proved") || !strings.Contains(got, "port49d stopped: session") {
		t.Errorf("unproved=%v %s", v.conUnproved, got)
	}
}
