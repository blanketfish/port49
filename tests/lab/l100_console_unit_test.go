//go:build lab

package lab

import (
	"bufio"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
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
	c := &cliConn{name: "fake xr console", in: &l100NLWriter{w: pw, nl: "\n"}, out: out, close: func() { _ = pw.Close() }}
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
			if r.conEcho && (state == "user" || state == "pass") {
				// A console that echoes what is typed at a prompt, whole and then broken over two lines: a credential typed at the
				// wrong prompt would show in the words that follow.
				h := len(line) / 2
				out.Write([]byte("\r\n" + line + "\r\n" + line[:h] + "\r\n" + line[h:]))
			}
			if r.nx {
				// NX-OS's serial console: `nx1 login:`, a login list that is local (port49 sees nothing of it), `exit` back to `login:`.
				switch state {
				case "idle", "return":
					out.Write([]byte("\r\n" + r.node + " login: "))
					state = "user"
				case "user":
					user = line
					out.Write([]byte("\r\nPassword: "))
					state = "pass"
				case "pass":
					if user == breakglassUser && line == breakglassPassword {
						sess = &fakeXRSess{r: r, user: user, console: true, paged: r.pager, mode: "exec", out: out}
						out.Write([]byte("\r\n" + sess.prompt()))
						state = "session"
					} else {
						out.Write([]byte("\r\nLogin incorrect\r\n\r\n" + r.node + " login: "))
						state = "user"
					}
				case "session":
					if line == "exit" && sess.mode == "exec" {
						out.Write([]byte("exit\r\n\r\n" + r.node + " login: "))
						state = "user"
					} else {
						r.console = true
						sess.handle(line)
						r.console = false
					}
				}
				r.mu.Unlock()
				continue
			}
			switch state {
			case "idle", "return":
				out.Write([]byte(banner))
				state = "user"
			case "user":
				user = line
				out.Write([]byte("\r\nPassword: "))
				state = "pass"
			case "pass":
				r.console = true
				var ok, port bool
				if r.consoleLocal() {
					ok = user == breakglassUser && line == breakglassPassword // the console's own list names local: port49 is not asked
				} else {
					ok, port = r.login(user, line)
				}
				r.console = false
				if ok {
					sess = &fakeXRSess{r: r, user: user, portUser: port, console: true, mode: "exec", out: out}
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
					r.console = true
					authorized := sess.authorized("exit")
					r.console = false
					if authorized {
						out.Write([]byte("exit\r\n\r\nPress RETURN to get started.\r\n"))
						state = "return"
					} else {
						out.Write([]byte("exit\r\n% This command is not authorized\r\n" + sess.prompt()))
					}
				} else {
					r.console = true
					sess.handle(line)
					r.console = false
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
	for _, want := range []string{
		"break-glass on the console after the commit, port49d answering ERROR (counted only with a store_unavailable record): refused",
		"the router took the local password and port49 answered the exec request",
		"proved: the router sent the exec request only after the right password",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the facts lack %q: %s", want, got)
		}
	}
	if !v.consoleError || v.conWantRec != "" {
		t.Errorf("consoleError=%v conWantRec=%q", v.consoleError, v.conWantRec)
	}
	st := v.stepNamed(o, "after the commit, port49d answering ERROR: break-glass on the console")
	if st == nil || !strings.Contains(strings.Join(st.Records, " "), "authorize_session deny store_unavailable [rem_addr console, method local]") {
		t.Errorf("the console step has no authorize_session record with rem_addr and method: %+v", st)
	}
	if v.stepNamed(o, "after the commit, port49d answering ERROR: typed on the console") == nil || v.stepNamed(o, "after the commit, port49d answering ERROR: console before the login") == nil {
		t.Error("the console's typed lines or its view before the login are not a step")
	}
	if o.Port49d == "running" {
		t.Error("the cell still says port49d is running while it answers ERROR")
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

// The console lines test on the fake: the lists of the console name local, so port49 is asked nothing from the console, in every
// state of port49d; the SSH try shows each state; the back-out takes the lines out.
func TestL100ConsoleLinesCellOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	v.cellConsoleLines()
	o := v.cell100("L")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	got := strings.Join(o.Facts, "\n")
	for _, want := range []string{
		"port49d answering: break-glass over SSH: no session; port49d's state is proved by a denial record",
		"port49d answering ERROR: break-glass over SSH: no session; port49d's state is proved by a store_unavailable record",
		"port49d answering: break-glass on the console: session; commands on the console: `show version` accepted, `configure` accepted",
		"port49 decisions recorded from the console: 0",
		"port49d stopped: break-glass over SSH: session; no record is expected with port49d stopped",
		"after the back-out, read over SSH: console list still in the config: false",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the facts lack %q:\n%s", want, got)
		}
	}
	if !strings.Contains(got, "a port49 user's token on the console: refused") {
		t.Errorf("the port49 user on the console: %s", got)
	}
}

// A credential never reaches the note, a step, a fact or a kept file: not typed at its own prompt, not typed at the wrong one,
// not echoed whole or broken over two lines, not as a username in port49's own record, and not as a wrong password made for
// the run. The values are made here with crypto/rand.
func TestL100NoSecretReachesTheNoteOrAKeptFile(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	r.conEcho = true
	user, pass := "t"+l100RandomHex(6), l100RandomHex(16)
	v.secret(user)
	v.secret(pass)
	// A port49 user's login on the console, with the echo bug.
	o := &l100Obs{ID: "T", Port49d: "running", Inventory: "in", off: v.l.mark()}
	v.conUser, v.conPass = user, pass
	_ = v.consoleStep(o, "echo", false, l100Probe)
	v.conUser, v.conPass = "", ""
	// The password typed at the Username prompt, by hand, in the wrong order.
	c, err := v.l.consoleCLI()
	if err != nil {
		t.Fatal(err)
	}
	_ = c.send("")
	time.Sleep(300 * time.Millisecond)
	_ = c.send(pass)
	time.Sleep(300 * time.Millisecond)
	o.Steps = append(o.Steps, v.conTypedStep("wrong order", c), l100Step{Label: "wrong order: words", Said: v.l100KnownWords(v.words(c, 0), ""), Answered: true})
	c.Close()
	// port49's own record names the password as the username it was given.
	r.record("redeem", "deny", "token_not_found", pass)
	v.cells = append(v.cells, *o)
	v.keepCellRecords("T")
	// A wrong password made for the run, on the SSH tries of cell B.
	v.cellB()
	v.noteCells()
	out, err := v.n.render()
	if err != nil {
		t.Fatal(err)
	}
	if l100Leaks(out) {
		t.Error("a secret is in the note")
	}
	for _, c := range v.cells {
		for _, st := range c.Steps {
			if l100Leaks(st.Said + st.Cmd + strings.Join(st.Records, " ")) {
				t.Errorf("a secret is in step %q of cell %s", st.Label, c.ID)
			}
		}
		if l100Leaks(strings.Join(c.Facts, " ")) {
			t.Errorf("a secret is in the facts of cell %s", c.ID)
		}
	}
	dir, err := v.keepDir()
	if err != nil {
		t.Fatal(err)
	}
	files, _ := os.ReadDir(dir)
	if len(files) == 0 {
		t.Fatal("no kept file to look in")
	}
	for _, f := range files {
		b, _ := os.ReadFile(filepath.Join(dir, f.Name()))
		if l100Leaks(string(b)) {
			t.Errorf("a secret is in the kept file %s", f.Name())
		}
	}
}

// A kept file that still holds a secret after masking (broken over two lines) is not written.
func TestL100KeepGuardRefusesABrokenSecret(t *testing.T) {
	v, _ := fakeXREnv(t)
	sec := l100RandomHex(10)
	v.secret(sec)
	if _, err := l100KeepGuard("x", []byte(sec[:6]+"\n"+sec[6:])); err == nil {
		t.Error("a secret broken over two lines was kept")
	}
	if b, err := l100KeepGuard("x", []byte("a "+sec+" b")); err != nil || strings.Contains(string(b), sec) {
		t.Errorf("a whole secret was not masked: %v %q", err, b)
	}
}

// A console record that no step shows is said so by the cell itself.
func TestL100AConsoleRecordNoStepShowsIsSaid(t *testing.T) {
	v, r := fakeXREnv(t)
	c, o := v.begin("X", true, true)
	if c == nil {
		t.Fatalf("%+v", o)
	}
	r.console = true
	r.record("authorize_command", "deny", "context_missing", breakglassUser)
	r.recordM("account", "", "", breakglassUser, "local")
	r.console = false
	v.finishCell(c, o)
	got := strings.Join(v.cell100("X").Facts, "; ")
	if !strings.Contains(got, "UNEXPLAINED: port49 recorded 1 decision(s) from the console that no step of this cell shows") || strings.Contains(got, "2 decision") {
		t.Errorf("%s", got)
	}
}

// The records of `exit` (and `end`) typed on the console are collected as steps, so a cell does not call them UNEXPLAINED; XR's own
// refusal words on ERROR are kept.
func TestL100ConsoleExitRecordsAreShownAndERRORWordsKept(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	v.fresh(true)
	r.running = nil
	o := &l100Obs{ID: "X", Port49d: "running", Inventory: "in", off: v.l.mark()}
	c, outcome, _, _ := v.conLogin()
	if outcome != "session" {
		t.Fatalf("login: %q", outcome)
	}
	r.running = []string{"aaa authentication login default group port49 local", "aaa authorization commands default group port49 local"}
	cc := *c
	v.conLogout(c, o, &cc)
	c.Close()
	v.consoleRecordFacts(o)
	if got := strings.Join(o.Facts, "; "); strings.Contains(got, "UNEXPLAINED") {
		t.Errorf("a refused exit on the console was called unexplained: %s", got)
	}
	if got := v.l100KnownWords("\r\nUser Access Verification\r\n% Authentication failed\r\nnot authorized to start an EXEC shell\r\nPress RETURN to get started.", "return"); !strings.Contains(got, "not authorized to start an EXEC shell") {
		t.Errorf("the router's own words were dropped: %q", got)
	}
}

// When the router sends the exec request after a wrong password as well, the three SSH tries say that the request does not show the
// password was accepted, and never "proved".
func TestL100SSHOnERRORDoesNotProveWhatAWrongPasswordAlsoDoes(t *testing.T) {
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	r.wrongSendsExec = true
	v.cellB()
	got := strings.Join(v.cell100("B").Facts, "; ")
	if !strings.Contains(got, "the exec request does not show that the password was accepted") || strings.Contains(got, "proved: the router sent the exec request only after the right password") {
		t.Errorf("%s", got)
	}
}

// The TLS run's pieces that need no router: the file is rendered for RFC 9887 only when the run says so, the config gets the
// listener's block and the inventory is the TLS one (with the router in or out), and a cell whose enrolment fails is skipped with the
// halt as its reason.
func TestL100TLSRunPieces(t *testing.T) {
	v, _ := fakeXREnv(t)
	if l100Transport() != "tcp" {
		t.Fatal("a plain run renders the TLS file")
	}
	t.Setenv("PORT49_L88_TLS", "1")
	if l100Transport() != "tls" {
		t.Fatal("PORT49_L88_TLS=1 does not select the TLS file")
	}
	l88TLSSplit.Block = "\ntls_listener:\n  listen: x\n"
	l88TLSSplit.Inventory = "devices:\n  - {name: " + v.node + ", platform: cisco_iosxr, addresses: [172.100.100.61], tls: yes}\n  - {name: other, platform: x, addresses: [10.0.0.1]}\n"
	t.Cleanup(func() { l88TLSSplit.Block, l88TLSSplit.Inventory = "", "" })
	if err := v.writeConfig(); err != nil {
		t.Fatal(err)
	}
	cfg, _ := os.ReadFile(v.cfgPath)
	if !strings.Contains(string(cfg), "tls_listener:") {
		t.Error("the config has no listener block")
	}
	for _, in := range []bool{true, false} {
		if err := v.writeInventory(in); err != nil {
			t.Fatal(err)
		}
		inv, _ := os.ReadFile(v.invPath)
		if strings.Contains(string(inv), "tls: yes") != in || !strings.Contains(string(inv), "other") {
			t.Errorf("in=%v: inventory %q", in, inv)
		}
	}
	v.afterFresh = func() bool { v.halt("tls_enrolment_failed", errors.New("no")); return false }
	c, o := v.begin("T", true, true)
	if c != nil || o.Missing == "" {
		t.Errorf("the cell was not skipped: %+v", o)
	}
}

// The capture is started before the enrolment, so its filter follows the run's switch and not the enrolment's config.
func TestCaptureFilterFollowsTheTLSRunBeforeTheEnrolment(t *testing.T) {
	if captureFilter() != "tcp port 49" {
		t.Fatal("a plain run captures port 300")
	}
	t.Setenv("PORT49_L88_TLS", "1")
	if l88TLSConfig != "" {
		t.Fatal("test precondition: no enrolment yet")
	}
	if got := captureFilter(); got != "tcp port 49 or tcp port 300" {
		t.Errorf("a TLS run before its enrolment captures %q", got)
	}
}

// A TLS run's note names its transport, leaves out L88's sentences about its own cells, compares only the aaa and tacacs-server
// lines (the trustpoints may be printed differently), and names the lines a read-back did not show.
func TestL100TLSNoteAndReadBack(t *testing.T) {
	t.Setenv("PORT49_L88_TLS", "1")
	v, _ := fakeXREnv(t)
	out, _ := v.n.render()
	if !strings.Contains(out, "Transport: tls") {
		t.Errorf("the header does not name the transport: %.200s", out)
	}
	got := l100DropL88Facts([]string{"cells run over RFC 9887: a, b, d, e, f. c", "port49d's server certificate carries both server addresses (x)", "RFC 9887 enrolment by L73's machinery"})
	if len(got) != 1 || !strings.HasPrefix(got[0], "RFC 9887 enrolment") {
		t.Errorf("%q", got)
	}
	file := []string{"crypto ca trustpoint port49-root", " crl optional", " subject-name CN=x", "!", "aaa authentication login default group port49 local", "tacacs-server host 10.0.0.1 port 300", " tls trustpoint l73-dev"}
	raw := "hostname x\\ncrypto ca trustpoint port49-root\\naaa authentication login default group port49 local\\ntacacs-server host 10.0.0.1 port 300\\n tls trustpoint l73-dev\\n"
	if m := l100Shown(strings.ReplaceAll(raw, "\\n", "\n"), file); len(m) != 0 {
		t.Errorf("trustpoint lines were compared: %q", m)
	}
	v.lines = file
	s := v.stateOf("hostname x\n")
	if !strings.HasPrefix(s, "missing 3 of 7: ") || !strings.Contains(s, "aaa authentication login default group port49 local") {
		t.Errorf("the missing lines are not named: %s", s)
	}
}

// A server key the enrolment left unreadable stops the TLS run as an error; a readable one becomes a run secret.
func TestL100ServerKeyMustBeReadable(t *testing.T) {
	v, _ := fakeXREnv(t)
	if err := v.registerServerKey(); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("an absent key was accepted: %v", err)
	}
	dir, err := labPrivateSub("l73-" + v.l.p.name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte(l100RandomHex(24))}))
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := v.registerServerKey(); err != nil {
		t.Fatal(err)
	}
	if got := l100MaskPool(key); strings.Contains(got, key[28:40]) {
		t.Errorf("the key is not masked: %q", got)
	}
}

// The TLS path sets the domain name before it enrols (XR refuses to enrol without one), reads it back, and says in the note that the
// lab set it; a router that does not keep it stops the run before the enrolment.
func TestL100TLSSetsTheDomainNameBeforeTheEnrolment(t *testing.T) {
	v, r := fakeXREnv(t)
	t.Setenv("PORT49_L88_TLS", "1")
	l88TLSSplit.Block, l88TLSSplit.Inventory = "\ntls_listener:\n  listen: x\n", "devices:\n  - {name: "+v.node+", platform: cisco_iosxr, addresses: [172.100.100.61]}\n"
	t.Cleanup(func() { l88TLSSplit.Block, l88TLSSplit.Inventory = "", "" })
	had := "never called"
	dir, err := labPrivateSub("l73-" + v.l.p.name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte("-----BEGIN PRIVATE KEY-----\n"+l100RandomHex(24)+"\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v.enrol = func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		had = "no"
		for _, ln := range r.running {
			if strings.TrimSpace(ln) == "domain name "+l100DomainName {
				had = "yes"
			}
		}
	}
	if !v.enrolForTLS() {
		t.Fatalf("halted: %s", v.halted)
	}
	if had != "yes" {
		t.Errorf("the domain name was there at the enrolment: %s", had)
	}
	out, _ := v.n.render()
	if !strings.Contains(out, "the lab set `domain name "+l100DomainName+"` by break-glass") {
		t.Error("the note does not say the lab set it")
	}
	// a router that refuses it halts before the enrolment
	v2, r2 := fakeXREnv(t)
	r2.refuseLine = "domain name"
	called := false
	v2.enrol = func() { called = true }
	if v2.enrolForTLS() || called || v2.halted != "domain_name_not_set" {
		t.Errorf("halted=%q enrolment called=%v", v2.halted, called)
	}
}

// The device's last words are in the INVALID message, with keys hidden.
func TestL73ScreenTailKeepsTheDevicesWordsAndHidesKeys(t *testing.T) {
	e := &l73Env{}
	screen := "RP/0/RP0/CPU0:xrd1(config)#crypto ca enroll l73-dev\r\n% Failed to enroll: Domain name is not configured\r\n-----BEGIN RSA PRIVATE KEY-----\r\nAAAABBBBCCCC\r\n-----END RSA PRIVATE KEY-----\r\n"
	got := e.screenTail(screen)
	if !strings.Contains(got, "Domain name is not configured") || strings.Contains(got, "AAAABBBBCCCC") || strings.Contains(got, "\n") {
		t.Errorf("%q", got)
	}
	if long := e.screenTail(strings.Repeat("x", 2000)); len(long) > 410 {
		t.Errorf("%d characters", len(long))
	}
}
