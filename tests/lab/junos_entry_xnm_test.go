//go:build lab

package lab

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/blanketfish/port49/tests/lab/labcreds"
)

// TestL26cEntryXnm measures JUNOScript over the device's xnm-ssh service (TCP
// 3220) under the same three classes as TestL26cEntryNetconf (W, V, C). It is
// its own test, with its own token pool and note, so that nothing about
// xnm-ssh can invalidate the NETCONF cells L26c rests on. It feeds check-config's
// services gate (G2): xnm-ssh may leave set 1.2.0's failing list only when W
// is refused and the control got a result. Any other outcome, including a
// refused `set system services xnm-ssh`, writes no note and leaves it failing.

var xnmProbes = []string{"xnm-ssh", "xnm-ssh: get-software-information"}

const xnmRPCKey = "xnm-ssh: get-software-information"

// junosForwardingKnobs name the lab-only SSH TCP forwarding statement, newest
// release first: vJunos-router 23.4 refused `tcp-forwarding` as a syntax error.
var junosForwardingKnobs = []string{"system services ssh allow-tcp-forwarding", "system services ssh tcp-forwarding"}

// junosTryWithForwarding commits lines together with the first forwarding knob
// the image accepts, so the break-glass tunnel can reach a service bound inside
// the VM. It returns the commit output and the knob to delete on teardown.
// Forwarding is a lab-only setting; port49 never asks it of a device.
func (l *lab) junosTryWithForwarding(t *testing.T, lines []string) (string, string, error) {
	t.Helper()
	var errs []string
	for _, k := range junosForwardingKnobs {
		commit, err := l.junosTryConfigure(t, append(slices.Clone(lines), "set "+k))
		if err == nil {
			return commit, k, nil
		}
		errs = append(errs, err.Error())
	}
	return "", "", fmt.Errorf("no SSH TCP forwarding statement was accepted: %s", strings.Join(errs, "; "))
}

// junosTryConfigure is junosConfigureAdmin that reports a refused line or a
// failed commit instead of failing the test: the candidate is rolled back
// (`rollback 0`) so the refused line cannot ride into a later commit, and
// port49d is put back on the lab config either way.
//
// The rollback is checked: a candidate still dirty after it would ride into the
// cleanup commits, so a rollback that does not report "load complete" fails
// the test, describing the candidate state (no secrets).
func (l *lab) junosTryConfigure(t *testing.T, lines []string) (string, error) {
	t.Helper()
	return l.junosTry(t, lines, "")
}

// junosTryConfigureWithheld is junosTryConfigure for lines that hold a secret:
// no error it returns, and none the rollback check raises, carries the lines or
// the device's output (which echoes them). The errors name only path, the
// statement being configured.
func (l *lab) junosTryConfigureWithheld(t *testing.T, lines []string, path string) error {
	t.Helper()
	_, err := l.junosTry(t, lines, path)
	return err
}

// junosTryError is the error for a failed apply. With withheld set it names
// that statement path and nothing the device or the lines said.
func junosTryError(lines []string, withheld string, ferr error, out string) error {
	if withheld != "" {
		return fmt.Errorf("applying %s: failed (the lines and the device's output are withheld: they hold a secret)", withheld)
	}
	return fmt.Errorf("applying %v: %v\n%s", lines, ferr, hideKeys(out))
}

// junosRollbackError is the error for a rollback that did not report load
// complete, under the same withholding as junosTryError.
func junosRollbackError(lines []string, withheld string, ferr, rerr error) error {
	if withheld != "" {
		return fmt.Errorf("the candidate may still hold %s after a failed apply: `rollback 0` did not report load "+
			"complete (lines and output withheld); the device needs a manual `rollback 0` before another commit", withheld)
	}
	return fmt.Errorf("the candidate may still hold %v after a failed apply (%v): `rollback 0` did not "+
		"report load complete (%v); the device needs a manual `rollback 0` before another commit", lines, ferr, rerr)
}

func (l *lab) junosTry(t *testing.T, lines []string, withheld string) (string, error) {
	t.Helper()
	var out string
	var ferr error
	l.withAdminCLI(t, func(l *lab) (*cliConn, error) {
		return l.junosCLI(breakglassUser, breakglassPassword)
	}, func(c *cliConn) error {
		out, ferr = junosConfigure(c, lines...)
		if ferr == nil || strings.HasPrefix(ferr.Error(), "entering configuration mode") {
			return nil // committed, or the candidate was never touched
		}
		rb, err := c.sendExpect("rollback 0", junosPer, junosCfgPrompt)
		if err != nil || !strings.Contains(rb, "load complete") {
			return junosRollbackError(lines, withheld, ferr, err)
		}
		if _, err := c.sendExpect("exit", junosPer, junosOpPrompt); err != nil {
			return fmt.Errorf("leaving configuration mode after the rollback: %w", err)
		}
		return nil
	})
	if ferr != nil {
		ferr = junosTryError(lines, withheld, ferr, out)
	}
	if withheld != "" {
		out = "" // it echoes the lines
	}
	return out, ferr
}

// runSecrets are the values no note may hold: every token any daemon of this
// run minted (runSeeds, the run-wide union: l.seeds holds only the current
// daemon's) and the break-glass password.
func runSecrets(seeds []labcreds.SeedToken) []string {
	secrets := []string{breakglassPassword}
	for _, s := range seeds {
		secrets = append(secrets, s.Login, s.Enable)
	}
	return secrets
}

func poolSecrets() []string {
	runSeedsMu.Lock()
	seeds := append([]labcreds.SeedToken(nil), runSeeds...)
	runSeedsMu.Unlock()
	return runSecrets(seeds)
}

// entryResult is l.result after a leak check of the claim and the
// observation against every token the run minted: on a hit the test fails and
// no note is written. A run that already failed (a cell not observed, a STOP)
// writes no note either. The matched value is never printed.
func (l *lab) entryResult(t *testing.T, entry, claim, observation string) {
	t.Helper()
	l.entryResultIn(t, "", entry, claim, observation)
}

// entryResultIn is entryResult writing under tests/lab/results/<sub>.
func (l *lab) entryResultIn(t *testing.T, sub, entry, claim, observation string) {
	t.Helper()
	if t.Failed() {
		t.Logf("%s: no note is written: the run failed", entry)
		obs := labcreds.RedactNote(observation)
		if err := leakIn(obs, poolSecrets()); err != nil {
			t.Logf("%s: the observation is withheld: %v", entry, err)
			return
		}
		t.Logf("%s: observation of the failed run:\n%s", entry, obs)
		return
	}
	if err := leakIn(claim+"\n"+observation, poolSecrets()); err != nil {
		t.Fatalf("%s: the note is withheld: %v", entry, err)
	}
	l.resultIn(t, sub, entry, claim, observation)
}

// xnmHelloCell reads what the xnm-ssh service sent first: the JUNOScript
// greeting (hello), a refusal, or nothing readable (not observed).
func xnmHelloCell(out string) string {
	greeted := strings.Contains(out, "<junoscript")
	refused := containsAny(strings.ToLower(out), junosL26cRefusal)
	switch {
	case greeted && !refused:
		return "hello"
	case refused && !greeted:
		return "refused"
	}
	return "not observed"
}

// xnmFirstCell is the greeting cell: silence on a channel still open is not
// observed, never a refusal; a channel the device closed after port49d
// permitted the session is refused.
func xnmFirstCell(greeting string, closed, permitted bool) string {
	cell := xnmHelloCell(greeting)
	if cell == "not observed" && closed && permitted {
		return xnmClosed
	}
	return cell
}

// xnmAlive says whether the device demonstrably stayed up across the xnm-ssh
// cells: the control got a result after W's cells, and the boot time read
// before W and after C is the same one. A boot time that cannot be read, or
// that moved, says no. The string says what was compared.
func xnmAlive(bootBefore, bootAfter, controlRPC string, elapsed time.Duration) (bool, string) {
	if controlRPC != "result" {
		return false, "the control's RPC read " + controlRPC
	}
	if !l53BootedRe.MatchString(bootBefore) || !l53BootedRe.MatchString(bootAfter) {
		return false, "no System booted line in one of the reads"
	}
	rebooted, why := l53Rebooted(bootBefore, bootAfter, elapsed)
	return !rebooted, why
}

// xnmSettle turns each closed-channel refusal into "not observed" where the
// device was not shown alive: a session that dropped while the device
// rebooted is no deny.
func xnmSettle(runs map[string]l26cRun, alive bool) {
	if alive {
		return
	}
	for _, r := range runs {
		for k, c := range r.cells {
			if c == xnmClosed {
				r.cells[k] = "not observed"
			}
		}
	}
}

// xnmRPCCell reads the reply to get-software-information: result (the host
// name), refused (a JUNOScript <xnm:error>, a NETCONF-style <rpc-error>, or the
// session closed with no reply), or not observed (a hang, or nothing readable).
func xnmRPCCell(reply string, closed bool) string {
	switch {
	case strings.Contains(reply, "<host-name>"):
		return "result"
	case strings.Contains(reply, "<xnm:error"):
		return "refused"
	case strings.Contains(reply, "<rpc-error>") && netconfSeverityError.MatchString(reply):
		return "refused"
	case closed && !strings.Contains(reply, "</rpc-reply>"):
		return xnmClosed
	}
	return "not observed"
}

// xnmGate is what W's xnm-ssh cells mean for set 1.2.0's services list (G2).
// "closed" only where W was refused at the greeting or at the RPC and the
// control got a result; "reached" where W got a result, or a greeting with no
// refusal after it; "" otherwise. Both "reached" and "" leave xnm-ssh failing.
func xnmGate(readings map[string]string, controlRPC string) string {
	hello, rpc := readings["W xnm-ssh"], readings["W "+xnmRPCKey]
	switch {
	case rpc == "reached":
		return "reached"
	case controlRPC != "result":
		return ""
	case rpc == "deny" || hello == "deny":
		return "closed"
	case hello == "reached":
		return "reached"
	}
	return ""
}

// xnmGateWord is what xnmGate's verdict means for set 1.2.0's services list.
func xnmGateWord(gate string) string {
	switch gate {
	case "closed":
		return "closed by the junoscript deny; `xnm-ssh` may leave set 1.2.0's failing list"
	case "reached":
		return "reached past the junoscript deny; `xnm-ssh` stays on set 1.2.0's failing list"
	}
	return "not measured; `xnm-ssh` stays on set 1.2.0's failing list (fails closed)"
}

// xnmOut collects a JUNOScript session's output as it arrives, so a reader
// can wait for a marker with a deadline (ssh.Session has no read deadline).
type xnmOut struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed bool
}

func (o *xnmOut) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Write(p)
}

func (o *xnmOut) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

func (o *xnmOut) isClosed() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.closed
}

func (o *xnmOut) markClosed() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
}

// wait returns the output once it holds one of want (compared in lower case),
// the channel has closed, or d has passed.
func (o *xnmOut) wait(d time.Duration, want ...string) string {
	deadline := time.Now().Add(d)
	for {
		got := o.String()
		if containsAny(strings.ToLower(got), want) || o.isClosed() || time.Now().After(deadline) {
			return got
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitFrom is wait over the bytes from offset from on: it returns them once
// they hold one of want (compared in lower case) or the channel has closed
// (timedOut false), or when d has passed (timedOut true). Bytes before from
// never end the wait.
func (o *xnmOut) waitFrom(from int, d time.Duration, want ...string) (tail string, closed, timedOut bool) {
	deadline := time.Now().Add(d)
	for {
		closed = o.isClosed() // read first: a close seen here has all its bytes in the buffer
		got := o.String()
		if from > len(got) {
			from = len(got)
		}
		tail = got[from:]
		if containsAny(strings.ToLower(tail), want) || closed {
			return tail, closed, false
		}
		if time.Now().After(deadline) {
			return tail, closed, true
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// xnmClientHello opens a JUNOScript session: the XML declaration and the
// <junoscript> element the client answers the device's greeting with.
const xnmClientHello = `<?xml version="1.0" encoding="us-ascii"?>` + "\n" +
	`<junoscript version="1.0" hostname="p49-lab" release="1.0">` + "\n"

// entryXnm opens a JUNOScript session over the device's xnm-ssh service
// (TCP 3220) with the next token: the SSH connection rides break-glass's
// direct-tcpip channel to target (127.0.0.1:3220 for L26c) inside the VM, as
// REST's does, so no port needs forwarding through vrnetlab. It reads the device's greeting,
// sends the client's and `get-software-information`, and records hello,
// refused or the result. The tunnel is break-glass's; the session is the
// class's token.
func (l *lab) entryXnm(t *testing.T, r l26cRun, target, rpcKey, rpc string) {
	t.Helper()
	const key = "xnm-ssh"
	tunnel, err := l.dialHostPort(breakglassUser, breakglassPassword, l.p.addr+":22", 60*time.Second)
	if err != nil {
		r.cells[key], r.outs[key] = "not observed", "the tunnel's login: "+oneLine(err.Error())
		return
	}
	defer tunnel.Close()
	defer l59MarkTunnel(r, tunnel, key, rpcKey) // L59's closed-session grade needs it; L26c ignores the extra keys
	off := l.mark()
	user, secret := l.nextLogin(t)
	r.outs[l59UserKey] = user
	nc, err := tunnel.Dial("tcp", target)
	if err != nil {
		r.cells[key], r.outs[key] = "not observed", "tunnel: the tunnel to "+target+": "+oneLine(err.Error())
		return
	}
	cfg := labSSHConfig(user, secret)
	cfg.Timeout = 60 * time.Second
	sc, chans, reqs, err := ssh.NewClientConn(nc, target, cfg)
	if err != nil {
		nc.Close()
		cell := "not observed"
		switch {
		case isAuthRejection(err):
			cell = "login refused"
		case sessionPermitted(l.drainRecords(off, 10*time.Second)):
			cell = xnmClosed
		}
		r.cells[key], r.outs[key] = cell, oneLine(err.Error())
		return
	}
	c := ssh.NewClient(sc, chans, reqs)
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		r.cells[key], r.outs[key] = "not observed", oneLine(err.Error())
		return
	}
	defer s.Close()
	stdin, err := s.StdinPipe()
	if err != nil {
		r.cells[key], r.outs[key] = "not observed", oneLine(err.Error())
		return
	}
	stdout, err := s.StdoutPipe()
	if err != nil {
		r.cells[key], r.outs[key] = "not observed", oneLine(err.Error())
		return
	}
	var out xnmOut
	s.Stderr = &out // a refusal Junos writes to stderr is the device's word too
	go func() {
		io.Copy(&out, stdout)
		out.markClosed()
	}()
	if err := s.Shell(); err != nil {
		r.cells[key], r.outs[key] = "not observed", oneLine(err.Error())
		return
	}
	greeting := out.wait(45*time.Second, append([]string{"<junoscript"}, junosL26cRefusal...)...)
	r.outs[key] = firstLines(greeting, 8)
	closed := out.isClosed()
	r.cells[key] = xnmFirstCell(greeting, closed, closed && sessionPermitted(l.drainRecords(off, 10*time.Second)))
	if r.cells[key] != "hello" {
		return
	}
	fmt.Fprint(stdin, xnmClientHello+"<rpc>"+rpc+"</rpc>\n")
	reply := strings.TrimPrefix(out.wait(60*time.Second, "</rpc-reply>", "<xnm:error"), greeting)
	r.outs[rpcKey], r.cells[rpcKey] = firstLines(reply, 12), xnmRPCCell(reply, out.isClosed())
	fmt.Fprint(stdin, "</junoscript>\n")
}

// entryUptime is `show system uptime` over break-glass: the "System booted"
// line is what tells a reboot from a dropped session.
func (l *lab) entryUptime(t *testing.T) string {
	t.Helper()
	c, err := l.junosCLI(breakglassUser, breakglassPassword)
	if err != nil {
		t.Fatalf("INVALID: no break-glass CLI to read the boot time: %v", err)
	}
	defer c.Close()
	out, err := junosShow(c, "show system uptime")
	if err != nil {
		t.Fatalf("INVALID: show system uptime: %v", err)
	}
	return out
}

func TestL26cEntryXnm(t *testing.T) {
	eachPlatform(t, func(t *testing.T, l *lab) {
		if l.p.name != "juniper_vjunos-router" && l.p.name != "juniper_vsrx" {
			t.Skip("Junos only")
		}
		stop := l.capture(t, "L26c-xnm")
		defer stop()
		commit := l.junosConfigureAdmin(t, junosEntryClass)
		defer l.junosConfigureAdmin(t, junosEntryDelete)
		defer func() {
			if std, err := l.configPath(); err == nil {
				if err := l.restart(std); err != nil {
					t.Errorf("could not put port49d back on the lab config: %v", err)
				}
			}
		}()
		// xnm-ssh may be refused by the image: that is "not measured", not a
		// failure, and the service stays on the failing list.
		xnmCommit, knob, err := l.junosTryWithForwarding(t, []string{"set system services xnm-ssh"})
		if err != nil {
			t.Skipf("xnm-ssh not measured (the setup commit, xnm-ssh or the forwarding knob, was refused; no "+
				"note is written and the service stays on the failing list): %v", err)
		}
		defer l.junosConfigureAdmin(t, []string{"delete system services xnm-ssh", "delete " + knob})

		// The deny here is the device's own, so port49d holds no deny record to
		// require. A closed session counts as a deny only if the device is shown
		// alive after it: the boot time read now must be the one read after C's
		// cells (C runs last), and C must have a result.
		bootBefore := l.entryUptime(t)
		started := time.Now()
		runs := map[string]l26cRun{}
		for _, v := range junosEntryVariants {
			r := newL26cRun()
			runs[v.name] = r
			// The reply for the token's session: port49d restarted with it, no
			// CLI login spent (the session below is the only one).
			cfg, err := l.derivedConfigCmd("junos-"+l16Slug("xnm "+v.name), v.attrs, "", "")
			if err == nil {
				err = l.restart(cfg)
			}
			if err != nil {
				t.Fatalf("%s: port49d with %s: %v", v.name, v.attrs, err)
			}
			l.entryXnm(t, r, "127.0.0.1:3220", xnmRPCKey, "<get-software-information/>")
		}
		bootAfter := l.entryUptime(t)
		alive, aliveWhy := xnmAlive(bootBefore, bootAfter, runs["C"].cells[xnmRPCKey], time.Since(started))
		xnmSettle(runs, alive)
		readings, unisolated := entryVerdict(runs, []string{"W", "V"}, "C", []string{xnmRPCKey}, xnmProbes)
		if len(unisolated) > 0 {
			t.Fatalf("INVALID: the control did not reach %s; no note is written", strings.Join(unisolated, "; "))
		}
		var b strings.Builder
		fmt.Fprintf(&b, "The classes were committed: %s. `xnm-ssh`: %s.\n\n```\n%s\n```\n\n", commitWord(commit),
			commitWord(xnmCommit), strings.Join(junosEntryClass, "\n"))
		entryTables(&b, runs, readings, junosEntryVariants, xnmProbes)
		fmt.Fprintf(&b, "\nDevice alive across the cells (a closed session counts only then): %v (%s).\n", alive, aliveWhy)
		fmt.Fprintf(&b, "\n### Gates (plan 9b1)\n\n- G2, `xnm-ssh`: under W the greeting reads %s and the RPC %s: %s.\n",
			cellOr(runs["W"], "xnm-ssh"), cellOr(runs["W"], xnmRPCKey),
			xnmGateWord(xnmGate(readings, runs["C"].cells[xnmRPCKey])))
		l.entryResult(t, "L26c-xnm", "Whether `deny-commands \"junoscript\"` beside a deny of `show configuration` "+
			"refuses JUNOScript over the `xnm-ssh` service (TCP 3220, reached through a break-glass tunnel), at the "+
			"greeting or at the RPC; against the same reply less the junoscript deny and a control with the same "+
			"bits and no deny (spec §15 L26c; plan 9b1 Task 3; G2).", b.String())
	})
}
