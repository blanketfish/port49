//go:build lab

package lab

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// L59's reach probe: a record of how the device's own CLI, an SSH tunnel through
// break-glass and the lab host reach the XML API, ftp and REST listeners once
// each is committed and again once it is removed. It measures nothing for the
// L59 row: it never touches the deny classes, never spends a token, and uses
// break-glass only. It exists to say where a break-glass client can reach those
// services from (which routing instance, which address), so the harness's reach
// path can be chosen on facts. Every device line it keeps goes through the
// debug filter's KeepSource scrub. Its note is run evidence, written under
// tests/lab/results/probe/ (not committed), not a results note.

const l59ProbeInstance = "mgmt_junos"

// l59ProbeServices are the services the first part commits one at a time.
var l59ProbeServices = []struct {
	name  string
	lines []string
	port  int
	wait  time.Duration
	dial  bool
}{
	{"xnm-clear-text", []string{"set system services xnm-clear-text"}, 3221, 10 * time.Second, true},
	{"ftp", []string{"set system services ftp"}, 21, 10 * time.Second, true},
	{"rest", []string{"set system services rest http port 3000"}, 3000, 30 * time.Second, false},
}

func TestL59ReachProbe(t *testing.T) {
	eachPlatform(t, func(t *testing.T, l *lab) {
		if l.p.name != "juniper_vjunos-router" && l.p.name != "juniper_vsrx" {
			t.Skip("Junos only")
		}
		stop := l.capture(t, "L59-probe")
		defer stop()

		keep, drops := l59Filter(t, l)
		oneKept := func(s string) string { // one line, "" stays ""
			if s == "" {
				return ""
			}
			if k := oneLine(keep(s)); k != "" {
				return k
			}
			return "(dropped by the filter)"
		}
		show := func(cmd string) string {
			c := l.l59BreakGlassCLI(t, cmd)
			defer c.Close()
			out, err := c.sendExpect(cmd, 60*time.Second, junosOpPrompt)
			if err != nil {
				return oneKept("not read: " + oneLine(err.Error()))
			}
			return keep(ddWithoutEcho(out, cmd, true))
		}
		snapshot := func(cmd string) []string { return l.l59Snapshot(t, cmd) }
		// procs reads the processes that could be the REST daemon (or its web
		// front) and keeps only each one's PID and command basename: the raw
		// output stays in this function.
		const procsCmd = `show system processes wide | match "rest|http|jsd|lighttpd|mgd-api|jsrpd"`
		procs := func() ([]l59ProcRow, string) {
			c := l.l59BreakGlassCLI(t, "the process table")
			defer c.Close()
			out, err := c.sendExpect(procsCmd, 60*time.Second, junosOpPrompt)
			if err != nil {
				return nil, "not read within 60s"
			}
			return l59ParseProcs(ddWithoutEcho(out, procsCmd, true)), ""
		}
		const servicesCmd, lo0Cmd = l59ServicesCmd, l59LO0Cmd

		// telnet is the device CLI's own client; each runs in a session of its own,
		// and the escape and quit go at once so no service sees more than a connect.
		telnet := func(addr string, port int, instance string) (outcome, first string) {
			c := l.l59BreakGlassCLI(t, "the telnet probe")
			defer c.Close()
			cmd := l59TelnetCmd(addr, port, instance)
			from := len(c.transcript())
			if err := c.send(cmd); err != nil {
				return "other", oneKept(err.Error())
			}
			tail, _ := c.expectFrom(from, 20*time.Second, "Escape character", "refused", "timed out", "unreachable", "No route", "Can't assign", junosOpPrompt)
			if strings.Contains(tail, "Escape character") {
				time.Sleep(2 * time.Second) // a banner, if the service sends one
			}
			raw := c.transcript()
			if from < len(raw) {
				raw = raw[from:]
			}
			fmt.Fprint(c.in, "\x1d")
			time.Sleep(300 * time.Millisecond)
			c.send("quit")
			time.Sleep(300 * time.Millisecond)
			outcome, first = l59TelnetOutcome(raw, cmd)
			return outcome, oneKept(first)
		}
		dial := func(port int) (outcome, first string) {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(l.p.addr, strconv.Itoa(port)), 10*time.Second)
			if err != nil {
				return l59DialOutcome(err), oneKept(err.Error())
			}
			defer conn.Close()
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 256)
			n, _ := conn.Read(buf)
			line, _, _ := strings.Cut(strings.ReplaceAll(string(buf[:n]), "\r", ""), "\n")
			return "connect", oneKept(line)
		}
		// help is the configuration-mode `?` listing for stmt, option names only.
		// Nothing is set: the line is cleared and the session leaves without a commit.
		help := func(stmt string) string {
			c := l.l59BreakGlassCLI(t, stmt)
			defer c.Close()
			if _, err := c.sendExpect("configure", 60*time.Second, junosCfgPrompt); err != nil {
				return oneKept("not read: " + oneLine(err.Error()))
			}
			out, err := c.sendKeysExpect(stmt, 20*time.Second, junosCfgPrompt)
			fmt.Fprint(c.in, "\x15") // ctrl-U: drop the typed line
			c.sendExpect("exit", 20*time.Second, junosOpPrompt)
			if err != nil {
				return oneKept("not read: " + oneLine(err.Error()))
			}
			return oneKept(strings.Join(l59HelpOptions(out), " "))
		}

		// The state as found; the restore compares against it. A service already
		// there is not touched.
		servicesBefore := snapshot(servicesCmd)
		lo0Before := snapshot(lo0Cmd)
		var downs []func()
		finished, restoreOK := false, true
		finish := func() {
			if finished {
				return
			}
			finished = true
			for i := len(downs) - 1; i >= 0; i-- {
				downs[i]()
			}
			for _, c := range []struct {
				what, cmd string
				before    []string
			}{
				{"services", servicesCmd, servicesBefore}, {"lo0", lo0Cmd, lo0Before},
			} {
				if d := l59SetDiff(c.before, snapshot(c.cmd)); len(d) != 0 {
					restoreOK = false
					t.Errorf("the %s after the probe differ from the ones found: %s", c.what, hideKeys(strings.Join(d, "; ")))
				}
			}
		}
		t.Cleanup(finish)
		// commit puts lines on the device and returns the teardown that undoes them;
		// the teardown is registered before the commit and runs once.
		commit := func(lines, del []string) (func(), string, error) {
			// The delete is armed before the commit: a Fatal after a commit that took
			// (the admin CLI's restart can raise one) must still remove it. A delete of
			// a statement that never landed only warns "statement not found". Callers
			// have already skipped anything present before.
			// A commit the device refused landed nothing (junosTry rolls it back), so
			// its delete is disarmed: the device refuses a delete of a statement it
			// does not know (vSRX 21.4 on allow-tcp-forwarding).
			u := &l59Undo{del: del, armed: true, run: func(d []string) { l.junosConfigureAdmin(t, d) }}
			downs = append(downs, u.Down)
			out, err := l.junosTryConfigure(t, lines)
			if err != nil {
				u.Refused()
			}
			return u.Down, out, err
		}

		var b strings.Builder
		b.WriteString("This note measures nothing for the L59 row. It records how the device's CLI, a break-glass tunnel and the lab host reach " +
			"each service once it is committed, as break-glass; the deny classes are not touched and no token is used. " +
			"Each telnet sends the escape and `quit` at once; only the first line or banner is kept, scrubbed by the " +
			"debug filter. A tunnel records whether the channel opened and the shape of the first bytes, never a body.\n")
		fmt.Fprintf(&b, "\nThe container address is `%s`.\n", l.p.addr)
		fmt.Fprintf(&b, "\n### `show configuration system management-instance`\n\n```\n%s\n```\n", show("show configuration system management-instance"))
		fmt.Fprintf(&b, "\n### `show route instance`\n\n```\n%s\n```\n", show("show route instance"))

		// P2: whether a statement has a routing-instance option.
		for _, stmt := range []string{
			"set system services rest ?", "set system services rest http ?",
			"set system services xnm-clear-text ?", "set system services xnm-ssl ?",
			"set system services ftp ?", "set system services ssh ?",
		} {
			fmt.Fprintf(&b, "\n### configuration-mode help `%s` (option names)\n\n%s\n", stmt, help(stmt))
		}

		fxp0, listeners := l.l59Mgmt(t)
		for _, s := range l59ProbeServices {
			fmt.Fprintf(&b, "\n### `%s`\n\n", strings.Join(s.lines, "; "))
			if l59HasStatement(servicesBefore, "system services "+s.name) {
				b.WriteString("- pre-existing, not touched\n")
				continue
			}
			down, out, err := commit(s.lines, l59ServiceDelete[s.name])
			if err != nil {
				fmt.Fprintf(&b, "- not committed: %s\n", oneKept(err.Error()))
				continue
			}
			fmt.Fprintf(&b, "- commit: %s\n", oneKept(commitWord(out)))
			up := l59WaitListener(listeners, s.port, s.wait, 2*time.Second)
			fmt.Fprintf(&b, "- a listener on port %d appeared within %v: %v\n", s.port, s.wait, up)
			fmt.Fprintf(&b, "\n`show system connections inet | match \"\\.3221 |\\.21 |\\.3000 \"`\n\n```\n%s\n```\n\n",
				show(`show system connections inet | match "\.3221 |\.21 |\.3000 "`))
			for _, inst := range []string{"", l59ProbeInstance} {
				o, f := telnet("127.0.0.1", s.port, inst)
				fmt.Fprintf(&b, "- `%s`: %s; first line: `%s`\n", l59TelnetCmd("127.0.0.1", s.port, inst), o, f)
			}
			if s.dial {
				o, f := dial(s.port)
				fmt.Fprintf(&b, "- direct TCP connect from the lab host to `%s:%d`: %s; first line: `%s`\n", l.p.addr, s.port, o, f)
			}
			down()
			fmt.Fprintf(&b, "- removed: `%s`\n", strings.Join(l59ServiceDelete[s.name], "; "))
		}

		// P1 and P3: a lab-only IPv4 address on lo0.0 gives master something to
		// connect to; does the CLI or an SSH tunnel then reach a master listener?
		b.WriteString("\n## P1: reach through master with an address on lo0.0\n")
		loAddr := ""
		for _, addr := range []string{"127.0.0.1", "127.0.0.2"} {
			td := l59ReachTeardown(lo0Before, addr)
			if td == nil {
				loAddr = addr
				fmt.Fprintf(&b, "\n- `%s/32` was already on lo0.0: pre-existing, not touched\n", addr)
				break
			}
			_, out, err := commit([]string{l59ReachLine(addr)}, td)
			if err != nil {
				fmt.Fprintf(&b, "\n- `%s` refused: %s\n", l59ReachLine(addr), oneKept(err.Error()))
				continue
			}
			loAddr = addr
			fmt.Fprintf(&b, "\n- `%s`: %s; teardown `%s`\n", l59ReachLine(addr), oneKept(commitWord(out)), strings.Join(td, "; "))
			break
		}
		if loAddr == "" {
			b.WriteString("- no address could be put on lo0.0: P1 is not run\n")
		} else {
			knob := ""
			for _, k := range junosForwardingKnobs {
				if l59HasStatement(servicesBefore, k) {
					knob = k
					fmt.Fprintf(&b, "- `set %s` was already present: pre-existing, not touched\n", k)
					break
				}
				if _, _, err := commit([]string{"set " + k}, l59DeleteOf([]string{"set " + k})); err == nil {
					knob = k
					fmt.Fprintf(&b, "- `set %s`: committed (lab-only forwarding knob)\n", k)
					break
				}
			}
			tunnelOK := false
			var tunnel interface {
				Dial(n, addr string) (net.Conn, error)
			}
			if knob == "" {
				b.WriteString("- no forwarding knob was accepted: the tunnel steps are not run\n")
			} else if tun, err := l.dialHostPort(breakglassUser, breakglassPassword, l.p.addr+":22", 60*time.Second); err != nil {
				fmt.Fprintf(&b, "- the break-glass SSH connection failed: %s\n", oneKept(err.Error()))
			} else {
				defer tun.Close()
				tunnel, tunnelOK = tun, true
			}
			// tunnelProbe: did the channel open, and what shape are the first bytes.
			tunnelProbe := func(label, target, send string) {
				if !tunnelOK {
					fmt.Fprintf(&b, "- %s: not run (no tunnel)\n", label)
					return
				}
				conn, err := tunnel.Dial("tcp", target)
				if err != nil {
					fmt.Fprintf(&b, "- %s: tunnel to `%s`: %s; first line: `%s`\n", label, target, l59DialOutcome(err), oneKept(err.Error()))
					return
				}
				defer conn.Close()
				if send != "" {
					conn.Write([]byte(send))
				}
				got := make(chan []byte, 1)
				go func() { buf := make([]byte, 256); n, _ := conn.Read(buf); got <- buf[:n] }()
				shape := "no bytes within 5s"
				select {
				case bs := <-got:
					shape = l59BytesShape(bs)
				case <-time.After(5 * time.Second):
				}
				fmt.Fprintf(&b, "- %s: tunnel to `%s`: connect (channel opened); first bytes: %s\n", label, target, oneKept(shape))
			}

			// xnm-clear-text on 3221.
			if l59HasStatement(servicesBefore, "system services xnm-clear-text") {
				b.WriteString("- xnm-clear-text: pre-existing, not touched; steps (i) to (iii) are not run\n")
			} else if down, out, err := commit([]string{"set system services xnm-clear-text"}, l59ServiceDelete["xnm-clear-text"]); err != nil {
				fmt.Fprintf(&b, "- xnm-clear-text not committed: %s\n", oneKept(err.Error()))
			} else {
				up := l59WaitListener(listeners, 3221, 10*time.Second, 2*time.Second)
				fmt.Fprintf(&b, "- xnm-clear-text: %s; a listener on 3221 appeared: %v\n", oneKept(commitWord(out)), up)
				fmt.Fprintf(&b, "\n### P3: `show route table inet.0` after the commit\n\n```\n%s\n```\n\n", show("show route table inet.0"))
				o, f := telnet(loAddr, 3221, "")
				fmt.Fprintf(&b, "- (i) `%s`: %s; first line: `%s`\n", l59TelnetCmd(loAddr, 3221, ""), o, f)
				tunnelProbe("(ii)", net.JoinHostPort(loAddr, "3221"), "")
				tunnelProbe("(iii) control", net.JoinHostPort(fxp0, "3221"), "")
				down()
			}

			// rest on 3000: with the routing-instance knob (tunnel to fxp0), then without
			// it (tunnel to the lab address).
			const get = "GET / HTTP/1.0\r\nHost: probe\r\n\r\n"
			if l59HasStatement(servicesBefore, "system services rest") {
				b.WriteString("- rest: pre-existing, not touched; steps (iv) and (v) are not run\n")
			} else {
				procsWithout, procsErr := procs()
				fmt.Fprintf(&b, "- processes matching `%s` with rest absent (PID and command only): %s%s\n",
					"rest|http|jsd|lighttpd|mgd-api|jsrpd", l59ProcRowsLine(procsWithout), procsErr)
				for _, v := range []struct {
					label  string
					lines  []string
					target string
				}{
					{"(iv) rest with routing-instance " + l59ProbeInstance, []string{"set system services rest http port 3000", "set system services rest routing-instance " + l59ProbeInstance}, net.JoinHostPort(fxp0, "3000")},
					{"(v) rest without a routing-instance", []string{"set system services rest http port 3000"}, net.JoinHostPort(loAddr, "3000")},
				} {
					down, out, err := commit(v.lines, l59ServiceDelete["rest"])
					if err != nil {
						fmt.Fprintf(&b, "- %s: not committed: %s\n", v.label, oneKept(err.Error()))
						continue
					}
					up := l59WaitListener(listeners, 3000, 30*time.Second, 2*time.Second)
					fmt.Fprintf(&b, "- %s: %s; a listener on 3000 appeared: %v\n", v.label, oneKept(commitWord(out)), up)
					tunnelProbe(v.label, v.target, get)
					if strings.HasPrefix(v.label, "(v)") {
						procsWith, werr := procs()
						fmt.Fprintf(&b, "- processes matching the same filter with rest up on 3000: %s%s\n- rows only with rest up: %s (the name the REST read must use is one of these; set l59RESTProcName)\n",
							l59ProcRowsLine(procsWith), werr, l59ProcRowsLine(l59ProcOnlyWith(procsWith, procsWithout)))
					}
					down()
				}
			}
		}
		finish()
		fmt.Fprintf(&b, "\nThe services and lo0 read back the same after the probe as before it: %v\n", restoreOK)
		fmt.Fprintf(&b, "\nfilter drops: %s\n", drops.String())

		l.entryResultIn(t, "probe", "L59-probe", "How a break-glass client reaches the XML API (clear text), ftp and REST listeners from the device's "+
			"CLI (default and management routing instance), from an SSH tunnel through break-glass and from the lab host, with each committed as the L59 tests commit it "+
			"and then removed. A record for choosing the harness's reach path; it measures nothing for the L59 row.", b.String())
	})
}
