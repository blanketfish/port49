//go:build lab

package lab

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// L59's reach probe: a record of how the device's own CLI and the lab host reach
// the XML API, ftp and REST listeners once each is committed and again once it
// is removed. It measures nothing for the L59 row: it never touches the deny
// classes, never spends a token, and uses break-glass only. It exists to say
// where a break-glass client can reach those services from (which routing
// instance, which address), so the harness's reach path can be chosen on facts.
// Every device line it keeps goes through the debug filter's KeepSource scrub.

const l59ProbeInstance = "mgmt_junos"

func TestL59ReachProbe(t *testing.T) {
	eachPlatform(t, func(t *testing.T, l *lab) {
		if l.p.name != "juniper_vjunos-router" && l.p.name != "juniper_vsrx" {
			t.Skip("Junos only")
		}
		stop := l.capture(t, "L59-probe")
		defer stop()

		// KeepSource with whole=true: these are command outputs, not syslog lines,
		// so the facility rule would drop them; every other rule and the scrub apply.
		drops := &ddDropCounts{}
		filter := deviceDebugFilter{Platform: "junos", Secrets: l59Secrets(l), Drops: drops}
		keep := func(text string) string {
			kept, err := filter.KeepSource(text, true)
			if err != nil {
				t.Errorf("probe text withheld: %v", err)
				return "(withheld: a known value survived the scrub)"
			}
			return string(kept)
		}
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
		services := func() []string {
			c := l.l59BreakGlassCLI(t, "the services snapshot")
			defer c.Close()
			out, err := c.sendExpect("show configuration system services | display set | no-more", 60*time.Second, junosOpPrompt)
			if err != nil {
				t.Fatalf("INVALID: the services were not read: %v", oneLine(err.Error()))
			}
			return l59ServicesSnapshot(out)
		}
		// telnet is the device CLI's own client; each runs in a session of its own,
		// and the escape and quit go at once so no service sees more than a connect.
		telnet := func(port int, instance string) (outcome, first string) {
			c := l.l59BreakGlassCLI(t, "the telnet probe")
			defer c.Close()
			cmd := l59TelnetCmd(port, instance)
			from := len(c.transcript())
			if err := c.send(cmd); err != nil {
				return "other", oneKept(err.Error())
			}
			tail, _ := c.expectFrom(from, 20*time.Second, "Escape character", "refused", "timed out", "unreachable", "No route", junosOpPrompt)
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

		// The services as found; the restore compares against them.
		before := services()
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
			if after := services(); !slices.Equal(before, after) {
				restoreOK = false
				t.Errorf("the services after the probe differ from the ones found: before %q, after %q", before, after)
			}
		}
		t.Cleanup(finish)

		var b strings.Builder
		b.WriteString("This note measures nothing for the L59 row. It records how the device's CLI and the lab host reach " +
			"each service once it is committed, as break-glass; the deny classes are not touched and no token is used. " +
			"Each telnet sends the escape and `quit` at once; only the first line or banner is kept, scrubbed by the " +
			"debug filter.\n")
		fmt.Fprintf(&b, "\nThe container address is `%s`.\n", l.p.addr)
		fmt.Fprintf(&b, "\n### `show configuration system management-instance`\n\n```\n%s\n```\n", show("show configuration system management-instance"))
		fmt.Fprintf(&b, "\n### `show route instance`\n\n```\n%s\n```\n", show("show route instance"))

		// Whether REST has a routing-instance option: the configuration-mode help
		// for two statements, option names only. Nothing is set; the line is cleared
		// and the session leaves configuration mode without a commit.
		for _, stmt := range []string{"set system services rest ?", "set system services rest http ?"} {
			names := func() string {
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
			}()
			fmt.Fprintf(&b, "\n### configuration-mode help `%s` (option names)\n\n%s\n", stmt, names)
		}

		_, listeners := l.l59Mgmt(t)
		for _, s := range []struct {
			name  string
			lines []string
			port  int
			wait  time.Duration
			dial  bool
		}{
			{"xnm-clear-text", []string{"set system services xnm-clear-text"}, 3221, 10 * time.Second, true},
			{"ftp", []string{"set system services ftp"}, 21, 10 * time.Second, true},
			{"rest", []string{"set system services rest http port 3000"}, 3000, 30 * time.Second, false},
		} {
			fmt.Fprintf(&b, "\n### `%s`\n\n", strings.Join(s.lines, "; "))
			svcOn := false
			down := func() {
				if svcOn {
					svcOn = false
					l.junosConfigureAdmin(t, l59ServiceDelete[s.name])
				}
			}
			downs = append(downs, down)
			commit, err := l.junosTryConfigure(t, s.lines)
			if err != nil {
				fmt.Fprintf(&b, "- not committed: %s\n", oneKept(err.Error()))
				continue
			}
			svcOn = true
			fmt.Fprintf(&b, "- commit: %s\n", oneKept(commitWord(commit)))
			up := l59WaitListener(listeners, s.port, s.wait, 2*time.Second)
			fmt.Fprintf(&b, "- a listener on port %d appeared within %v: %v\n", s.port, s.wait, up)
			fmt.Fprintf(&b, "\n`show system connections inet | match \"\\.3221 |\\.21 |\\.3000 \"`\n\n```\n%s\n```\n\n",
				show(`show system connections inet | match "\.3221 |\.21 |\.3000 "`))
			for _, inst := range []string{"", l59ProbeInstance} {
				o, f := telnet(s.port, inst)
				fmt.Fprintf(&b, "- `%s`: %s; first line: `%s`\n", l59TelnetCmd(s.port, inst), o, f)
			}
			if s.dial {
				o, f := dial(s.port)
				fmt.Fprintf(&b, "- direct TCP connect from the lab host to `%s:%d`: %s; first line: `%s`\n", l.p.addr, s.port, o, f)
			}
			down()
			fmt.Fprintf(&b, "- removed: `%s`\n", strings.Join(l59ServiceDelete[s.name], "; "))
		}
		finish()
		fmt.Fprintf(&b, "\nThe services read back the same after the probe as before it: %v\n", restoreOK)
		fmt.Fprintf(&b, "\nfilter drops: %s\n", drops.String())

		l.entryResult(t, "L59-probe", "How a break-glass client reaches the XML API (clear text), ftp and REST listeners from the device's "+
			"CLI (default and management routing instance) and from the lab host, with each committed as the L59 tests commit it "+
			"and then removed. A record for choosing the harness's reach path; it measures nothing for the L59 row.", b.String())
	})
}
