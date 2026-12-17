//go:build lab

package lab

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/lab/labcreds"
	"golang.org/x/crypto/ssh"
)

// L59's harness: where the device's services listen, the tunnel targets worth
// trying, and the device-debug capture on a break-glass session. Every read here
// is break-glass's: nothing in it spends a token.

// l59BreakGlassCLI is a break-glass Junos CLI with its prompt set, or a Fatal.
func (l *lab) l59BreakGlassCLI(t *testing.T, what string) *cliConn {
	t.Helper()
	c, err := l.junosCLI(breakglassUser, breakglassPassword)
	if err != nil {
		t.Fatalf("INVALID: no break-glass CLI for %s: %v", what, oneLine(err.Error()))
	}
	if c.prompt == "" {
		c.prompt = junosOpPrompt
	}
	return c
}

// l59Mgmt reads the management address once (fxp0.0's inet address) and returns
// a function that reads the device's listeners afresh each call, since a service
// that was just configured is not in an earlier read.
func (l *lab) l59Mgmt(t *testing.T) (fxp0 string, listeners func() []l59Listener) {
	t.Helper()
	c := l.l59BreakGlassCLI(t, "the management address")
	out, err := junosShow(c, "show interfaces terse fxp0.0")
	c.Close()
	if err != nil {
		t.Fatalf("INVALID: show interfaces terse fxp0.0: %v", oneLine(err.Error()))
	}
	fxp0, err = l59ParseFxp0(out)
	if err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	return fxp0, func() []l59Listener {
		t.Helper()
		c := l.l59BreakGlassCLI(t, "the device's listeners")
		defer c.Close()
		out, err := junosShow(c, "show system connections inet")
		if err != nil {
			t.Fatalf("INVALID: show system connections inet: %v", oneLine(err.Error()))
		}
		return l59ParseListeners(out)
	}
}

// l59AllListeners is l59Mgmt's listener read without `inet`: IPv6 sockets are
// listed too, so a listener that survived on tcp6 alone still counts. Used where a
// listener's absence is the proof (NETCONF off); the diff reads of l59ServiceUp
// stay on inet, where one service is one row.
func (l *lab) l59AllListeners(t *testing.T) func() []l59Listener {
	return func() []l59Listener {
		t.Helper()
		c := l.l59BreakGlassCLI(t, "the device's listeners, all families")
		defer c.Close()
		out, err := junosShow(c, "show system connections")
		if err != nil {
			t.Fatalf("INVALID: show system connections: %v", oneLine(err.Error()))
		}
		return l59ParseListeners(out)
	}
}

// The two configuration reads the probe and the reach address compare before and
// after.
const (
	l59ServicesCmd = "show configuration system services | display set | no-more"
	l59LO0Cmd      = "show configuration interfaces lo0 | display set | no-more"
)

// l59Snapshot is a `| display set` read as sorted set lines. The raw lines can
// hold a secret (outbound-ssh), so a failed read never carries them unscrubbed.
func (l *lab) l59Snapshot(t *testing.T, cmd string) []string {
	t.Helper()
	c := l.l59BreakGlassCLI(t, "a configuration snapshot")
	defer c.Close()
	out, err := c.sendExpect(cmd, 60*time.Second, junosOpPrompt)
	if err != nil {
		t.Fatalf("INVALID: the snapshot was not read: %v", hideKeys(oneLine(err.Error())))
	}
	return l59ServicesSnapshot(out)
}

// l59Filter is the debug filter's scrub for command output: KeepSource with
// whole=true (these are not syslog lines, so the facility rule would drop them;
// every other rule and the secret scrub apply). keep returns the scrubbed text,
// or a withheld notice and a t.Errorf when a known value survives the scrub.
func l59Filter(t *testing.T, l *lab) (keep func(text string) string, drops *ddDropCounts) {
	drops = &ddDropCounts{}
	filter := deviceDebugFilter{Platform: "junos", Secrets: l59Secrets(l), Drops: drops}
	return func(text string) string {
		kept, err := filter.KeepSource(text, true)
		if err != nil {
			t.Errorf("probe text withheld: %v", err)
			return "(withheld: a known value survived the scrub)"
		}
		return string(kept)
	}, drops
}

// l59SSHDLog is the last 20 sshd lines of `messages`, read over break-glass and
// scrubbed. It says why a tunnel target did not open (sshd's own errno).
func (l *lab) l59SSHDLog(t *testing.T) string {
	t.Helper()
	keep, drops := l59Filter(t, l)
	c := l.l59BreakGlassCLI(t, "the sshd log")
	defer c.Close()
	const cmd = "show log messages | match sshd | last 20"
	out, err := c.sendExpect(cmd, 90*time.Second, junosOpPrompt)
	if err != nil {
		// A fixed string: the error carries the unfiltered tail of raw sshd lines.
		return "sshd log: not read within 90s"
	}
	return fmt.Sprintf("sshd log, last 20 lines:\n%s\nfilter drops: %s", keep(ddWithoutEcho(out, cmd, true)), drops.String())
}

// l59LabReach is the lab-only address on lo0.0 that gives master something to
// connect to (a tunnel through break-glass opens its connections from master,
// where the services listen).
type l59LabReach struct {
	Addr        string
	Commit      string // the commit's word, "" when nothing was committed
	Preexisting bool   // the address was already there; nothing is touched
	RestoreOK   bool   // lo0 read back as found, once Down has run
	Down        func() // idempotent; also registered with t.Cleanup
}

// Note is the note's line for the address, after Down has run.
func (r *l59LabReach) Note(err error) string {
	return l59ReachNote(r.Addr, r.Commit, r.Preexisting, r.RestoreOK, err)
}

// l59ReachUp reads lo0, adds l59ReachAddr only if it is absent, and registers its
// removal (the shallowest node the commit created, by l59ReachTeardown) with
// t.Cleanup before the commit; Down then reads lo0 back and requires it to equal
// the first read. A refused commit returns an error naming the address and the
// device's line; the other services then read `not measured` for that reason.
func (l *lab) l59ReachUp(t *testing.T) (*l59LabReach, error) {
	t.Helper()
	r := &l59LabReach{Addr: l59ReachAddr, Down: func() {}}
	before := l.l59Snapshot(t, l59LO0Cmd)
	td := l59ReachTeardown(before, r.Addr)
	if td == nil {
		r.Preexisting, r.RestoreOK = true, true
		return r, nil
	}
	done := false
	r.Down = func() {
		if done {
			return
		}
		done = true
		// Decide from the device, not from a flag a Fatal after the commit would
		// leave unset: is our address on lo0 now?
		now := l.l59Snapshot(t, l59LO0Cmd)
		if l59ReachNeedsDelete(before, now, r.Addr) {
			l.junosConfigureAdmin(t, td)
			now = l.l59Snapshot(t, l59LO0Cmd)
		}
		d := l59SetDiff(before, now)
		r.RestoreOK = len(d) == 0
		if !r.RestoreOK {
			t.Errorf("lo0 after the lab reach address's removal differs from the one found (the device was left changed): %s",
				hideKeys(strings.Join(d, "; ")))
		}
	}
	t.Cleanup(r.Down)
	out, err := l.junosTryConfigure(t, []string{l59ReachLine(r.Addr)})
	if err != nil {
		r.Down()
		return r, fmt.Errorf("not measured: the lab reach address %s/32 on lo0.0 was refused: %s", r.Addr, oneLine(err.Error()))
	}
	r.Commit = commitWord(out)
	return r, nil
}

// l59Reach tries each dial target for a service on port with probe (the
// caller's own break-glass-tunnelled request) and returns the first that
// answers, or "" when none does. tried is every target attempted, in order.
// reach is the lab reach address a wildcard listener is dialled on.
func (l *lab) l59Reach(t *testing.T, port int, reach string, probe func(target string) error) (target string, tried []string) {
	t.Helper()
	_, listeners := l.l59Mgmt(t)
	for _, tg := range l59TunnelTargets(listeners(), port, reach) {
		tried = append(tried, tg)
		if probe(tg) == nil {
			return tg, tried
		}
	}
	return "", tried
}

// l59DeviceDebug is l94DeviceDebug's shape for a Junos cell: body runs with the
// authd trace and the p49-auth.log syslog file on, in a break-glass session
// held for the whole of it, debug off on every path (a Fatal in body included),
// and the filtered debug returned. port49d stays up: body drives the sessions.
func (l *lab) l59DeviceDebug(t *testing.T, cell string, secrets func() []string, body func()) (kept string, err error) {
	t.Helper()
	drops := &ddDropCounts{}
	filter := deviceDebugFilter{Platform: "junos", Secrets: secrets, Drops: drops}
	c, cerr := l.junosCLI(breakglassUser, breakglassPassword)
	if cerr != nil {
		t.Fatal(l94NoDebugMessage(cell, cerr))
	}
	defer c.Close()
	if c.prompt == "" {
		c.prompt = junosOpPrompt
	}
	var (
		rawLines              int
		sample, answers, flgs []string
		ran                   bool
	)
	run := ddArmRun(c, filter, secrets, "junos", &rawLines, &sample, &answers, &flgs, nil)
	k, err := captureDeviceDebug(filter, run, func() error {
		ran = true
		finished := false
		defer func() {
			if !finished { // a Fatal in the body: debug must still go off
				disableDeviceDebug(deviceDebugCmds["junos"], run)
			}
		}()
		body()
		finished = true
		return nil
	})
	if !ran {
		t.Fatal(l94NoDebugMessage(cell, err))
	}
	return string(k), err
}

// l59ServiceLog is the last 40 lines of p49-auth.log that match match, read over
// break-glass and passed through the debug filter (the facility rule applies:
// whole is true only for the authd trace file). It is called inside
// l59DeviceDebug's body, so the file exists. The filter's drop counts are
// printed after the kept lines, so a cell whose service lines the facility rule
// dropped says so in numbers.
func (l *lab) l59ServiceLog(t *testing.T, match string, secrets func() []string) string {
	t.Helper()
	if !l59MatchWord(match) {
		t.Fatalf("INVALID: the log match %q is not a plain word", match)
	}
	c := l.l59BreakGlassCLI(t, "the service log")
	defer c.Close()
	cmd := fmt.Sprintf("show log p49-auth.log | match \"%s\" | last 40", match)
	out, err := c.sendExpect(cmd, 90*time.Second, junosOpPrompt)
	if err != nil {
		return "service log: not read (" + ddWrap(cmd, err).Error() + ")"
	}
	drops := &ddDropCounts{}
	filter := deviceDebugFilter{Platform: "junos", Secrets: secrets, Drops: drops}
	kept, kerr := filter.KeepSource(ddWithoutEcho(out, cmd, false), false)
	if kerr != nil {
		t.Errorf("service log withheld: %v", kerr)
		return "service log: withheld (a known value survived the scrub)"
	}
	return fmt.Sprintf("%s\nfilter drops: %s", string(kept), drops.String())
}

// l59ServiceTags is which syslog tags the service's processes (mgd, jsd, rest,
// xnm) logged recently, with the login name, so a cell's note says what the
// device did with W's RPC. The raw lines stay in this function: l59DeviceTags
// keeps the tag token and the login name only, never message text, a command
// line or a body, and each kept line is scrubbed once more.
func (l *lab) l59ServiceTags(t *testing.T, svc, user string) string {
	t.Helper()
	if user == "" {
		return "" // the cell spent no login, so no tag can be its own
	}
	c := l.l59BreakGlassCLI(t, "the service tags")
	defer c.Close()
	secrets := l59Secrets(l)()
	var b strings.Builder
	for _, w := range l59LogWords(svc) {
		switch w {
		case "mgd", "jsd", "rest", "xnm":
		default:
			continue
		}
		cmd := fmt.Sprintf("show log messages | match \"%s\" | last 60", w)
		out, err := c.sendExpect(cmd, 90*time.Second, junosOpPrompt)
		if err != nil {
			// A fixed string: the error carries the unfiltered tail of raw lines.
			fmt.Fprintf(&b, "match %s: not read within 90s\n", w)
			continue
		}
		for _, tag := range l59DeviceTags(out, user, breakglassUser) {
			b.WriteString(l59Scrub(tag, secrets) + "\n")
		}
	}
	if b.Len() == 0 {
		return "device tags: none for " + user
	}
	return "device tags for " + user + " (syslog tag and login name only):\n" + b.String()
}

// l59TunnelState is whether the break-glass SSH connection that carried a cell
// still answers: a keepalive request with a reply, within 10s. A closed
// service channel leaves the transport up; a dropped connection does not.
func l59TunnelState(c *ssh.Client) string {
	done := make(chan bool, 1)
	go func() {
		_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
		done <- err == nil
	}()
	select {
	case ok := <-done:
		if ok {
			return "up"
		}
	case <-time.After(10 * time.Second):
	}
	return "down"
}

// l59MarkTunnel records, for each of keys whose cell is a closed session, whether
// the tunnel was still up (under key+" [tunnel]"). Deferred after the tunnel's
// Close is deferred, so it runs first.
func l59MarkTunnel(r l26cRun, c *ssh.Client, keys ...string) {
	state := ""
	for _, k := range keys {
		if r.cells[k] == xnmClosed {
			if state == "" {
				state = l59TunnelState(c)
			}
			r.cells[k+" [tunnel]"] = state
		}
	}
}

// l59RESTPIDs is the process ids of each REST daemon process, by name, read over
// break-glass with a bounded `show system processes` match per name; a name
// whose read fails is absent from the map.
func (l *lab) l59RESTPIDs(t *testing.T) map[string][]int {
	t.Helper()
	c := l.l59BreakGlassCLI(t, "the REST daemon's process ids")
	defer c.Close()
	out := map[string][]int{}
	for _, name := range l59RESTProcNames {
		o, err := c.sendExpect(l59RESTProcCmd(name), 60*time.Second, junosOpPrompt)
		if err != nil {
			continue
		}
		if p := l59ProcPIDsNamed(o, name); len(p) != 0 {
			out[name] = p
		}
	}
	return out
}

// l59RESTEvidence is the device's own record of the REST daemon's lifecycle: the
// matched fields of its log lines and the core files, over break-glass. Nothing
// else of either read is kept.
func (l *lab) l59RESTEvidence(t *testing.T) string {
	t.Helper()
	c := l.l59BreakGlassCLI(t, "the REST daemon's lifecycle log")
	defer c.Close()
	proc := l59RESTProcNames[0]
	logOut, lerr := c.sendExpect("show log messages | last 500", 60*time.Second, junosOpPrompt)
	coreOut, cerr := c.sendExpect("show system core-dumps", 60*time.Second, junosOpPrompt)
	var parts []string
	if lerr != nil {
		parts = append(parts, "log could not be read")
	} else {
		parts = append(parts, fmt.Sprintf("log rows %q", l59LifecycleRows(logOut, proc)))
	}
	if cerr != nil {
		parts = append(parts, "core files could not be read")
	} else {
		n, rows := l59CoreDumps(coreOut, proc)
		parts = append(parts, fmt.Sprintf("core files %d, %s: %q", n, proc, rows))
	}
	return strings.Join(parts, "; ")
}

// l59FinalLeak is the last gate before an L59 note is written: leakIn against
// l59Secrets, which adds the base64 user:token forms entryResult's poolSecrets
// gate does not know. The cells are scrubbed at the source; this fails the run
// if one slipped through.
func l59FinalLeak(l *lab, note string) error {
	return leakIn(note, l59Secrets(l)())
}

// l59Secrets is ddKnownSecrets(poolSecrets()), so the shared lab secret is always
// in the list, plus, for each minted pair, the base64 of user:token (the REST
// basic-auth form), which a log or a header can carry.
func l59Secrets(l *lab) func() []string {
	return func() []string {
		out := ddKnownSecrets(poolSecrets())
		runSeedsMu.Lock()
		seeds := append([]labcreds.SeedToken(nil), runSeeds...)
		runSeedsMu.Unlock()
		for _, s := range seeds {
			for _, tok := range []string{s.Login, s.Enable} {
				if tok != "" {
					out = append(out, base64.StdEncoding.EncodeToString([]byte(s.Username+":"+tok)))
				}
			}
		}
		// The break-glass REST basic-auth form, which a header or a log can carry.
		out = append(out, base64.StdEncoding.EncodeToString([]byte(breakglassUser+":"+breakglassPassword)))
		return out
	}
}
