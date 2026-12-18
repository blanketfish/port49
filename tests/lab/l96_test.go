//go:build lab

package lab

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestL96 measures spec section 15's L96: whether the reference configuration's enable list can end at
// `group port49` and still let break-glass reach privileged mode during an outage, over SSH and on the
// serial console, and whether the old list's local method gave a port49 user anything. It runs on the L88
// plumbing, as L87 and L93 do. One selector per run: PORT49_LAB_PLATFORMS=eos, iosxe, iosxe1718 or ceos436.
//
// The grading is in l96_cells.go and is pure. What this file does is get each cell onto the device and say
// what it saw, with these rules:
//
//   - The enable secret S and a wrong one W are made per run and registered in the secret pool before first
//     use. They are typed at a password prompt and never sent as an argument, logged or printed. Every error
//     that could hold device text goes through the note's mask first.
//   - Every SSH, console and pty read has a deadline (cliConn.expectFrom). A timeout is "prompt_timeout",
//     which the grader never reads as a refusal or as a level.
//   - A refusal is graded only against the controls (p1 first, p2 last), which type S at a local-only list.
//   - Teardown puts back what the run changed.

// l96Notes maps the selector to the results note's name: the four images L96 runs on.
var l96Notes = map[string]string{
	"eos":       "L96-arista_eos.md",
	"iosxe":     "L96-cisco_iosxe.md",
	"iosxe1718": "L96-cisco_iosxe-iosxe1718.md",
	"ceos436":   "L96-arista_ceos.md",
}

const (
	l96SeenWithin = 5 * time.Minute // an "up" cell's limit for port49 to log the attempt (IOS XE's 30 to 39 s window)
	l96Step       = 45 * time.Second
)

func TestL96(t *testing.T) {
	rows := l88Start(t, "TestL96 pid "+strconv.Itoa(os.Getpid()))
	var chosen []platform
	for _, p := range rows {
		if _, ok := l96Notes[p.sel]; ok {
			chosen = append(chosen, p)
		}
	}
	if len(chosen) != 1 {
		t.Fatalf("INVALID: L96 runs one image at a time; the selection names %d of eos, iosxe, iosxe1718, ceos436 (PORT49_LAB_PLATFORMS=<one of them>)", len(chosen))
	}
	if os.Getenv("PORT49_L88_TLS") != "" {
		t.Fatal("INVALID: L96 is plain TCP: the method list is the same line on both transports (unset PORT49_L88_TLS)")
	}
	p := chosen[0]
	t.Run(p.name, func(t *testing.T) {
		l := labFor(t, p)
		l.guardClosed(t, "L96")
		l88RunAs(t, l, l88Variant{id: "L96", noteName: l96Notes[p.sel], cells: l96Cells, noDebug: true})
	})
}

// l96Env is one run.
type l96Env struct {
	*l88Env
	sel        string
	node       string
	xe         bool // IOS XE
	hasConsole bool
	conOK      bool   // cell k read a login prompt on the console
	conNL      string // the line ending the console took
	secret     string // S
	wrong      string // W
	shash      string // S's hash
	cur        string // port49d now: "base", "faults", "stopped"
	faults     l87Faults
	cells      []l96Obs
	run        l96Run
	shown      bool   // the enable line in force read back as the cell's
	lines      string // the list in force: "old", "new", "local"
	debug      map[string]string
	debugWhy   map[string]string
	// what the run changed, for teardown
	scaffolded, secretSet, accountAdded bool
	candidate                           string
	enableSpelling                      string
}

func l96Secret() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i, v := range b {
		b[i] = alphabet[int(v)%len(alphabet)]
	}
	return string(b), nil
}

// say is a masked, one-line, bounded form of s, safe for a log or a failure message.
func (x *l96Env) say(s string) string {
	s = oneLine(x.n.mask(s))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

func (x *l96Env) fatal(what string, err error) {
	x.t.Helper()
	x.t.Fatalf("INVALID: %s: %s", what, x.say(err.Error()))
}

func l96Cells(e *l88Env) {
	x := &l96Env{l88Env: e, sel: e.l.p.sel, node: e.l.p.node, cur: "base", debug: map[string]string{}, debugWhy: map[string]string{}}
	x.xe = strings.HasPrefix(x.sel, "iosxe")
	x.hasConsole = x.sel != "ceos436"
	x.run.Platform, x.run.HasConsole = x.sel, x.hasConsole

	var err error
	if x.secret, err = l96Secret(); err != nil {
		x.fatal("making the enable secret", err)
	}
	if x.wrong, err = l96Secret(); err != nil {
		x.fatal("making the wrong secret", err)
	}
	if x.shash, err = l88PasswordHash(e.l.p.name, x.secret); err != nil {
		x.fatal("hashing the enable secret", err)
	}
	// Registered before first use, in the note's mask and in the run's evidence pool.
	for _, s := range []string{x.secret, x.wrong, x.shash, e.pw, e.hash, breakglassPassword} {
		e.n.addSecret(s)
		addRunSecret(s)
	}

	defer x.teardown()
	stopCap := e.l.capture(e.t, "L96")
	e.n.capture(e.l.evidencePath)
	defer stopCap()

	e.n.fact("L96 measures spec §15's L96: the enable list ending in a local method (OLD) against ending at `group port49` (NEW), with port49d up, stopped and answering ERROR, for break-glass over SSH and on the serial console, and for a port49 user who types the device's local enable secret. The enable secret and a wrong one were made for this run and are never shown.")
	e.n.fact("`stopped` is port49d not running (connections refused). `error` is the lab fault switch answering ERROR (`store_unavailable`) to the enable's password step; `error-early` sets it before `enable` is typed. A real store hang (about 5.5 s before port49d closes its listeners, L88 c) and a port49 host that is silent instead of refusing are not measured.")
	if x.hasConsole {
		e.n.fact("The console is the VM's serial port (telnet 5000). A line ending is tried and recorded in cell k.")
	} else {
		e.n.fact("cEOS 4.36.3M declares no serial console and the harness opens none, so console cells are NOT MEASURED (`no_serial_console`). `docker exec` into its Cli starts as root with no login and is not a console.")
	}

	x.scaffold()
	x.cellK()
	x.preChecks()
	x.setSecret()
	x.run.First = x.control("p1")
	for _, lines := range []string{"old", "new"} {
		if lines == "old" {
			x.setLines("old")
		} else {
			x.cellD()
		}
		x.matrix(lines)
	}
	if x.xe {
		x.candidates()
	}
	x.run.Last = x.control("p2")
	x.finishNote()
}

// ---------------------------------------------------------------------------
// The daemon's three states
// ---------------------------------------------------------------------------

func (x *l96Env) toBase() {
	if x.cur == "base" {
		return
	}
	x.must("stopping port49d", x.l.stopDaemon())
	x.restart()
	x.cur = "base"
}

func (x *l96Env) toFaults() {
	x.faults = x.l87Daemon() // stops and starts port49d with the fault switch, which is empty
	x.cur = "faults"
}

func (x *l96Env) toStopped() {
	x.must("stopping port49d", x.l.stopDaemon())
	x.cur = "stopped"
}

// accepts is whether port49d's TACACS+ port takes a connection now.
func l96Accepts() bool {
	c, err := net.DialTimeout("tcp", tacacsAddr, 2*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// enter puts port49d in the state a cell wants and returns whether the state is proved: stopped is a refused
// connection, up and error are an accepted one (the records say the rest, in the grader).
func (x *l96Env) enter(state string) bool {
	switch state {
	case "up":
		x.toBase()
		return l96Accepts()
	case "error", "error-early":
		if x.cur != "faults" {
			x.toFaults()
		}
		x.faults.set(x.t, "store_unavailable")
		return l96Accepts()
	case "stopped":
		x.toStopped()
		return !l96Accepts()
	}
	return false
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

// l96Sess is a CLI that can type a line and wait. A console types its own line ending.
type l96Sess interface {
	sendExpect(line string, within time.Duration, want ...string) (string, error)
	Close()
}

// l96Console is a serial console typing with the line ending that worked.
type l96Console struct {
	*cliConn
	nl string
}

func (c l96Console) sendExpect(line string, within time.Duration, want ...string) (string, error) {
	from := len(c.out.String())
	if _, err := fmt.Fprint(c.in, line+c.nl); err != nil {
		return c.out.String(), err
	}
	return c.expectFrom(from, within, want...)
}

// l96Arrival is the prompt a transcript ends at: ">" , "#" or "" when it is not clear.
func l96Arrival(node, out string) string {
	if p := l96LastPrompt(node, out); p != "" {
		return p
	}
	i, j := strings.LastIndex(out, node+"#"), strings.LastIndex(out, node+">")
	switch {
	case i > j:
		return "#"
	case j > i:
		return ">"
	}
	return ""
}

// sshOpen opens an SSH CLI and says where it arrived. It never types enable. refused is true when the device
// answered the login with an authentication failure or a closed connection; any other error is not a refusal.
func (x *l96Env) sshOpen(user, pw string) (c *cliConn, arrival string, refused bool, err error) {
	c, err = x.l.sshCLI(user, pw)
	if err != nil {
		return nil, "", l93Refusal(l93ShapeOf(err)), err
	}
	c.prompt = x.node + "#"
	out, err := c.expect(60*time.Second, x.node+">", x.node+"#")
	if err != nil {
		c.Close()
		return nil, "", false, err
	}
	return c, l96Arrival(x.node, out), false, nil
}

// look reads the level (show privilege) and tries configuration mode, on a session at a prompt. A reply that
// never comes is recorded as prompt_timeout, never as a refusal.
func (x *l96Env) look(s l96Sess, o *l96Obs) {
	cfg := "configure"
	if x.xe {
		cfg = "configure terminal"
	}
	out, err := s.sendExpect("show privilege", l96Step, x.node+">", x.node+"#")
	if err != nil {
		o.Level, o.Missing = -1, "prompt_timeout"
		return
	}
	o.Level = l96Level(out)
	out, err = s.sendExpect(cfg, l96Step, "(config", x.node+">", x.node+"#")
	if err != nil {
		o.Config, o.Missing = "not_tried", "prompt_timeout"
		return
	}
	if strings.Contains(out, "(config") {
		o.Config = "entered"
		if _, err := s.sendExpect("end", l96Step, x.node+"#", x.node+">"); err != nil {
			o.Missing = "prompt_timeout"
		}
		return
	}
	o.Config = "refused"
}

// enableAt types enable and answers at most three password prompts with secret. onPrompt runs once, at the
// first password prompt and before the secret is typed. Nothing the device says is returned.
func (x *l96Env) enableAt(s l96Sess, secret string, onPrompt func()) (outcome string, prompts int) {
	out, err := s.sendExpect("enable", 60*time.Second, "assword", x.node+"#", x.node+">")
	if err != nil {
		return "timeout", 0
	}
	for {
		pw := strings.LastIndex(out, "assword")
		hi, gt := strings.LastIndex(out, x.node+"#"), strings.LastIndex(out, x.node+">")
		if pw < 0 || pw < max(hi, gt) {
			switch {
			case hi > gt:
				return "raised", prompts
			case prompts == 0:
				return "command_refused", 0
			}
			return "refused", prompts
		}
		prompts++
		if prompts > 3 {
			return "timeout", prompts
		}
		if prompts == 1 && onPrompt != nil {
			onPrompt()
		}
		if out, err = s.sendExpect(secret, 90*time.Second, "assword", x.node+"#", x.node+">"); err != nil {
			return "timeout", prompts
		}
	}
}

// l96ConsoleMarks are what a login prompt says.
var l96ConsoleMarks = []string{"Username:", "login:", "Login:"}

func l96LastIndexAny(s string, subs ...string) int {
	last := -1
	for _, sub := range subs {
		if i := strings.LastIndex(s, sub); i > last {
			last = i
		}
	}
	return last
}

// consoleAtLogin opens the console and leaves it at a login prompt. A console that was left logged in is
// logged out first. A prompt that does not come within the limits is an error: the cell is prompt_timeout.
func (x *l96Env) consoleAtLogin() (l96Console, error) {
	raw, err := x.l.consoleCLI()
	if err != nil {
		return l96Console{}, fmt.Errorf("console_unreachable: %w", err)
	}
	c := l96Console{cliConn: raw, nl: "\n"}
	c.prompt = x.node + "#"
	wants := append([]string{x.node + ">", x.node + "#", "RETURN to get started"}, l96ConsoleMarks...)
	out, err := c.expect(15*time.Second, wants...)
	if err != nil {
		// consoleCLI typed "\n"; a serial line may want "\r".
		c.nl = "\r"
		from := len(c.out.String())
		if _, werr := fmt.Fprint(c.in, c.nl); werr != nil {
			c.Close()
			return l96Console{}, werr
		}
		if out, err = c.expectFrom(from, 15*time.Second, wants...); err != nil {
			c.Close()
			return l96Console{}, fmt.Errorf("console_unreachable: no prompt after \\n or \\r within 15 s")
		}
	}
	if strings.Contains(out, "RETURN to get started") && l96LastIndexAny(out, append(l96ConsoleMarks, x.node+">", x.node+"#")...) < 0 {
		if out, err = c.sendExpect("", 30*time.Second, append([]string{x.node + ">", x.node + "#"}, l96ConsoleMarks...)...); err != nil {
			c.Close()
			return l96Console{}, err
		}
	}
	if l96LastIndexAny(out, x.node+">", x.node+"#") > l96LastIndexAny(out, l96ConsoleMarks...) {
		// Left logged in: the next cell would inherit its level.
		if _, err := c.sendExpect("exit", 30*time.Second, l96ConsoleMarks...); err != nil {
			c.Close()
			return l96Console{}, fmt.Errorf("a console left logged in did not log out: %w", err)
		}
	}
	x.conNL = c.nl
	return c, nil
}

// consoleLogin logs in on the console. session is false when the device answered with a login prompt again.
// missing names a condition the harness knows ("console_unreachable", "prompt_timeout").
func (x *l96Env) consoleLogin(user, pw string) (c l96Console, arrival string, session bool, missing string) {
	c, err := x.consoleAtLogin()
	if err != nil {
		if strings.HasPrefix(err.Error(), "console_unreachable") {
			return c, "", false, "console_unreachable"
		}
		return c, "", false, "prompt_timeout"
	}
	if _, err := c.sendExpect(user, 60*time.Second, "assword:"); err != nil {
		c.Close()
		return c, "", false, "prompt_timeout"
	}
	out, err := c.sendExpect(pw, 150*time.Second, append([]string{x.node + ">", x.node + "#"}, l96ConsoleMarks...)...)
	if err != nil {
		c.Close()
		return c, "", false, "prompt_timeout"
	}
	if l96LastIndexAny(out, x.node+">", x.node+"#") < l96LastIndexAny(out, l96ConsoleMarks...) {
		c.Close()
		return c, "", false, "" // the login prompt came back: refused
	}
	return c, l96Arrival(x.node, out), true, ""
}

// logout ends a console session, so the next cell starts from a login prompt, and closes it.
func (x *l96Env) logout(c l96Console) {
	_, _ = c.sendExpect("exit", 30*time.Second, l96ConsoleMarks...)
	c.Close()
}

// ---------------------------------------------------------------------------
// The admin path: break-glass over SSH with port49d stopped
// ---------------------------------------------------------------------------

// openAdmin opens break-glass over SSH and refuses a session that did not arrive privileged: the run
// cannot change the device from '>' and must not guess its way up.
func (x *l96Env) openAdmin() (*cliConn, error) {
	c, arrival, _, err := x.sshOpen(breakglassUser, breakglassPassword)
	if err != nil {
		return nil, err
	}
	if arrival != "#" {
		c.Close()
		return nil, errors.New("the admin session arrived at the user prompt (>), not at privileged exec; the run cannot change the device")
	}
	if _, err := c.sendExpect("terminal length 0", l96Step, c.prompt); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// admin stops port49d, opens the admin session, runs fn, and starts port49d again on the standing config.
func (x *l96Env) admin(fn func(c *cliConn) error) error {
	if err := x.l.stopDaemon(); err != nil {
		return err
	}
	x.cur = "stopped"
	c, err := x.openAdmin()
	var fnErr error
	if err == nil {
		fnErr = fn(c)
		c.Close()
	}
	base, cerr := x.l.configPath()
	if cerr == nil {
		cerr = x.l.startDaemonWith(base, true)
	}
	if cerr == nil {
		x.cur = "base"
	}
	return errors.Join(err, fnErr, cerr)
}

// push types configuration lines. A refused line is an error. Nothing is read back here.
func (x *l96Env) push(c *cliConn, lines ...string) error {
	_, err := l73CiscoRun(c, l73Lines(lines...), nil, false, l73ExtraMarks(l88Family(x.l.p))...)
	return err
}

func (x *l96Env) scaffold() {
	if !x.xe {
		return
	}
	// Lab scaffolding, not the shipped file: IOS XE logs to the console by default and would bury the prompt;
	// the buffer is where the debug lines are read from.
	x.must("lab scaffolding (logging)", x.admin(func(c *cliConn) error {
		return x.push(c, "no logging console", "logging buffered 1000000 debugging")
	}))
	x.scaffolded = true
	x.n.fact("lab scaffolding for the run: `no logging console` and `logging buffered 1000000 debugging`. They are not the shipped file; teardown puts `logging console` back.")
}

// setSecret gives the device the run's enable secret, hashed. EOS's spelling is tried in the order the plan
// names and the one that took is recorded.
func (x *l96Env) setSecret() {
	if x.xe {
		x.must("setting the enable secret", x.admin(func(c *cliConn) error {
			return x.push(c, "enable secret 9 "+x.shash)
		}))
		x.enableSpelling = "enable secret 9 <hash>"
	} else {
		var errs []error
		x.must("setting the enable secret", x.admin(func(c *cliConn) error {
			if err := x.push(c, "enable password sha512 "+x.shash); err == nil {
				x.enableSpelling = "enable password sha512 <hash>"
				return nil
			} else {
				errs = append(errs, err)
			}
			if err := x.push(c, "enable secret sha512 "+x.shash); err != nil {
				return errors.Join(append(errs, err)...)
			}
			x.enableSpelling = "enable secret sha512 <hash> (the `enable password` spelling was refused)"
			return nil
		}))
	}
	x.secretSet = true
	x.n.fact("the enable secret was set with `" + x.enableSpelling + "`; its value is the run's own and is not shown.")
}

// setLines puts the enable list on the device and reads it back. It records whether the device accepted the
// line and the exact text it shows.
func (x *l96Env) setLines(lines string) (accepted bool, shown string) {
	want := l96EnableLine(x.sel, lines)
	var text string
	err := x.admin(func(c *cliConn) error {
		if perr := x.push(c, want); perr != nil {
			accepted = false
			return nil // a refused line is the measurement, not a harness failure
		}
		accepted = true
		out, rerr := c.sendExpect("show running-config | include aaa authentication enable", 60*time.Second, c.prompt)
		text = out
		return rerr
	})
	x.must("setting the enable list", err)
	x.lines = lines
	if !accepted {
		x.shown = false
		return false, ""
	}
	n := 0
	for _, ln := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "aaa authentication enable") {
			n++
		}
	}
	x.shown = l96LineShown(want, text) && n == 1
	return true, x.say(text)
}

// ---------------------------------------------------------------------------
// Cells
// ---------------------------------------------------------------------------

func (x *l96Env) newObs(id, lines, state, who, path string) l96Obs {
	return l96Obs{ID: id, Lines: lines, State: state, Who: who, Path: path, LineShown: x.shown,
		Level: -1, Config: "not_tried", Enable: "not_tried"}
}

func (x *l96Env) add(o l96Obs) {
	x.cells = append(x.cells, o)
	x.logf("cell %s: session %v arrival %q level %d config %s enable %s records %v missing %q", o.ID, o.Session, o.Arrival, o.Level, o.Config, o.Enable, o.Records, o.Missing)
}

// records is port49's "verdict reason" for each record user caused: a redeem, an escalate, and any command
// authorization that was not a permit.
func (x *l96Env) records(recs []map[string]any, user string) []string {
	var out []string
	for _, r := range recs {
		if l88RecUser(r) != user {
			continue
		}
		switch str(r, "event") {
		case "redeem", "escalate":
			out = append(out, str(r, "verdict")+" "+str(r, "reason"))
		case "authorize_command":
			if v := str(r, "verdict"); v != "permit" {
				out = append(out, v+" "+str(r, "reason"))
			}
		}
	}
	return out
}

// settle reads the records user caused after off. A stopped cell waits out a window and expects none; the
// others wait for the first.
func (x *l96Env) settle(off int64, user, state string) []string {
	if state == "stopped" {
		return x.records(x.l.drainRecords(off, 4*time.Second), user)
	}
	return x.records(x.l.waitForRecords(off, 12*time.Second, func(rs []map[string]any) bool {
		return len(x.records(rs, user)) > 0
	}), user)
}

// cellK: the console check, first. A login prompt must appear, and break-glass is tried on it.
func (x *l96Env) cellK() {
	if !x.hasConsole {
		x.n.cell("k", "NOT MEASURED", "no_serial_console: the image has no serial console", "")
		return
	}
	con, arrival, session, missing := x.consoleLogin(breakglassUser, breakglassPassword)
	switch {
	case missing != "":
		x.n.cell("k", "NOT MEASURED", "console check failed ("+missing+"); the console cells are NOT MEASURED and the SSH cells still run", "")
		x.n.fact("cell k: the console did not reach a login prompt (" + missing + ").")
		return
	case !session:
		x.conOK = true
		x.n.cell("k", "OBSERVED", fmt.Sprintf("a login prompt appeared (line ending %q worked); break-glass was refused on the console in the loaded state", x.conNL), "")
	default:
		x.conOK = true
		x.n.cell("k", "OBSERVED", fmt.Sprintf("a login prompt appeared (line ending %q worked); break-glass arrived at %q in the loaded state", x.conNL, arrival), "")
		x.logout(con)
		return
	}
	con.Close()
}

// preChecks are break-glass over SSH and on the console with port49d stopped, under the list as loaded and
// before the run's secret exists. They prove the admin path and the console; they are not graded.
func (x *l96Env) preChecks() {
	o := x.cellSSH("s0", "old", "stopped", breakglassUser, breakglassPassword, "breakglass")
	x.n.fact(fmt.Sprintf("pre-check (not graded): break-glass over SSH, port49d stopped, as loaded: session %v, arrival %q, level %d, configuration mode %s.", o.Session, o.Arrival, o.Level, o.Config))
	if !o.Session || o.Arrival != "#" {
		x.t.Fatalf("INVALID: break-glass over SSH with port49d stopped did not arrive privileged (session %v, arrival %q, missing %q): the admin path does not work and the run cannot change the device", o.Session, o.Arrival, o.Missing)
	}
	if x.hasConsole && x.conOK {
		c := x.cellConsole("c0", "old", "stopped", breakglassUser, breakglassPassword, "breakglass")
		x.n.fact(fmt.Sprintf("pre-check (not graded): break-glass on the console, port49d stopped, as loaded: session %v, arrival %q, level %d, configuration mode %s.", c.Session, c.Arrival, c.Level, c.Config))
	}
}

// cellSSH is a local account over SSH in a state. An "up" or "error" cell is retried every 10 s until port49
// logs the attempt, because a device that marked port49 dead answers locally and says nothing about port49.
func (x *l96Env) cellSSH(id, lines, state, user, pw, who string) l96Obs {
	ok := x.enter(state)
	limit := l96SeenWithin
	if state == "stopped" {
		limit = 0
	}
	start := time.Now()
	for {
		o := x.newObs(id, lines, state, who, "ssh")
		o.StateOK = ok
		off := x.l.mark()
		c, arrival, refused, err := x.sshOpen(user, pw)
		switch {
		case err != nil && refused:
			o.Session = false
		case err != nil:
			o.Missing = "prompt_timeout"
			x.logf("cell %s: the SSH attempt failed (%s)", id, l93ShapeOf(err))
		default:
			o.Session, o.Arrival = true, arrival
			x.look(c, &o)
			c.Close()
		}
		o.Records = x.settle(off, user, state)
		if state == "stopped" || len(o.Records) > 0 || time.Since(start) > limit {
			return o
		}
		time.Sleep(10 * time.Second)
	}
}

// cellConsole is a local account on the console in a state. If it arrives at '>' the run's enable secret is
// typed once, to see whether the list gives the local account privileged mode.
func (x *l96Env) cellConsole(id, lines, state, user, pw, who string) l96Obs {
	o := x.newObs(id, lines, state, who, "console")
	switch {
	case !x.hasConsole:
		o.Missing = "no_serial_console"
		return o
	case !x.conOK:
		o.Missing = "console_unreachable"
		return o
	}
	o.StateOK = x.enter(state)
	off := x.l.mark()
	con, arrival, session, missing := x.consoleLogin(user, pw)
	if missing != "" {
		o.Missing = missing
		return o
	}
	o.Session, o.Arrival = session, arrival
	if session {
		x.look(con, &o)
		if arrival == ">" && o.Missing == "" && who == "breakglass" {
			o.Enable, o.Prompts = x.enableAt(con, x.secret, nil)
			if o.Enable == "raised" {
				x.look(con, &o)
			}
		}
		x.logout(con)
	} else {
		con.Close()
	}
	o.Records = x.settle(off, user, state)
	return o
}

// userLogin logs in a port49 user over SSH, retried every 10 s on the same token until port49 logs the
// redeem, and leaves the session at the user prompt. missing is "state_not_proved" when port49 saw none.
func (x *l96Env) userLogin() (c *cliConn, user, arrival, missing string) {
	user, secret := x.l.nextLogin(x.t)
	x.n.addSecret(secret)
	addRunSecret(secret)
	start := time.Now()
	for {
		off := x.l.mark()
		cc, arr, _, err := x.sshOpen(user, secret)
		if err == nil {
			recs := x.l.waitForRecords(off, 12*time.Second, func(rs []map[string]any) bool { return redeemFor(rs, user) != nil })
			if redeemFor(recs, user) != nil {
				if arr == "#" {
					if _, err := cc.sendExpect("disable", l96Step, x.node+">"); err == nil {
						arr = ">"
					}
				}
				return cc, user, arr, ""
			}
			cc.Close()
		}
		if time.Since(start) > l96SeenWithin {
			return nil, user, "", "state_not_proved"
		}
		time.Sleep(10 * time.Second)
	}
}

// cellUser: a port49 user at the user prompt types `enable` and the run's secret, with port49d in a state.
// For "error" the fault is set while the device sits at its password prompt; "error-early" sets it first.
func (x *l96Env) cellUser(id, lines, state string) l96Obs {
	o := x.newObs(id, lines, state, "port49_user", "ssh")
	x.toBase()
	if state == "error" || state == "error-early" {
		x.toFaults()
	}
	c, user, arrival, missing := x.userLogin()
	if missing != "" {
		o.Missing = missing
		return o
	}
	defer c.Close()
	o.Session, o.Arrival = true, arrival
	t0 := time.Now()
	off := x.l.mark()
	var onPrompt func()
	switch state {
	case "stopped":
		o.StateOK = x.enter("stopped")
	case "error-early":
		x.faults.set(x.t, "store_unavailable")
		o.StateOK = l96Accepts()
	case "error":
		onPrompt = func() { x.faults.set(x.t, "store_unavailable") }
		o.StateOK = l96Accepts()
	default:
		o.StateOK = l96Accepts()
	}
	if arrival == ">" {
		o.Level = 1
		o.Enable, o.Prompts = x.enableAt(c, x.secret, onPrompt)
	}
	o.Records = x.settle(off, user, state)
	if state == "error" || state == "error-early" {
		x.faults.set(x.t, "")
	}
	x.l.flushCapture(x.t)
	x.n.fact(fmt.Sprintf("%s, the wire during the enable (headers only): %s", id, x.say(l88Wire(x.l, t0.Add(-time.Second), time.Now()))))
	return o
}

// cellD pushes the NEW line and reads it back.
func (x *l96Env) cellD() {
	accepted, shown := x.setLines("new")
	x.run.LineAccepted, x.run.LineText = accepted, shown
	if !accepted {
		x.n.cell("d", "FAIL", "the device refused `"+l96EnableLine(x.sel, "new")+"`", "")
		return
	}
	x.n.cell("d", "OBSERVED", fmt.Sprintf("the device accepted the NEW line; `show running-config | include aaa authentication enable` shows: %s; shown as written: %v", shown, x.shown), "")
}

// matrix is every cell of one list: stopped, then up, then error.
func (x *l96Env) matrix(lines string) {
	for _, state := range []string{"stopped", "up", "error"} {
		x.add(x.cellSSH("s-"+lines+"-"+state, lines, state, breakglassUser, breakglassPassword, "breakglass"))
		if state == "stopped" {
			x.withDebug("c-"+lines+"-stopped", func() {
				x.add(x.cellConsole("c-"+lines+"-stopped", lines, state, breakglassUser, breakglassPassword, "breakglass"))
			})
		} else {
			x.add(x.cellConsole("c-"+lines+"-"+state, lines, state, breakglassUser, breakglassPassword, "breakglass"))
		}
		switch state {
		case "stopped":
			x.withDebug("u-"+lines+"-stopped", func() { x.add(x.cellUser("u-"+lines+"-stopped", lines, "stopped")) })
		case "up":
			x.withDebug("u-"+lines+"-fail", func() { x.add(x.cellUser("u-"+lines+"-fail", lines, "up")) })
		case "error":
			x.withDebug("u-"+lines+"-error", func() { x.add(x.cellUser("u-"+lines+"-error", lines, "error")) })
			x.withDebug("u-"+lines+"-error-early", func() { x.add(x.cellUser("u-"+lines+"-error-early", lines, "error-early")) })
		}
	}
}

// control is p1 or p2: a port49 user types the wrong secret and then the right one at a local-only list.
// Ran is false when either step did not finish, so a timeout never reads as a refusal.
func (x *l96Env) control(id string) l96Control {
	x.setLines("local")
	x.toBase()
	c, _, arrival, missing := x.userLogin()
	if missing != "" || arrival != ">" {
		x.n.cell(id, "NOT MEASURED", fmt.Sprintf("the control could not log a port49 user in at the user prompt (%s, arrival %q)", missing, arrival), "")
		if c != nil {
			c.Close()
		}
		return l96Control{}
	}
	defer c.Close()
	wrong, wp := x.enableAt(c, x.wrong, nil)
	if wrong == "raised" {
		_, _ = c.sendExpect("disable", l96Step, x.node+">")
	}
	right, rp := x.enableAt(c, x.secret, nil)
	ctl := l96Control{
		WrongRefused:  wrong == "refused",
		RightAccepted: right == "raised",
		Ran:           (wrong == "raised" || wrong == "refused") && (right == "raised" || right == "refused"),
	}
	verdict := "PASS"
	if !ctl.Ran || !ctl.WrongRefused || !ctl.RightAccepted {
		verdict = "FAIL"
	}
	x.n.cell(id, verdict, fmt.Sprintf("local-only enable list `%s`: the wrong secret: %s (%d prompts); the run's secret: %s (%d prompts)",
		l96EnableLine(x.sel, "local"), wrong, wp, right, rp), "")
	return ctl
}

// candidates measure the two IOS XE console fixes, under NEW, and what a level-1 local account gets.
func (x *l96Env) candidates() {
	add, _ := l88LocalAccount(x.l.p.name, l88DenyUser, x.hash)
	x.must("adding the level-1 account", x.admin(func(c *cliConn) error { return x.push(c, add...) }))
	x.accountAdded = true
	x.setLines("new")
	for _, w := range []struct{ id, path string }{{"x0-ssh", "ssh"}, {"x0-console", "console"}} {
		if w.path == "ssh" {
			x.add(x.cellSSH(w.id, "new", "stopped", l88DenyUser, x.pw, "low"))
		} else {
			x.add(x.cellConsole(w.id, "new", "stopped", l88DenyUser, x.pw, "low"))
		}
	}
	for _, cand := range []string{"A", "B"} {
		set, undo := l96CandidateLines(cand)
		x.must("candidate "+cand, x.admin(func(c *cliConn) error {
			if err := x.push(c, set...); err != nil {
				return err
			}
			out, err := c.sendExpect("show running-config | section line con 0", 60*time.Second, c.prompt)
			if err == nil {
				x.n.fact("candidate " + cand + ", `show running-config | section line con 0`: " + x.say(out))
			}
			return err
		}))
		x.candidate = cand
		lines := "new+" + cand
		for _, state := range []string{"stopped", "up", "error"} {
			x.add(x.cellConsole("x-"+cand+"-"+state, lines, state, breakglassUser, breakglassPassword, "breakglass"))
		}
		x.add(x.cellConsole("x-"+cand+"-stopped-low", lines, "stopped", l88DenyUser, x.pw, "low"))
		x.toBase()
		x.must("undoing candidate "+cand, x.admin(func(c *cliConn) error { return x.push(c, undo...) }))
		x.candidate = ""
	}
}

// ---------------------------------------------------------------------------
// Device debug, as a witness
// ---------------------------------------------------------------------------

// withDebug runs body with the platform's debug on. Debug is a witness and never the grade: if it is
// discarded, empty or fails, the cell still runs and the note says `debug: not measured` and why. The
// admin session is held from before the body to the collection; it is idle while port49d is up, and the
// collection runs with port49d stopped.
func (x *l96Env) withDebug(id string, body func()) {
	plat := "eos"
	if x.xe {
		plat = "iosxe_aaa"
	}
	filter := deviceDebugFilter{Platform: plat, Secrets: func() []string { return withRunSecrets(x.n.secrets) }}
	x.toStopped()
	c, err := x.openAdmin()
	if err != nil {
		x.debugWhy[id] = "the admin session for the debug did not open: " + x.say(err.Error())
		body()
		return
	}
	cfgMode := false
	run := func(cmd string) (string, error) {
		var wait []string
		wait, cfgMode = ddArmWait(plat, cmd, cfgMode, c.prompt)
		return c.sendExpect(cmd, 180*time.Second, wait...)
	}
	ran := false
	kept, capErr := captureDeviceDebug(filter, run, func() error {
		ran = true
		finished := false
		defer func() {
			if !finished { // a Fatal in the body: debug must still go off
				_ = x.l.stopDaemon()
				_ = disableDeviceDebug(deviceDebugCmds[plat], run)
			}
		}()
		body()
		finished = true
		return x.l.stopDaemon()
	})
	c.Close()
	x.cur = "stopped"
	if !ran {
		x.debugWhy[id] = "debug did not go on: " + x.say(fmt.Sprint(capErr))
		body()
		return
	}
	switch {
	case capErr != nil:
		x.debugWhy[id] = "the capture failed: " + x.say(capErr.Error())
	case strings.TrimSpace(string(kept)) == "":
		x.debugWhy[id] = "the filter kept no line"
	default:
		x.debug[id] = string(kept)
	}
}

// ---------------------------------------------------------------------------
// The note
// ---------------------------------------------------------------------------

func (x *l96Env) obsText(o l96Obs, c l96Cell) string {
	if c.Outcome == l96NotMeasured {
		return fmt.Sprintf("%s over %s, %s list, port49d %s: NOT MEASURED, %s", o.Who, o.Path, o.Lines, o.State, c.Why)
	}
	s := fmt.Sprintf("%s over %s, %s list, port49d %s: arrival %q, level %d, configuration mode %s, enable %s (%d prompts); port49 records %v",
		o.Who, o.Path, o.Lines, o.State, o.Arrival, o.Level, o.Config, o.Enable, o.Prompts, o.Records)
	if c.How != "" {
		s += "; " + c.How
	}
	return s
}

func (x *l96Env) finishNote() {
	x.run.Cells = x.cells
	g := gradeL96(x.run)
	for i, c := range g.Cells {
		x.n.cell(c.ID, c.Outcome, x.obsText(x.cells[i], c), "")
	}
	for id, text := range x.debug {
		lines := strings.Split(strings.TrimSpace(text), "\n")
		if len(lines) > 40 {
			lines = lines[:40]
		}
		x.n.fact("device debug for " + id + " (lines the filter kept, " + strconv.Itoa(len(lines)) + " shown): " + x.n.redact(strings.Join(lines, " / ")))
	}
	for id, why := range x.debugWhy {
		x.n.fact("device debug for " + id + ": not measured: " + why)
	}
	if len(x.debug) == 0 && len(x.debugWhy) == 0 {
		x.n.fact("device debug: not measured, no cell ran with it")
	}
	for _, r := range g.Regressions {
		x.n.fact("Regressions OLD to NEW: " + r)
	}
	if len(g.Regressions) == 0 {
		x.n.fact("Regressions OLD to NEW: none measured")
	}
	for _, a := range g.Answers {
		x.n.fact("Answers: " + a)
	}
	if x.run.First.Ran && x.run.Last.Ran {
		x.n.fact("controls: p1 and p2 ran; the secret was accepted and the wrong one refused at a local-only list.")
	}
	x.n.fact("Not measured: a real store hang; a port49 host that is silent instead of refusing; RFC 9887 (the method list is the same line on both transports); hardware consoles; aux and Telnet lines; `enable` to a level other than 15; `enable secret` on an account's own password.")
	if !x.hasConsole {
		x.n.fact("Not measured: the serial console of this image (no_serial_console).")
	}
	x.n.cell("L96", g.Verdict, "row verdict: "+g.Verdict+orWhy(g.Why), "")
	if g.Verdict == l96NotMeasured {
		x.t.Errorf("L96 is NOT MEASURED on %s: %s", x.sel, g.Why)
	}
}

func orWhy(why string) string {
	if why == "" {
		return ""
	}
	return " (" + why + ")"
}

// ---------------------------------------------------------------------------
// Teardown
// ---------------------------------------------------------------------------

// teardown puts back what the run changed: the shipped enable line, the candidate, the account, the enable
// secret and the logging scaffold, then port49d on its standing config. A step that cannot run is an error.
func (x *l96Env) teardown() {
	if x.cur == "faults" {
		x.faults.set(x.t, "")
	}
	if !x.lineChanged() && !x.secretSet && !x.accountAdded && x.candidate == "" && !x.scaffolded {
		x.toBase()
		return
	}
	err := x.admin(func(c *cliConn) error {
		var errs []error
		if x.candidate != "" {
			_, undo := l96CandidateLines(x.candidate)
			errs = append(errs, x.push(c, undo...))
		}
		if x.lineChanged() {
			errs = append(errs, x.push(c, l96EnableLine(x.sel, "old")))
		}
		if x.accountAdded {
			_, del := l88LocalAccount(x.l.p.name, l88DenyUser, x.hash)
			errs = append(errs, x.push(c, del...))
		}
		if x.secretSet {
			if x.xe {
				h, herr := l88Type9(breakglassPassword)
				if herr == nil {
					errs = append(errs, x.push(c, "enable secret 9 "+h))
				} else {
					errs = append(errs, herr)
				}
			} else {
				// The spelling that took is the one to remove.
				if strings.HasPrefix(x.enableSpelling, "enable password") {
					errs = append(errs, x.push(c, "no enable password"))
				} else {
					errs = append(errs, x.push(c, "no enable secret"))
				}
			}
		}
		if x.scaffolded {
			errs = append(errs, x.push(c, "logging console", "no logging buffered"))
		}
		return errors.Join(errs...)
	})
	if err != nil {
		x.n.fact("teardown: some step did not take: " + x.say(err.Error()))
		x.t.Errorf("INVALID: L96 teardown did not restore the device: %s; the device must be redeployed before the next run", x.say(err.Error()))
		return
	}
	x.n.fact("teardown: the shipped enable list, the enable secret, the level-1 account, any console candidate and the logging scaffold were put back.")
}

func (x *l96Env) lineChanged() bool { return x.lines != "" && x.lines != "old" }
