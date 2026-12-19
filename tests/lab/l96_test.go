//go:build lab

package lab

import (
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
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

// l96CaptureName is the capture's name before the platform: capture() adds "-<platform>.pcap". The evidence file
// and the note's Capture: line take it from there.
// An opt-in image shares its platform's name with the default row's (iosxe1718 and iosxe are both cisco_iosxe), so
// it carries its selector, as L88's capName does; the default platforms keep the committed names.
func l96CaptureName(sel string) string {
	if optInPlatforms[sel] {
		return "L96-" + sel
	}
	return "L96"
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
		if l96SkipAfterNote != "" && !t.Failed() {
			t.Skip(l96SkipAfterNote)
		}
	})
}

// l96SkipAfterNote is set by finishNote for an image with no serial console whose row is NOT MEASURED: a result
// `go test` reports as a skip, not a failure, once the note has been written.
var l96SkipAfterNote string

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
	// halt is why the run can no longer change the device ("admin_path_lost"). Every later cell is NOT MEASURED
	// with it, and the note is still written with what was measured before.
	halt string
	// enableDenied is set by settle: port49 denied the user's `enable` command (not any other command).
	enableDenied bool
	// curID is the cell being run, for the device's words in the note.
	curID string
	// candMissing is why the cells of the candidate in force cannot be graded ("candidate_not_shown",
	// "previous_candidate_not_undone"); undoBad is set when a candidate's undo could not be read back.
	candMissing, undoBad string
	// levelTail is the bytes after the last `show privilege`; recordRefusals makes consoleLogin put a refused login's
	// words in the note (L97).
	levelTail      string
	recordRefusals bool
	// helpTexts holds what each `?` question of helpFor answered, by question (L97 reads the method words from it).
	helpTexts map[string]string
	// s0Off is set while L97's fresh-device pass has the console's login list and its `login authentication CONSOLE`
	// off the device; teardown puts them back.
	s0Off bool
	// sessionRecords makes records() count authorize_session events too (L97: the old order's cells hear of the console
	// session through them); l97Proof makes a local console cell prove the router was using port49 on both sides.
	sessionRecords, l97Proof bool
	// routedState and routedAt are the last proof of the router using port49, reused for a cell that follows at once.
	routedState string
	routedAt    time.Time
	// deadline is the test's deadline (zero without one): no cell starts within l97StopBeforeEnd of it. proofGate gives
	// a state up when its proof failed twice in a row.
	deadline  time.Time
	proofGate l97ProofGate
	// faultOn is whether enter has the store fault on; the proof is dropped only when it changes.
	faultOn bool
}

// haltRun records that the admin path is gone. The run goes on to the note: it measures nothing more on the device.
func (x *l96Env) haltRun(reason string, err error) {
	if x.halt == "" {
		x.halt = reason
		x.n.fact("the run stopped changing the device: " + reason + ": " + x.say(fmt.Sprint(err)) + ". Every later cell is NOT MEASURED with this reason.")
	}
	x.logf("halt %s: %s", reason, x.say(fmt.Sprint(err)))
}

// skip is a cell that was not run because the run halted.
func (x *l96Env) skip(id, lines, state, who, path string) l96Obs {
	o := x.newObs(id, lines, state, who, path)
	o.Missing = x.halt
	return o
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

// newL96Env makes a run's environment: the enable secret S, a wrong one W and S's hash, all registered in the note's
// mask and the run's evidence pool before first use. L97 runs on it too.
func newL96Env(e *l88Env) *l96Env {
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
	return x
}

func l96Cells(e *l88Env) {
	x := newL96Env(e)

	defer x.teardown()
	stopCap := e.l.capture(e.t, l96CaptureName(x.sel))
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
	if x.hasConsole {
		x.candidates()
	}
	x.run.Last = x.control("p2")
	x.finishNote()
}

// ---------------------------------------------------------------------------
// The daemon's three states
// ---------------------------------------------------------------------------

// A port49d that will not stop or start is a fault of the lab host. It halts the run like a lost admin path, so
// the note is still written and names it as the reason the rest was not measured.
func (x *l96Env) daemonFailed(what string, err error) {
	x.haltRun("port49d_not_controllable", fmt.Errorf("%s: %w", what, err))
}

func (x *l96Env) toBase() {
	if x.cur == "base" {
		return
	}
	x.l97Forget()
	if err := x.l.stopDaemon(); err != nil {
		x.daemonFailed("stopping port49d", err)
		return
	}
	base, err := x.l.configPath()
	if err == nil {
		err = x.l.startDaemonWith(base, true)
	}
	if err != nil {
		x.daemonFailed("starting port49d", err)
		return
	}
	x.cur = "base"
}

// toFaults restarts port49d with the fault switch (l87Daemon's steps, returning an error instead of Fatal).
func (x *l96Env) toFaults() {
	x.l97Forget()
	err := x.l.stopDaemon()
	var base string
	if err == nil {
		base, err = x.l.configPath()
	}
	var raw []byte
	if err == nil {
		raw, err = os.ReadFile(base)
	}
	var dir string
	if err == nil {
		dir, err = labPrivateSub("l87")
	}
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	f := l87Faults{path: filepath.Join(dir, "fault")}
	if err == nil {
		err = os.WriteFile(f.path, []byte("\n"), 0o600)
	}
	var cfg string
	if err == nil {
		cfg, err = l73AddAfter(string(raw), "lab:", "  fault_file: "+f.path)
	}
	cfgPath := filepath.Join(dir, "port49d-l87.yaml")
	if err == nil {
		err = os.WriteFile(cfgPath, []byte(cfg), 0o600)
	}
	if err == nil {
		err = x.l.startDaemonWith(cfgPath, true)
	}
	if err != nil {
		x.daemonFailed("starting port49d with the fault switch", err)
		return
	}
	x.faults, x.cur = f, "faults"
}

func (x *l96Env) toStopped() {
	x.l97Forget()
	if err := x.l.stopDaemon(); err != nil {
		x.daemonFailed("stopping port49d", err)
		return
	}
	x.cur = "stopped"
}

// l96AcceptsFn is set by a test of the harness itself that plays port49d; nil in every real run.
var l96AcceptsFn func() bool

// l96SSHPromptWait is how long an SSH session is given to show its first prompt.
var l96SSHPromptWait = 60 * time.Second

// l96ConsoleWake is how long a silent console is given before the line ending is changed.
var l96ConsoleWake = 15 * time.Second

// accepts is whether port49d's TACACS+ port takes a connection now.
func l96Accepts() bool {
	if l96AcceptsFn != nil {
		return l96AcceptsFn()
	}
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
		return x.halt == "" && l96Accepts()
	case "error", "error-early":
		if x.cur != "faults" {
			x.toFaults()
		}
		if x.halt != "" {
			return false
		}
		if !x.faultOn {
			x.l97Forget() // the fault switch changes now; while it stays on, what a proof showed still stands
		}
		x.faultOn = true
		x.faults.set(x.t, "store_unavailable")
		return l96Accepts()
	case "stopped":
		x.toStopped()
		return x.halt == "" && !l96Accepts()
	}
	return false
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

// l96Sess is a CLI that can type a line and wait. A console types its own line ending.
type l96Sess interface {
	l96Typer
	sendExpect(line string, within time.Duration, want ...string) (string, error)
	Close()
}

// l96Console is a serial console typing with the line ending that worked.
type l96Console struct {
	*cliConn
	nl string
}

func (c l96Console) send(line string) error {
	_, err := fmt.Fprint(c.in, line+c.nl)
	return err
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

// sshOpen opens an SSH CLI and says where it arrived. It never types enable. kind says why it did not open:
// "refused" (an authentication failure, and nothing else), "dropped" (a handshake EOF or reset, which a busy
// sshd also does), "timeout" or "other".
func (x *l96Env) sshOpen(user, pw string) (c *cliConn, arrival, kind string, err error) {
	c, err = x.l.sshCLI(user, pw)
	if err != nil {
		return nil, "", l96SSHKind(err.Error()), err
	}
	c.prompt = x.node + "#"
	out, err := c.expect(l96SSHPromptWait, x.node+">", x.node+"#")
	if err != nil {
		c.Close()
		return nil, "", "timeout", err
	}
	return c, l96Arrival(x.node, out), "", nil
}

// level is the privilege level show privilege reports, or -1 when it did not answer.
func (x *l96Env) level(s l96Sess) int {
	lvl, _ := x.readLevel(s)
	return lvl
}

// readLevel types show privilege and waits for its answer to end at a prompt that has stood still. A pty redraws
// the prompt while the command is echoed, so a wait for the prompt alone returns before the answer. ok is false
// when nothing ended at a prompt. When the level cannot be read, the bytes the device sent are put in the note,
// control characters escaped, scrubbed and masked, so the cause is known after the run.
func (x *l96Env) readLevel(s l96Sess) (lvl int, ok bool) {
	lvl, tail, ok := l96ReadPrivilege(s, x.node, l96Step)
	x.levelTail = tail // L97 reads it for the device's refusal words; it is never printed unmasked
	if lvl < 0 {
		why := "show privilege gave no level"
		if !ok {
			why = "show privilege did not end at a clean prompt"
		}
		clean, _ := l96Scrub(tail, withRunSecrets(x.n.secrets))
		x.n.fact(fmt.Sprintf("%s: %s; the bytes after it were %s", x.curID, why, x.n.mask(l96Raw(clean, 400))))
	}
	return lvl, ok
}

// look reads the level (show privilege) and tries configuration mode, on a session at a prompt. A reply that
// never comes is recorded as prompt_timeout, never as a refusal.
func (x *l96Env) look(s l96Sess, o *l96Obs) {
	cfg := "configure"
	if x.xe {
		cfg = "configure terminal"
	}
	// A level that cannot be read stays -1 (its bytes are in the note) and the cell goes on to configuration mode:
	// the grade for -1 needs that, and a session that is gone shows at the next step.
	o.Level, _ = x.readLevel(s)
	o.CommandsRefused = l97SessionRefusesCommands(o.Level, x.levelTail)
	out, err := s.sendExpect(cfg, l96Step, "(config", x.node+">", x.node+"#")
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
	from := len(s.transcript())
	outcome, prompts = l96EnableFlow(s, x.node, secret, onPrompt, 90*time.Second)
	switch outcome {
	case "unknown", "timeout", "no_prompt_error", "command_refused", "refused_silently":
		// Keep the device's words: with no password asked no secret was typed, and anything else is masked.
		t := s.transcript()
		x.words("enable, "+outcome, t[min(from, len(t)):])
	}
	return outcome, prompts
}

// consoleAtLogin opens the console and leaves it at a login prompt. A console left logged in, or showing
// "Press RETURN to get started", is walked to the login prompt first. Prompts are read at the end of the
// output only (l96EndKind), so "Last login:" is never taken for one. An error is "console_unreachable" when
// nothing answered either line ending, and any other error is a prompt that did not come.
func (x *l96Env) consoleAtLogin() (l96Console, error) {
	raw, err := x.l.consoleCLI()
	if err != nil {
		return l96Console{}, fmt.Errorf("console_unreachable: %w", err)
	}
	c := l96Console{cliConn: raw, nl: "\n"}
	c.prompt = x.node + "#"
	kind, _ := l96WaitEnd(c, x.node, 0, l96ConsoleWake)
	if kind == "" {
		// consoleCLI typed "\n"; a serial line may want "\r".
		c.nl = "\r"
		from := len(c.transcript())
		if werr := c.send(""); werr != nil {
			c.Close()
			return l96Console{}, werr
		}
		if kind, _ = l96WaitEnd(c, x.node, from, l96ConsoleWake); kind == "" {
			x.words("console, before login: what it showed after both line endings", c.transcript())
			c.Close()
			return l96Console{}, fmt.Errorf("console_unreachable: no prompt after \\n or \\r within 15 s")
		}
	}
	for step := 0; kind != "login"; step++ {
		from := len(c.transcript())
		var werr error
		switch {
		case step >= 3:
			x.words("console, before login: three steps", c.transcript())
			c.Close()
			return l96Console{}, errors.New("the console did not reach a login prompt in three steps")
		case kind == "return", kind == "password":
			// "Press RETURN", or a login a previous cell left at its password prompt: an empty line moves on.
			werr = c.send("")
		case kind == ">" || kind == "#":
			werr = c.send("exit") // left logged in: the next cell would inherit its level
		default:
			x.words("console, before login: not a login prompt", c.transcript())
			c.Close()
			return l96Console{}, fmt.Errorf("the console stood at a %q prompt, not a login", kind)
		}
		if werr != nil {
			c.Close()
			return l96Console{}, werr
		}
		if kind, _ = l96WaitEnd(c, x.node, from, 30*time.Second); kind == "" {
			x.words("console, before login: after the exit", c.transcript())
			c.Close()
			return l96Console{}, errors.New("no prompt came after logging out a console left logged in")
		}
	}
	x.conNL = c.nl
	return c, nil
}

// consoleLogin logs in on the console. session is false only when the device answered with its own refusal
// words and a new login prompt. missing names a condition the harness knows ("console_unreachable",
// "prompt_timeout"); anything unclear is prompt_timeout, never a refusal.
//
// mark, if set, is the decision log's end once the console is at a login prompt: any empty line typed to get
// there (a login a cell left at its password prompt) is a login attempt port49 may log, and must not stand in
// for the record of the real one.
func (x *l96Env) consoleLogin(user, pw string, mark *int64) (c l96Console, arrival string, session bool, missing string) {
	c, err := x.consoleAtLogin()
	if err != nil {
		if strings.HasPrefix(err.Error(), "console_unreachable") {
			return c, "", false, "console_unreachable"
		}
		x.words("console, before login", err.Error())
		return c, "", false, "prompt_timeout"
	}
	if mark != nil {
		*mark = x.l.mark()
	}
	from := len(c.transcript())
	if err := c.send(user); err != nil {
		c.Close()
		return c, "", false, "prompt_timeout"
	}
	if kind, tail := l96WaitEnd(c, x.node, from, 60*time.Second); kind != "password" {
		x.words("console, after the user name", tail)
		c.Close()
		return c, "", false, "prompt_timeout"
	}
	from = len(c.transcript())
	if err := c.send(pw); err != nil {
		c.Close()
		return c, "", false, "prompt_timeout"
	}
	kind, tail := l96WaitEnd(c, x.node, from, 150*time.Second)
	switch l96ConsoleLoginResult(x.node, tail) {
	case "session":
		return c, kind, true, ""
	case "refused":
		if x.recordRefusals {
			// L97 keeps what the console said when it refused the login, as it does for SSH.
			x.words("console, the login was refused", tail)
		}
		c.Close()
		return c, "", false, ""
	}
	x.words("console, after the password", tail)
	c.Close()
	return c, "", false, "prompt_timeout"
}

// words puts the device's own last words in the note when an answer could not be read, so the fix after the run is
// not a guess. The text goes through the redactor (secrets and hashes) before any cut; l96Clean drops terminal codes.
func (x *l96Env) words(where, text string) { x.wordsMax(where, text, 300) }

// wordsMax is words with a longer cut, for a help listing; the scrub and the mask are the same.
func (x *l96Env) wordsMax(where, text string, max int) {
	// l96Scrub first, on the whole text: a secret split by a wrap or a backspace would not survive the cut intact
	// but its halves would still be in the note. Withheld text is replaced whole.
	clean, _ := l96Scrub(text, withRunSecrets(x.n.secrets))
	s := oneLine(x.n.mask(clean))
	if len(s) > max {
		s = s[:max] + "..."
	}
	x.n.fact(fmt.Sprintf("%s: the device's words (%s): %s", x.curID, where, s))
}

// logout ends a console session, so the next cell starts from a login prompt, and closes it. IOS XE answers
// `exit` with "Press RETURN to get started", which is also the end of the session.
func (x *l96Env) logout(c l96Console) {
	from := len(c.transcript())
	if c.send("exit") == nil {
		_, _ = l96WaitEnd(c, x.node, from, 30*time.Second)
	}
	c.Close()
}

// ---------------------------------------------------------------------------
// The admin path: break-glass over SSH with port49d stopped
// ---------------------------------------------------------------------------

// openAdmin opens break-glass over SSH and refuses a session that did not arrive privileged: the run
// cannot change the device from '>' and must not guess its way up.
func (x *l96Env) openAdmin() (*cliConn, error) {
	c, arrival, kind, err := x.sshOpen(breakglassUser, breakglassPassword)
	// A dropped connection is a busy sshd, not a lost admin path: two more tries, as cellSSH makes.
	for try := 0; err != nil && kind == "dropped" && try < 2; try++ {
		time.Sleep(10 * time.Second)
		c, arrival, kind, err = x.sshOpen(breakglassUser, breakglassPassword)
	}
	if err != nil {
		return nil, fmt.Errorf("the admin session did not open (%s): %w", kind, err)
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
	x.l97Forget()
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
	x.l97Forget()
	_, err := l73CiscoRun(c, l73Lines(lines...), nil, false, l73ExtraMarks(l88Family(x.l.p))...)
	return err
}

func (x *l96Env) scaffold() {
	if !x.xe {
		return
	}
	// Lab scaffolding, not the shipped file: IOS XE logs to the console by default and would bury the prompt;
	// the buffer is where the debug lines are read from.
	x.scaffolded = true // before the push: a push that fails halfway is still undone
	if err := x.admin(func(c *cliConn) error {
		return x.push(c, "no logging console", "logging buffered 1000000 debugging")
	}); err != nil {
		x.haltRun("admin_path_lost", err)
		return
	}
	x.n.fact("lab scaffolding for the run: `no logging console` and `logging buffered 1000000 debugging`. They are not the shipped file; teardown puts `logging console` back.")
}

// setSecret gives the device the run's enable secret, hashed. EOS's spelling is tried in the order the plan
// names and the one that took is recorded.
func (x *l96Env) setSecret() {
	if x.halt != "" {
		return
	}
	x.secretSet = true // before the push: a push that fails halfway is still undone
	var err error
	if x.xe {
		err = x.admin(func(c *cliConn) error {
			return x.push(c, "enable secret 9 "+x.shash)
		})
		x.enableSpelling = "enable secret 9 <hash>"
	} else {
		var errs []error
		err = x.admin(func(c *cliConn) error {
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
		})
	}
	if err != nil {
		x.haltRun("admin_path_lost", err)
		return
	}
	noun := "secret"
	if !x.xe {
		noun = "password" // EOS has an enable password
	}
	x.n.fact("the enable " + noun + " was set with `" + x.enableSpelling + "`; its value is the run's own and is not shown.")
}

// setLines puts the enable list on the device and reads it back. It records whether the device accepted the
// line and the exact text it shows.
//
// Only the parser's own refusal ("was refused") is a refusal. A timeout, a dropped session or a failed `end` is
// an error: the run halts (ok is false) and no refusal is recorded. raw is the readback as the device printed it,
// for l96ReadLine and l96LocalOnly; it is never shown.
func (x *l96Env) setLines(lines string) (accepted bool, raw string, ok bool) {
	if x.halt != "" {
		return false, "", false
	}
	want := l96EnableLine(x.sel, lines)
	x.lines = lines // before the push: a push that fails halfway is still undone
	refused := false
	err := x.admin(func(c *cliConn) error {
		if perr := x.push(c, want); perr != nil {
			if strings.Contains(perr.Error(), "was refused") {
				refused = true
				return nil // a refused line is the measurement, not a harness failure
			}
			return perr
		}
		out, rerr := c.sendExpect("show running-config | include aaa authentication enable", 60*time.Second, c.prompt)
		raw = out
		return rerr
	})
	if err != nil {
		x.shown = false
		x.haltRun("admin_path_lost", err)
		return false, "", false
	}
	if refused {
		x.shown = false
		return false, "", true
	}
	x.shown, _ = l96ReadLine(want, raw)
	return true, raw, true
}

// ---------------------------------------------------------------------------
// Cells
// ---------------------------------------------------------------------------

func (x *l96Env) newObs(id, lines, state, who, path string) l96Obs {
	if x.halt == "" && l97OutOfTime(time.Now(), x.deadline) {
		x.haltRun("out_of_time", fmt.Errorf("fewer than %d minutes remain before the test deadline, so no new cell starts; teardown runs", int(l97StopBeforeEnd.Minutes())))
	}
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
		case "authorize_session":
			if x.sessionRecords {
				out = append(out, str(r, "verdict")+" "+str(r, "reason"))
			}
		}
	}
	return out
}

// settle reads the records user caused after off. A stopped cell waits out a window and expects none; the
// others wait for the first.
func (x *l96Env) settle(off int64, user, state string) []string {
	var recs []map[string]any
	if state == "stopped" {
		recs = x.l.drainRecords(off, 4*time.Second)
	} else {
		recs = x.l.waitForRecords(off, 12*time.Second, func(rs []map[string]any) bool {
			return len(x.records(rs, user)) > 0
		})
	}
	x.enableDenied = l96EnableDenied(recs, user)
	return x.records(recs, user)
}

// cellK: the console check, first. A login prompt must appear, and break-glass is tried on it.
func (x *l96Env) cellK() {
	if !x.hasConsole {
		x.n.cell("k", "NOT MEASURED", "no_serial_console: the image has no serial console", "")
		return
	}
	x.curID = "k"
	con, arrival, session, missing := x.consoleLogin(breakglassUser, breakglassPassword, nil)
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
		x.haltRun("admin_path_lost", fmt.Errorf("break-glass over SSH with port49d stopped did not arrive privileged (session %v, arrival %q, missing %q): the admin path does not work", o.Session, o.Arrival, o.Missing))
		return
	}
	if x.hasConsole && x.conOK {
		c := x.cellConsole("c0", "old", "stopped", breakglassUser, breakglassPassword, "breakglass")
		x.n.fact(fmt.Sprintf("pre-check (not graded): break-glass on the console, port49d stopped, as loaded: session %v, arrival %q, level %d, configuration mode %s.", c.Session, c.Arrival, c.Level, c.Config))
	}
}

// cellSSH is a local account over SSH in a state. An "up" or "error" cell is retried every 10 s until port49
// logs the attempt, because a device that marked port49 dead answers locally and says nothing about port49.
func (x *l96Env) cellSSH(id, lines, state, user, pw, who string) l96Obs {
	if x.halt != "" {
		return x.skip(id, lines, state, who, "ssh")
	}
	x.curID = id
	ok := x.enter(state)
	if x.halt != "" {
		return x.skip(id, lines, state, who, "ssh")
	}
	limit := l96SeenWithin
	if state == "stopped" {
		limit = 0
	}
	start := time.Now()
	drops, retriedRefusal := 0, false
	for {
		said := ""
		o := x.newObs(id, lines, state, who, "ssh")
		o.StateOK = ok
		off := x.l.mark()
		c, arrival, kind, err := x.sshOpen(user, pw)
		retry := false
		switch {
		case err == nil:
			o.Session, o.Arrival = true, arrival
			x.look(c, &o)
			if arrival == ">" && who == "low" && strings.HasPrefix(id, "s-") {
				// L97's no-secret pass: the level-1 account types `enable` over SSH too (the answer is the blank one).
				o.WrongSecret = true
				o.Enable, o.Prompts = x.enableAt(c, x.wrong, nil)
				x.look(c, &o)
			}
			c.Close()
		case kind == "refused" && state == "stopped" && !retriedRefusal:
			// A local account refused while port49d is stopped is retried once before it is believed.
			retriedRefusal, retry = true, true
		case kind == "refused":
			o.Session = false
		case kind == "dropped" && drops < 2:
			// A dropped connection is a busy sshd, not a refusal: a few more tries, then not measured.
			drops++
			retry = true
		case kind == "dropped":
			o.Missing = "session_dropped"
		default:
			o.Missing = "prompt_timeout"
			said = err.Error()
			x.words("SSH, "+kind, said)
		}
		if retry {
			time.Sleep(10 * time.Second)
			continue
		}
		o.Records = x.settle(off, user, state)
		// EOS answers a login under ERROR with its own refusal and no prompt. With the device's words, no prompt
		// after them and port49's store_unavailable record, that is no session; anything less stays NOT MEASURED.
		if !x.xe && state == "error" && o.Missing == "prompt_timeout" && l96NoSessionByError(x.node, said, o.Records) {
			o.Missing, o.Session = "", false
		}
		if state == "stopped" || len(o.Records) > 0 || o.Missing != "" || time.Since(start) > limit {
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
	case x.halt != "":
		return x.skip(id, lines, state, who, "console")
	case !x.hasConsole:
		o.Missing = "no_serial_console"
		return o
	case !x.conOK:
		o.Missing = "console_unreachable"
		return o
	case strings.HasPrefix(lines, "new+") && x.candMissing != "":
		o.Missing = x.candMissing
		return o
	}
	x.curID = id
	ok := x.enter(state)
	if x.halt != "" {
		return x.skip(id, lines, state, who, "console")
	}
	start := time.Now()
	tries := 0
	for {
		fresh := func() {
			o = x.newObs(id, lines, state, who, "console")
			o.StateOK = ok
			// IOS XE's console login list is local, so port49 hears of the login only if an enable is typed.
			// EOS under EL logs in locally too (`aaa authentication login console local`).
			o.ConsoleLocal = x.xe || l97ConsoleLocal(lines)
		}
		fresh()
		// L97: a cell the router answers by itself must show the router was using port49 at that moment, on both sides.
		prove := x.l97Proof && o.ConsoleLocal && (state == "up" || state == "error")
		pass := func() { x.consolePass(&o, id, lines, state, user, pw, who) }
		if prove {
			x.l97Proved(id, state, &o, fresh, pass)
			if o.Enable == "unknown" && x.enableDenied {
				o.Enable = "command_refused"
			}
			return o
		}
		if pass(); o.Missing != "" {
			return o
		}
		if o.Enable == "unknown" && x.enableDenied {
			o.Enable = "command_refused"
		}
		// A cell that needs port49's record and has none was answered locally: try again, as cellSSH does.
		tries++
		if state == "stopped" || o.ConsoleLocal || len(o.Records) > 0 || time.Since(start) > l96SeenWithin {
			if x.l97Proof && state != "stopped" && !o.ConsoleLocal {
				x.n.fact(fmt.Sprintf("%s: port49's record of the login appeared: %v (%d tries, waited %d s).", id, len(o.Records) > 0, tries, int(time.Since(start).Seconds())))
			}
			return o
		}
		time.Sleep(10 * time.Second)
	}
}

// consolePass is one pass of a local account on the console: the login, what the account can do, an enable typed once when
// the list asks for one, and port49's records of it. It reads into o.
func (x *l96Env) consolePass(op *l96Obs, id, lines, state, user, pw, who string) {
	o := *op
	defer func() { *op = o }()
	{
		off := x.l.mark()
		con, arrival, session, missing := x.consoleLogin(user, pw, &off) // off moves past any login the walk to the prompt made
		if missing != "" {
			o.Missing = missing
			return
		}
		o.Session, o.Arrival = session, arrival
		if session {
			x.look(con, &o)
			// An enable goes to port49 on both platforms, except under an EOS console enable list (EC, EL), which
			// is local: there port49 hears of the login only under EC, and of nothing under EL.
			enableList := l96LowTypesEnable(id, lines) // L97's cells type enable for the level-1 account under the lists it measures
			if arrival == ">" && o.Missing == "" && who == "breakglass" {
				o.ConsoleLocal = l97ConsoleLocal(lines)
				o.Enable, o.Prompts = x.enableAt(con, x.secret, nil)
				// A silent refusal is read again: the level and configuration mode are what the cell grades.
				if x.l97Proof || o.Enable == "raised" || o.Enable == "refused_silently" {
					x.look(con, &o) // L97 reads the level and configuration mode again after every enable
				}
			} else if arrival == ">" && o.Missing == "" && who == "low" && enableList {
				// The level-1 account must not be raised by the console's enable list: a wrong secret is tried.
				o.WrongSecret, o.ConsoleLocal = true, l97ConsoleLocal(lines)
				typed := x.wrong
				switch l97TypedKind(id) {
				case "right":
					typed, o.WrongSecret = x.secret, false // the control and the remedy: the right secret from the level-1 account must raise it
				case "empty":
					typed = "" // the remedy: an empty answer at the password prompt must be refused
				}
				o.Enable, o.Prompts = x.enableAt(con, typed, nil)
				if x.l97Proof || o.Enable == "raised" || o.Enable == "refused_silently" {
					x.look(con, &o)
				}
			}
			x.logout(con)
		} else {
			con.Close()
		}
		o.Records = x.settle(off, user, state)
	}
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
		// An error here is retried on the same token: a refusal, a drop or a timeout all mean port49 has not seen it.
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
	if x.halt != "" {
		return x.skip(id, lines, state, "port49_user", "ssh")
	}
	if strings.HasPrefix(lines, "new+") && x.candMissing != "" {
		o.Missing = x.candMissing // the candidate is not on the device as written
		return o
	}
	x.curID = id
	x.toBase()
	if state == "error" || state == "error-early" {
		x.toFaults()
	}
	if x.halt != "" {
		return x.skip(id, lines, state, "port49_user", "ssh")
	}
	c, user, arrival, missing := x.userLogin()
	if missing != "" {
		o.Missing = missing
		return o
	}
	defer c.Close()
	o.Session, o.Arrival = true, arrival
	o.Level = x.level(c) // read, not assumed, while port49 is still up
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
		o.Enable, o.Prompts = x.enableAt(c, x.secret, onPrompt)
		if o.Enable == "raised" {
			// '#' is not level 15 (IOS XE shows it above level 1): read it. 0 means not read.
			o.LevelAfter = max(0, x.level(c))
		}
	}
	o.Records = x.settle(off, user, state)
	if o.Enable == "unknown" && x.enableDenied {
		o.Enable = "command_refused" // port49 denied a command authorization: its own record is the evidence
	}
	if state == "error" || state == "error-early" {
		x.l97Forget()
		x.faults.set(x.t, "")
	}
	x.l.flushCapture(x.t)
	wireWords := "the wire during the enable"
	if !x.xe {
		// The window starts a second before the cell: with port49d stopped it still shows the login, when port49d was up.
		wireWords = "the wire from one second before the cell to the end of the enable"
	}
	x.n.fact(fmt.Sprintf("%s, %s (headers only): %s", id, wireWords, x.say(l88Wire(x.l, t0.Add(-time.Second), time.Now()))))
	if x.l97Proof && state == "error" {
		x.n.fact(fmt.Sprintf("%s: the level (%d) was read BEFORE `enable` was typed, while port49 still answered; the fault switch was turned to ERROR when the password prompt appeared, so the level after the enable is the one that shows what the ERROR allowed.", id, o.Level))
	}
	return o
}

// cellD pushes the NEW line and reads it back.
func (x *l96Env) cellD() {
	accepted, raw, ok := x.setLines("new")
	if !ok {
		// The push did not finish: that is not the device refusing the line. LineShown stays false, so the row
		// says line_not_shown.
		x.run.LineAccepted = true
		x.n.cell("d", "NOT MEASURED", "the NEW line could not be put on the device ("+x.halt+")", "")
		return
	}
	x.run.LineAccepted = accepted
	if !accepted {
		x.n.cell("d", "FAIL", "the device refused `"+l96EnableLine(x.sel, "new")+"`", "")
		return
	}
	shown, text := l96ReadLine(l96EnableLine(x.sel, "new"), raw)
	x.run.LineShown, x.run.LineText = shown, x.say(text)
	x.n.cell("d", "OBSERVED", fmt.Sprintf("the device accepted the NEW line; `show running-config | include aaa authentication enable` shows: %s; shown as written, and alone: %v", x.run.LineText, shown), "")
}

// matrix is every cell of one list: stopped, then up, then error.
func (x *l96Env) matrix(lines string) {
	for _, state := range []string{"stopped", "up", "error"} {
		s := x.cellSSH("s-"+lines+"-"+state, lines, state, breakglassUser, breakglassPassword, "breakglass")
		x.add(s)
		if lines == "new" && state == "stopped" && s.Missing == "" && (!s.Session || s.Arrival != "#") {
			// Break-glass is not privileged over SSH under NEW: the next admin session would be refused the
			// same way, so the device cannot be changed or put back. Grade what there is and write the note.
			x.haltRun("admin_path_lost", fmt.Errorf("under NEW, break-glass over SSH with port49d stopped did not arrive privileged (session %v, arrival %q)", s.Session, s.Arrival))
		}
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
	x.curID = id
	accepted, raw, ok := x.setLines("local")
	if !ok || !accepted || !l96LocalOnly(raw, !x.xe) {
		// Without a local-only list in force the control shows nothing about the secret.
		x.n.cell(id, "NOT MEASURED", "the local-only enable list did not read back as the only enable line, so the control did not run ("+orWhy(x.halt)+")", "")
		return l96Control{}
	}
	x.toBase()
	if x.halt != "" {
		x.n.cell(id, "NOT MEASURED", "port49d could not be started for the control ("+x.halt+")", "")
		return l96Control{}
	}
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

// l96AskHelp types q and `?` in configuration mode and returns the device's listing, then clears the line.
// readErr is about the listing only: a recorded listing was read. Ctrl-U redraws the line with cursor codes and no
// prompt, so the clearing is not waited for (it was, and a good listing was reported unread); clearErr is a failure
// to type it.
func l96AskHelp(c *cliConn, q string, within time.Duration) (text string, readErr, clearErr error) {
	out, err := c.sendKeysExpect(q+"?", within, ")#"+q)
	_, clearErr = fmt.Fprint(c.in, "\x15")
	time.Sleep(300 * time.Millisecond)
	return l96Clean(out), err, clearErr
}

// eosHelp records, as an ungraded fact, what the device's own `?` help offers where the EOS candidates live. Typing
// `?` is acted on at once and the half-typed line is cleared, so nothing is run. A failure is a fact, not a halt.
func (x *l96Env) eosHelp() {
	x.helpFor([]string{"aaa authorization ", "aaa authorization exec ", "aaa authentication enable "})
}

// helpFor is eosHelp for any list of questions (L97 asks others).
func (x *l96Env) helpFor(qs []string) {
	if x.halt != "" {
		return
	}
	x.curID = "help"
	recorded := 0
	err := x.admin(func(c *cliConn) error {
		mark := strings.TrimSuffix(c.prompt, "#") + "("
		if _, err := c.sendExpect("configure terminal", 45*time.Second, mark); err != nil {
			return err
		}
		for _, q := range qs {
			text, readErr, clearErr := l96AskHelp(c, q, 30*time.Second)
			x.wordsMax("`"+q+"?` help", text, 2500)
			if x.helpTexts == nil {
				x.helpTexts = map[string]string{}
			}
			x.helpTexts[q] = text
			if readErr != nil {
				x.n.fact("help `" + q + "?` could not be read: " + x.say(readErr.Error()))
			} else {
				recorded++
			}
			if clearErr != nil {
				x.n.fact("the half-typed help line could not be cleared: " + x.say(clearErr.Error()))
			}
		}
		_, err := c.sendExpect("end", 30*time.Second, c.prompt)
		return err
	})
	switch {
	case err == nil:
	case recorded == len(qs):
		// The help is in the note; what failed came after it.
		x.n.fact("the device's `?` help was recorded; then the session did not end cleanly: " + x.say(err.Error()))
	default:
		x.n.fact(fmt.Sprintf("the device's `?` help was recorded for %d of %d questions; the session failed: %s", recorded, len(qs), x.say(err.Error())))
	}
}

// candidates measure the console fixes (IOS XE A and B, EOS ES and EX), under NEW, and what a level-1 local
// account gets.
func (x *l96Env) candidates() {
	if x.halt != "" {
		return
	}
	cands := []string{"A", "B"}
	if !x.xe {
		cands = l96EOSCandidateIDs
		x.eosHelp()
	}
	add, _ := l88LocalAccount(x.l.p.name, l88DenyUser, x.hash)
	x.accountAdded = true // before the push: a push that fails halfway is still undone
	if err := x.admin(func(c *cliConn) error { return x.push(c, add...) }); err != nil {
		x.haltRun("admin_path_lost", err)
		return
	}
	x.setLines("new")
	for _, w := range []struct{ id, path string }{{"x0-ssh", "ssh"}, {"x0-console", "console"}} {
		if w.path == "ssh" {
			x.add(x.cellSSH(w.id, "new", "stopped", l88DenyUser, x.pw, "low"))
		} else {
			x.add(x.cellConsole(w.id, "new", "stopped", l88DenyUser, x.pw, "low"))
		}
	}
	for _, cand := range cands {
		if x.halt != "" {
			return
		}
		lines := "new+" + cand
		x.candMissing = ""
		candGone := false // the device refused a line and none of the candidate's lines are on it
		if x.undoBad != "" {
			// The earlier candidate could not be shown undone, so this one would be measured on top of it.
			x.candMissing = x.undoBad
		} else {
			set, _ := l96CandidateLines(cand)
			x.candidate = cand // before the push
			err := x.admin(func(c *cliConn) error {
				if err := x.push(c, set...); err != nil {
					if strings.Contains(err.Error(), "was refused") {
						// The device's parser refused a candidate line: that candidate is not measured, the admin
						// path is fine, and the run goes on (the undo below clears what did take). If the readback
						// shows none of its lines, there is nothing to undo; if the readback fails, or any line is
						// there, the undo stays.
						x.candMissing = "candidate_refused"
						if _, eerr := c.sendExpect("end", 45*time.Second, c.prompt); eerr == nil {
							raw, rerr := x.candidateReadback(c)
							candGone = l96CandidateGone(cand, raw, rerr)
						}
						return nil
					}
					return err
				}
				raw, err := x.candidateReadback(c)
				if err != nil {
					return err
				}
				if all, _ := l96CandidatePresent(cand, raw); !all {
					x.candMissing = "candidate_not_shown"
				} else if !x.xe && !l96DefaultListIsNew(x.sel, raw) {
					// A candidate that changed the default enable list is not measuring NEW any more.
					x.candMissing = "default_enable_list_changed"
				}
				return nil
			})
			if err != nil {
				x.haltRun("admin_path_lost", err)
				return
			}
		}
		if candGone {
			x.candidate = "" // nothing of it is on the device: teardown has nothing to undo
			x.n.fact("candidate " + cand + ": the device refused a line and none of its lines are on it, so no undo is pushed.")
		}
		x.n.fact(fmt.Sprintf("candidate %s: every line read back after setting it: %v (%s)", cand, x.candMissing == "", orWhy(x.candMissing)))
		for _, state := range []string{"stopped", "up", "error"} {
			x.add(x.cellConsole("x-"+cand+"-"+state, lines, state, breakglassUser, breakglassPassword, "breakglass"))
		}
		x.add(x.cellConsole("x-"+cand+"-stopped-low", lines, "stopped", l88DenyUser, x.pw, "low"))
		if cand == "EC" {
			// The console's enable list must not reopen the hole over SSH: a port49 user tries the local secret while
			// port49d answers ERROR, with EC on the device.
			x.add(x.cellUser("u-EC-error", lines, "error"))
		}
		if x.undoBad != "" {
			continue
		}
		x.toBase()
		if candGone {
			continue
		}
		err := x.admin(func(c *cliConn) error {
			form, err := l96UndoWithFallback(cand, func(lines ...string) error { return x.push(c, lines...) })
			if err != nil {
				if strings.Contains(err.Error(), "was refused") {
					x.undoBad = "previous_candidate_not_undone"
					return nil
				}
				return err
			}
			if !x.xe || strings.Contains(form, "refused") {
				x.n.fact("candidate " + cand + ": undone with " + form)
			}
			raw, err := x.candidateReadback(c)
			if err != nil {
				return err
			}
			if _, none := l96CandidatePresent(cand, raw); !none {
				x.undoBad = "previous_candidate_not_undone"
			}
			return nil
		})
		if err != nil {
			x.haltRun("admin_path_lost", err)
			return
		}
		if x.undoBad == "" {
			x.candidate = "" // teardown has nothing to undo
		} else {
			x.n.fact("candidate " + cand + " could not be read back as undone; the candidate after it is NOT MEASURED, and teardown tries the undo again.")
		}
	}
	x.candMissing = ""
}

// readCmd types a show command and returns its answer. Each answer is waited for to a prompt that has stood still: a
// pty redraws the prompt while the command is echoed, and a wait for the prompt alone returns before the lines.
func (x *l96Env) readCmd(c *cliConn, cmd string) (string, error) {
	from := len(c.transcript())
	if err := c.send(cmd); err != nil {
		return "", err
	}
	kind, tail := l96WaitEnd(c, x.node, from, 60*time.Second)
	if kind != "#" && kind != ">" {
		return "", fmt.Errorf("%q did not end at a prompt within 60s", cmd)
	}
	return tail, nil
}

// candidateReadback is the lines a candidate changes, read from the device: the console line's block and the
// AAA authorization lines.
func (x *l96Env) candidateReadback(c *cliConn) (string, error) {
	run := func(cmd string) (string, error) { return x.readCmd(c, cmd) }
	if !x.xe {
		// EOS: the candidates are AAA lines, authorization (ES) and authentication (EC, EL).
		return run("show running-config | include aaa")
	}
	a, err := run("show running-config | section line con 0")
	if err != nil {
		return "", err
	}
	b, err := run("show running-config | include aaa authorization")
	if err != nil {
		return "", err
	}
	d, err := run("show running-config | include aaa authentication")
	if err != nil {
		return "", err
	}
	return a + "\n" + b + "\n" + d, nil
}

// ---------------------------------------------------------------------------
// Device debug, as a witness
// ---------------------------------------------------------------------------

// withDebug runs body with the platform's debug on. Debug is a witness and never the grade: if it is
// discarded, empty or fails, the cell still runs and the note says `debug: not measured` and why. The
// admin session is held from before the body to the collection; it is idle while port49d is up, and the
// collection runs with port49d stopped.
func (x *l96Env) withDebug(id string, body func()) {
	if x.halt != "" {
		body() // the cell reports itself as skipped
		return
	}
	plat := "eos"
	if x.xe {
		plat = "iosxe_aaa"
	}
	filter := deviceDebugFilter{Platform: plat, Secrets: func() []string { return withRunSecrets(x.n.secrets) }}
	x.toStopped()
	if x.halt != "" {
		body()
		return
	}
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
	// Sorted: map order changes per run. The lines that name the enable method come first.
	for _, id := range slices.Sorted(maps.Keys(x.debug)) {
		lines := l96DebugExcerpt(x.debug[id], 40)
		x.n.fact("device debug for " + id + " (lines the filter kept, " + strconv.Itoa(len(lines)) + " shown): " + x.n.redact(strings.Join(lines, " / ")))
	}
	for _, id := range slices.Sorted(maps.Keys(x.debugWhy)) {
		x.n.fact("device debug for " + id + ": not measured: " + x.debugWhy[id])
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
	for _, c := range []struct {
		name string
		ctl  l96Control
	}{{"p1", x.run.First}, {"p2", x.run.Last}} {
		switch {
		case !c.ctl.Ran:
			x.n.fact("control " + c.name + ": did not run to the end; every refusal of the secret is NOT MEASURED (control_failed).")
		case c.ctl.RightAccepted && c.ctl.WrongRefused:
			x.n.fact("control " + c.name + ": at a local-only enable list the secret was accepted and the wrong one refused.")
		case !c.ctl.RightAccepted:
			x.n.fact("control " + c.name + ": the secret was NOT accepted at a local-only list; every refusal of it is NOT MEASURED.")
		default:
			x.n.fact("control " + c.name + ": the wrong secret was ACCEPTED at a local-only list; every acceptance is NOT MEASURED.")
		}
	}
	x.n.fact("Console: " + g.Console)
	if g.Others != "" {
		x.n.fact(g.Others)
	}
	if g.Candidates != "" {
		x.n.fact(g.Candidates)
	}
	x.n.fact("Not measured: a real store hang; a port49 host that is silent instead of refusing; RFC 9887 (the method list is the same line on both transports); hardware consoles; aux and Telnet lines; `enable` to a level other than 15; `enable secret` on an account's own password.")
	if !x.hasConsole {
		x.n.fact("The serial console of this image is NOT MEASURED (no_serial_console): this run says nothing about a console and cannot count towards the console question. Every cell the image can measure was measured: " + strconv.FormatBool(g.OnlyConsoleMissing) + ".")
	}
	verdict := "row verdict: " + g.Verdict + orWhy(g.Why) + "; console: " + g.Console
	if g.Others != "" {
		verdict += "; " + g.Others
	}
	if g.Candidates != "" {
		verdict += "; " + g.Candidates
	}
	x.n.cell("L96", g.Verdict, verdict, "")
	// A run on an image with no console is complete when everything else was measured: it is not a failure.
	// A skip is for an image with no serial console whose only missing piece is that console: the note is written and
	// the row stays NOT MEASURED. Any other NOT MEASURED fails. The skip is raised by TestL96 once the note is written
	// (a skip here would end the run before it).
	skip, fail := l96RunResult(g, x.hasConsole)
	if skip {
		l96SkipAfterNote = fmt.Sprintf("L96 is NOT MEASURED on %s (%s): the image has no serial console and nothing else is missing; the note is written", x.sel, g.Why)
	}
	if fail {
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
	if !x.lineChanged() && !x.secretSet && !x.accountAdded && x.candidate == "" && !x.scaffolded && !x.s0Off {
		x.toBase()
		return
	}
	err := x.admin(func(c *cliConn) error {
		var errs []error
		if x.candidate != "" {
			form, uerr := l96UndoWithFallback(x.candidate, func(lines ...string) error { return x.push(c, lines...) })
			if uerr == nil && (!x.xe || strings.Contains(form, "refused")) {
				x.n.fact("teardown: candidate " + x.candidate + " undone with " + form)
			}
			errs = append(errs, uerr)
		}
		if x.s0Off {
			errs = append(errs, x.push(c, l97RestoreLines...))
		}
		if x.lineChanged() {
			errs = append(errs, x.push(c, l96EnableLine(x.sel, "old")))
		}
		if x.accountAdded {
			_, del := l88LocalAccount(x.l.p.name, l88DenyUser, x.hash)
			// IOS XE asks for a [confirm] before it removes an account, so this answers as L88's removal does.
			_, derr := l73CiscoRun(c, l88Confirming(del), nil, false, l73ExtraMarks(l88Family(x.l.p))...)
			errs = append(errs, derr)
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
