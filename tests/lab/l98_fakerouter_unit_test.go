//go:build lab

package lab

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/lab/labcreds"
)

// A fake router for the stop pass. It is an IOS XE or an EOS router as far as the stop pass can tell from what it types and
// reads: an SSH session and a console that show prompts, take configuration lines (a line inside a block is refused outside
// the block), read `show privilege`, page a long `show running-config` after a `--More--` unless the session said
// `terminal length 0`, ask `enable` for a secret, authorize commands once the command lists are in, reset the console line,
// and answer a login from the lists that were pasted: port49 when port49d is up, the router's own users when it is stopped.
// port49d is played too: its decision log is a file the router writes the records into, and its three states (up, stopped,
// answering ERROR) are what l96Accepts and the daemon calls report.
//
// What it does NOT do is judge the file: the answers are fixed rules, written down below, not a measurement of any router.
// It exists so a mistake in the harness (a console never woken, a config read that pages, a console reset by a session that
// may not do it) shows in a test and not on the third hour of a lab run.
type fakeRouter struct {
	t    *testing.T
	v    *l98Env
	node string
	xe   bool

	mu      sync.Mutex
	lines   []string // every line a configuration session took, as typed
	port49d string   // "up", "stopped" or "error"
	logPath string
	tokens  int

	// byItself: the router lets break-glass in over SSH with no port49 record, whatever the lists say (L96's 17.13 cells
	// showed a router that answers by itself for a while).
	byItself bool
	// byItselfConsole is the same on the console (EOS): break-glass is let in with port49d up and no port49 record.
	byItselfConsole bool
	// openAfterConsoleBlock plays what a console would do if it asked for nothing again once its own block is off while the
	// default login list is `local`: the worst thing the IOS XE whole back-out could find (a wrong password gets a session).
	openAfterConsoleBlock bool
	// ownAfterStart is how many logins, after port49d comes back, the router answers by itself with no record (L88: 30 to 39 s).
	ownAfterStart int
	ownLeft       int // the logins still to be answered by itself since the last start
	// stagedFail is how many staged SSH logins (A2 and B1's) fail at the banner before one works: a router whose SSH is slow.
	stagedFail int
	// refuseLines are configuration lines (as typed, trimmed) the router answers "Invalid input" to.
	refuseLines []string
	sshOpens    int // every SSH login the router was asked to take, counted

	con *fakeConsole
}

type fakeConsole struct {
	state string // "idle", "return", "login", "password", "session"
	user  string
	out   *syncBuf
	sess  *fakeSess
}

// newFakeRouter plays the router the stop pass drives through v, and wires it into v's lab.
func newFakeRouter(t *testing.T, v *l98Env) *fakeRouter {
	t.Helper()
	r := &fakeRouter{t: t, v: v, node: v.node, xe: v.xe, port49d: "up", con: &fakeConsole{state: "idle", out: &syncBuf{}}}
	r.logPath = filepath.Join(t.TempDir(), "decisions.jsonl")
	l := v.l
	l.logPath = r.logPath
	l.errPath = filepath.Join(t.TempDir(), "port49d.err")
	l.simSSH = r.openSSH
	l.simConsole = r.openConsole
	l.simStop = func() error { r.setPort49d("stopped"); return nil }
	l.simStart = func(cfg string, resume bool) error {
		raw, err := os.ReadFile(cfg)
		if err != nil {
			return err
		}
		state := "up"
		if strings.Contains(string(raw), "fault_file:") {
			state = "error"
		}
		r.setPort49d(state)
		r.mu.Lock()
		r.ownLeft = r.ownAfterStart
		r.mu.Unlock()
		r.mintTokens()
		// port49d's own log line that says how many devices it admitted from the inventory file.
		if inv, err := os.ReadFile(v.invPath); err == nil {
			if f, err := os.OpenFile(l.errPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				fmt.Fprintf(f, "port49d: listening on [::]:49, metrics on 127.0.0.1:9049, %d devices admitted\n", l98InventoryDevices(string(inv)))
				f.Close()
			}
		}
		return nil
	}
	v.openStaged = func(user, pw string) (*cliConn, string, error) {
		r.mu.Lock()
		failing := r.stagedFail > 0
		if failing {
			r.stagedFail--
		}
		r.mu.Unlock()
		if failing {
			return nil, l98StageBanner, fmt.Errorf("ssh: handshake failed: read tcp: i/o timeout")
		}
		c, err := r.openSSH(user, pw)
		if err != nil {
			return nil, l98StageLogin, err
		}
		return c, "", nil
	}
	v.xbSYNs = func() (int, error) { return 0, nil } // the router in memory opens no connection to port 49
	v.guard = func() error { return nil }
	v.deployRouter = func() bool {
		r.mu.Lock()
		r.lines = nil
		r.con = &fakeConsole{state: "idle", out: &syncBuf{}}
		r.mu.Unlock()
		_ = os.WriteFile(r.logPath, nil, 0o600)
		r.setPort49d("up")
		r.mintTokens()
		return true
	}
	old := l96AcceptsFn
	l96AcceptsFn = func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.port49d != "stopped" }
	t.Cleanup(func() { l96AcceptsFn = old })
	return r
}

func (r *fakeRouter) setPort49d(s string) { r.mu.Lock(); r.port49d = s; r.mu.Unlock() }

// mintTokens gives port49d's users new tokens, as a started daemon does.
func (r *fakeRouter) mintTokens() {
	seeds := map[string]labcreds.SeedToken{}
	for i := 0; i < 9; i++ {
		user := fmt.Sprintf("alice%02d", i+1)
		login, _ := l96Secret()
		enable, _ := l96Secret()
		seeds[user] = labcreds.SeedToken{NAS: r.node, Username: user, Login: login, Enable: enable}
		r.v.n.addSecret(login)
		r.v.n.addSecret(enable)
		addRunSecret(login)
		addRunSecret(enable)
	}
	r.v.l.mu.Lock()
	r.v.l.seeds = seeds
	r.v.l.mu.Unlock()
}

// has says whether a line that starts with prefix was taken into the configuration.
func (r *fakeRouter) has(prefix string) bool {
	for _, ln := range r.lines {
		if strings.HasPrefix(strings.TrimSpace(ln), prefix) {
			return true
		}
	}
	return false
}

// record writes one record of port49d's decision log, as port49d would, when it is running.
func (r *fakeRouter) record(event, verdict, reason, user string) {
	rec := map[string]any{
		"ts":      time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00"), // port49d's own layout
		"event":   event,
		"verdict": verdict,
		"reason":  reason,
		"device":  map[string]any{"address": r.node, "name": r.node},
		"session": map[string]any{"ctx_id": "ctx", "username": user},
	}
	b, _ := json.Marshal(rec)
	f, err := os.OpenFile(r.logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

func (r *fakeRouter) tokenOf(user string) (login, enable string, ok bool) {
	r.v.l.mu.Lock()
	defer r.v.l.mu.Unlock()
	s, ok := r.v.l.seeds[user]
	return s.Login, s.Enable, ok
}

// fakeAuth is what a login came to.
type fakeAuth struct {
	ok       bool
	level    int
	portUser bool
	silent   bool // let in, and no prompt ever follows
	open     bool // the console asked for nothing: a prompt at once
}

// consoleOpen is true when the IOS XE console asks for nothing: `aaa new-model` is in, and neither the default login list nor
// the console's own is (G, both versions).
func (r *fakeRouter) consoleOpen() bool {
	if r.openAfterConsoleBlock && r.xe && r.has("aaa new-model") && !r.has("login authentication CONSOLE") && r.has("aaa authentication login default local") {
		return true
	}
	return r.xe && r.has("aaa new-model") && !r.has("login authentication CONSOLE") && !r.has("aaa authentication login default ")
}

// level is the level a login arrives at. Each rule names where it comes from; "not measured" says it is a guess.
//   - IOS XE console: 1 until the console block's `authorization exec CONSOLE` is in, then 15 (L98 e-Bs1-*; G); with the
//     console's own lists off, 15 once `aaa authorization console` and the default exec list are in (not measured);
//   - EOS console: 1 for break-glass in every state (L96, L98 Dstop);
//   - SSH, either platform, without the default exec list: 1 (probe stops 5 and 6a on 17.13; EOS with no AAA, L98 EOS). For
//     EOS with some lists in and not the exec list this is not measured;
//   - SSH with the default exec list in: 15 (a port49 user: L96; break-glass with port49d stopped: L96, L98).
func (r *fakeRouter) level(console bool) int {
	switch {
	case console && r.xe:
		if r.has("authorization exec CONSOLE") {
			return 15
		}
		// Not measured, expected: with `aaa authorization console` in and no list of its own, the console asks the default
		// exec list, as SSH does (the file as it ships, L102).
		if r.has("aaa authorization console") && !r.has("login authentication CONSOLE") && r.has("aaa authorization exec default ") {
			return 15
		}
		return 1
	case console:
		return 1
	case !r.has("aaa authorization exec default "):
		return 1
	}
	return 15
}

// authenticate answers a login from the lists pasted so far and port49d's state. The rules, written once, each with the cell
// it comes from or "not measured":
//   - no default login list in the configuration: the router's own users (L98 first-paste cells);
//   - IOS XE console after `aaa new-model` with no login list for the console: open at level 1, nothing asked (G, both
//     versions; the stop after the servers and the group is expected, not measured);
//   - the default login list in, port49d up: port49 decides, and a deny is final, SSH and console (L96 s-*-up, L97 f0-up,
//     EOS c-*-up);
//   - the default login list in, port49d stopped: the router's own users (L96, L97);
//   - the default login list in, port49d answering ERROR: IOS XE refuses break-glass, SSH (L96 s-new-error, 17.18) and console
//     (L97 f0-error); EOS lets break-glass in on the console at level 1 (L98 Dstop c-new-error) and over SSH gives no prompt
//     once the exec list is in (L98 EOS), a prompt before it (not measured);
//   - IOS XE's console, once its `login authentication CONSOLE` line is in, uses its own users whatever port49d does (L97
//     x-B-*, fb-Fs3-up);
//   - for the first logins after port49d returns the router answers by itself, no record (L88): ownAfterStart logins.
func (r *fakeRouter) authenticate(user, pw string, console bool) fakeAuth {
	own := func() fakeAuth {
		switch {
		case user == breakglassUser && pw == breakglassPassword:
			return fakeAuth{ok: true, level: r.level(console)}
		case user == l98ProbeLvl1 && r.has("username "+l98ProbeLvl1) && pw == r.v.lvl1pw:
			return fakeAuth{ok: true, level: 1}
		}
		return fakeAuth{}
	}
	list := r.has("aaa authentication login default group port49")
	if console && r.xe && r.has("login authentication CONSOLE") {
		list = false
	}
	if !list {
		if console && r.consoleOpen() {
			return fakeAuth{ok: true, level: 1, open: true}
		}
		return own()
	}
	if r.ownLeft > 0 && r.port49d == "up" {
		r.ownLeft--
		return own()
	}
	switch r.port49d {
	case "up":
		if r.v.inv == "out" {
			// The router is not in the inventory: port49d declines the connection and records unadmitted_source, and the
			// router, which got no TACACS+ answer, tries its own users (L98 A and A2 on IOS XE; EOS not measured).
			r.record("redeem", "deny", "unadmitted_source", user)
			return own()
		}
		if login, _, ok := r.tokenOf(user); ok && pw == login {
			r.record("redeem", "allow", "ok", user)
			return fakeAuth{ok: true, level: r.level(console), portUser: true}
		}
		if user == breakglassUser && pw == breakglassPassword && ((!console && r.byItself) || (console && r.byItselfConsole)) {
			return fakeAuth{ok: true, level: r.level(console)}
		}
		r.record("redeem", "deny", "token_not_found", user)
		return fakeAuth{}
	case "error":
		r.record("redeem", "deny", "store_unavailable", user)
		if r.xe {
			return fakeAuth{}
		}
		a := own()
		if !console {
			a.silent = a.ok && r.has("aaa authorization exec default group port49")
		}
		return a
	}
	return own()
}

// ---------------------------------------------------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------------------------------------------------

type fakeSess struct {
	r        *fakeRouter
	user     string
	level    int
	portUser bool
	console  bool
	mode     string // "exec", "config", "block"
	block    string
	length   int      // lines a page shows; 0 is no paging
	more     []string // what the pager still holds
	pending  func(line string)
	out      *syncBuf
	enabled  bool
}

func (s *fakeSess) say(text string) { _, _ = s.out.Write([]byte(text)) }

func (s *fakeSess) prompt() string {
	mark := ">"
	if s.level > 1 {
		mark = "#"
	}
	switch s.mode {
	case "config":
		return s.r.node + "(config)" + mark
	case "block":
		if strings.HasPrefix(s.block, "line ") {
			return s.r.node + "(config-line)" + mark
		}
		return s.r.node + "(config-block)" + mark
	}
	return s.r.node + mark
}

// reply writes the command's words and then the prompt.
func (s *fakeSess) reply(words ...string) {
	var b strings.Builder
	for _, w := range words {
		b.WriteString(w + "\r\n")
	}
	s.say(b.String() + s.prompt())
}

// openSSH is the lab's SSH session: a refusal is the error the real client gives.
func (r *fakeRouter) openSSH(user, pw string) (*cliConn, error) {
	r.mu.Lock()
	r.sshOpens++
	a := r.authenticate(user, pw, false)
	r.mu.Unlock()
	if !a.ok {
		return nil, fmt.Errorf("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")
	}
	s := &fakeSess{r: r, user: user, level: a.level, portUser: a.portUser, mode: "exec", length: 24, out: &syncBuf{}}
	pr, pw2 := io.Pipe()
	c := &cliConn{name: "fake ssh", in: pw2, out: s.out, close: func() { _ = pw2.Close() }}
	if !a.silent {
		r.mu.Lock()
		s.say("\r\n" + s.prompt())
		r.mu.Unlock()
	}
	go r.serve(pr, '\n', func(line string) { s.handle(line) })
	return c, nil
}

// serve reads lines that end in end and hands each to fn, with the lock held.
func (r *fakeRouter) serve(in io.Reader, end byte, fn func(line string)) {
	br := bufio.NewReader(in)
	for {
		line, err := br.ReadString(end)
		if err != nil {
			return
		}
		line = strings.Trim(line, "\r\n")
		r.mu.Lock()
		fn(line)
		r.mu.Unlock()
	}
}

// handle is one line typed in a session.
func (s *fakeSess) handle(line string) {
	r := s.r
	if s.pending != nil {
		f := s.pending
		s.pending = nil
		f(line)
		return
	}
	if s.more != nil {
		// A key at --More--: any key but space and Enter ends the output.
		s.more = nil
		s.say("\r\n" + s.prompt())
		return
	}
	s.say(line + "\r\n")
	t := strings.TrimSpace(line)
	if s.mode != "exec" {
		s.config(line, t)
		return
	}
	if !s.authorized(t) {
		s.reply("% Command authorization failed.")
		return
	}
	switch {
	case t == "":
		s.reply()
	case t == "show privilege":
		s.reply(fmt.Sprintf("Current privilege level is %d", s.level))
	case strings.HasPrefix(t, "terminal length "):
		fmt.Sscanf(strings.TrimPrefix(t, "terminal length "), "%d", &s.length)
		s.reply()
	case t == "show running-config":
		s.showConfig()
	case (t == "configure terminal" || t == "configure") && !r.xe && s.level < 15:
		// EOS refuses `configure` at the user prompt (L96 c-*; L98: break-glass over SSH with no AAA starts there too).
		s.reply("% Invalid input")
	case t == "configure terminal" || t == "configure":
		s.mode = "config"
		s.reply("Enter configuration commands, one per line.  End with CNTL/Z.")
	case t == "disable":
		s.level = 1
		s.reply()
	case t == "exit" || t == "logout":
		s.exit()
	case t == "end":
		s.reply()
	case t == "enable":
		s.enable()
	case t == "clear line console 0" && r.xe:
		s.clearLine()
	default:
		s.reply("% Invalid input detected at '^' marker.")
	}
}

// exit ends the session: on the console the line returns to "Press RETURN", over SSH the pipe is closed by the client.
func (s *fakeSess) exit() {
	if !s.console {
		return
	}
	c := s.r.con
	c.sess, c.user = nil, ""
	if s.r.xe {
		c.state = "return"
		s.say("\r\nPress RETURN to get started!\r\n")
		return
	}
	c.state = "login"
	s.say("\r\n" + s.r.node + " login: ")
}

// authorized is whether a command may run: with the command lists in, port49 decides while it is up, and a session port49
// did not log in is refused ("this session was not authenticated by port49"); with port49d stopped or answering ERROR the
// lists fall back to the router's own users, which has no port49 user in it.
func (s *fakeSess) authorized(cmd string) bool {
	r := s.r
	switch cmd {
	case "", "exit", "logout", "end", "disable", "enable":
		return true
	}
	level := 15
	if cmd == "show privilege" || strings.HasPrefix(cmd, "terminal length") {
		level = 1
	}
	listed := false
	if r.xe {
		listed = (level == 1 && r.has("aaa authorization commands 1 default")) || (level == 15 && r.has("aaa authorization commands 15 default"))
	} else {
		listed = r.has("aaa authorization commands all default")
	}
	if !listed {
		return true
	}
	// IOS XE's console block gives the console its own list (`authorization commands N CONSOLE local`): the router's own users
	// decide there, whatever port49d does.
	if s.console && r.xe && r.has(fmt.Sprintf("authorization commands %d CONSOLE", level)) {
		return !s.portUser
	}
	switch r.port49d {
	case "up":
		if r.v.inv == "out" {
			r.record("connection", "deny", "unadmitted_source", s.user) // port49d declines the connection: no command is decoded
			return !s.portUser
		}
		if s.portUser {
			r.record("authorize_command", "allow", "ok", s.user)
			return true
		}
		r.record("authorize_command", "deny", "context_missing", s.user)
		return false
	default:
		if r.port49d == "error" {
			r.record("authorize_command", "deny", "store_unavailable", s.user)
		}
		return !s.portUser
	}
}

func (s *fakeSess) showConfig() {
	r := s.r
	body := []string{"Building configuration...", "", "Current configuration : 4096 bytes", "!", "hostname " + r.node, "!"}
	if r.xe {
		body = append(body, "enable secret 9 REDACTED")
	} else {
		body = append(body, "enable password sha512 REDACTED")
	}
	body = append(body, "username "+breakglassUser+" privilege 15 secret 9 REDACTED")
	for i := 0; i < 30; i++ {
		body = append(body, "!")
	}
	for _, ln := range r.lines {
		switch {
		case strings.HasPrefix(strings.TrimSpace(ln), "username "):
			body = append(body, "username "+strings.Fields(ln)[1]+" privilege 1 secret 9 REDACTED")
		case strings.Contains(ln, " key 0 "):
			body = append(body, strings.Replace(ln, " key 0 ", " key 7 ", 1))
		case strings.HasPrefix(strings.TrimSpace(ln), "key 0 "):
			body = append(body, strings.Replace(ln, "key 0 ", "key 7 ", 1))
		default:
			body = append(body, ln)
		}
	}
	body = append(body, "end")
	if s.length > 0 && len(body) > s.length-1 {
		s.say(strings.Join(body[:s.length-1], "\r\n") + "\r\n --More-- ")
		s.more = body[s.length-1:]
		return
	}
	s.reply(body...)
}

// enable asks for a secret and judges it: port49 when `aaa authentication enable default group port49` is in, the router's
// own secret otherwise. With port49d stopped that line gives no prompt on IOS XE: the router refuses at once.
func (s *fakeSess) enable() {
	r := s.r
	if s.level >= 15 {
		s.reply()
		return
	}
	viaPort49 := r.has("aaa authentication enable default group port49")
	if viaPort49 && r.port49d == "stopped" {
		if r.xe {
			s.reply("% Error in authentication.")
		} else {
			s.reply()
		}
		return
	}
	// One try on IOS XE, and on EOS when port49 is asked; three on EOS with its own password (L96, L97).
	maxTries := 3
	if r.xe || viaPort49 {
		maxTries = 1
	}
	tries := 0
	var ask func()
	ask = func() {
		s.say("Password: ")
		s.pending = func(secret string) {
			tries++
			ok := false
			if viaPort49 && r.port49d == "up" && r.v.inv == "out" {
				r.record("escalate", "deny", "unadmitted_source", s.user)
				ok = secret == enableSecret // port49d declined the connection: the router's own secret decides
			} else if viaPort49 {
				if r.port49d == "error" {
					r.record("escalate", "deny", "store_unavailable", s.user)
				} else if _, en, found := r.tokenOf(s.user); found && s.portUser && secret == en {
					r.record("escalate", "allow", "ok", s.user)
					ok = true
				} else {
					r.record("escalate", "deny", "token_not_found", s.user)
				}
			} else {
				ok = secret == enableSecret
			}
			switch {
			case ok:
				s.level = 15
				s.reply()
			case tries >= maxTries:
				s.reply("", "% Bad secrets")
			default:
				s.say("\r\n% Access denied\r\n")
				ask()
			}
		}
	}
	ask()
}

// clearLine is `clear line console 0`: it asks to confirm and then ends the console's session.
func (s *fakeSess) clearLine() {
	s.say("[confirm]")
	s.pending = func(string) {
		c := s.r.con
		c.sess, c.user, c.state = nil, "", "return"
		_, _ = c.out.Write([]byte("\r\n\r\n" + s.r.node + " con0 is now available\r\n\r\n\r\nPress RETURN to get started.\r\n"))
		s.reply("[OK]")
	}
}

// config is one line typed in configuration mode. A line that starts with a space belongs to the block the last head opened,
// and is refused when no block is open.
func (s *fakeSess) config(line, t string) {
	r := s.r
	// A line the test says this router refuses (a `no` form the router has no such command for): not measured on a real router.
	for _, bad := range r.refuseLines {
		if strings.TrimSpace(line) == bad {
			s.reply("% Invalid input detected at '^' marker.")
			return
		}
	}
	// Once `config-commands` and `commands 15` are in, port49 decides on configuration lines too (cell B on both images, from
	// line 21: context_missing for break-glass with port49d up and the router in the inventory).
	if r.xe && t != "" && t != "end" && t != "exit" && r.has("aaa authorization config-commands") && r.has("aaa authorization commands 15 default") && !s.authorized("configuration line") {
		s.reply("% Command authorization failed.")
		return
	}
	// EOS: once `commands all` is in, the next line is decided by port49 too (cell B on EOS: the first line after it was refused
	// with "port49: this session was not authenticated by port49").
	if !r.xe && t != "" && t != "end" && t != "exit" && r.has("aaa authorization commands all default") && !s.authorized("configuration line") {
		s.reply("% Authorization denied for command '" + t + "': port49: this session was not authenticated by port49")
		return
	}
	switch {
	case t == "end":
		s.mode, s.block = "exec", ""
		s.reply()
		return
	case t == "exit":
		if s.mode == "block" {
			s.mode, s.block = "config", ""
		} else {
			s.mode = "exec"
		}
		s.reply()
		return
	case t == "":
		s.reply()
		return
	case strings.HasPrefix(line, " "):
		if s.mode != "block" {
			s.reply("% Invalid input detected at '^' marker.")
			return
		}
		if tt := strings.TrimSpace(line); strings.HasPrefix(tt, "no ") {
			// `no X` inside a block takes the indented X off the block's own lines.
			target := strings.TrimPrefix(tt, "no ")
			inBlock := false
			var kept []string
			for _, ln := range r.lines {
				if !strings.HasPrefix(ln, " ") {
					inBlock = strings.TrimSpace(ln) == s.block
				} else if inBlock && strings.HasPrefix(strings.TrimSpace(ln), target) {
					continue
				}
				kept = append(kept, ln)
			}
			r.lines = kept
			s.reply()
			return
		}
		r.lines = append(r.lines, line)
		s.reply()
		return
	}
	known := false
	for _, p := range []string{"aaa ", "tacacs server ", "tacacs-server ", "ip tacacs ", "ip ", "username ", "privilege ", "line ", "enable ", "hostname ", "no ", "service "} {
		if strings.HasPrefix(t, p) {
			known = true
		}
	}
	if !known {
		s.reply("% Invalid input detected at '^' marker.")
		return
	}
	s.mode, s.block = "config", ""
	if strings.HasPrefix(t, "no ") {
		// `no X` takes X off (a line that starts with X, key and all, and the indented lines under it). The fake does not
		// know which `no` forms a real router refuses: not measured.
		target := strings.TrimPrefix(t, "no ")
		var kept []string
		dropping := false
		for _, ln := range r.lines {
			head := !strings.HasPrefix(ln, " ")
			switch {
			case head && (strings.TrimSpace(ln) == target || strings.HasPrefix(ln, target+" ")):
				dropping = true
				continue
			case head:
				dropping = false
			case dropping:
				continue
			}
			kept = append(kept, ln)
		}
		r.lines = kept
		s.reply()
		return
	}
	// A default list is replaced by a new one for the same method, as a real router does.
	if f := strings.Fields(t); len(f) >= 5 && f[0] == "aaa" && f[3] == "default" && (f[1] == "authentication" || f[1] == "authorization" && f[2] == "exec") {
		key := strings.Join(f[:4], " ")
		var kept []string
		for _, ln := range r.lines {
			if !strings.HasPrefix(ln, key+" ") {
				kept = append(kept, ln)
			}
		}
		r.lines = kept
	}
	for _, p := range []string{"tacacs server ", "aaa group server tacacs+ ", "line con 0"} {
		if strings.HasPrefix(t, p) {
			s.mode, s.block = "block", t
		}
	}
	r.lines = append(r.lines, t)
	s.reply()
}

// ---------------------------------------------------------------------------------------------------------------------
// The console
// ---------------------------------------------------------------------------------------------------------------------

// openConsole is the serial line: one line for the whole router. IOS XE takes a carriage return as Enter and ignores a bare
// line feed; EOS takes the line feed. A new connection shows nothing until Enter.
func (r *fakeRouter) openConsole() (*cliConn, error) {
	r.mu.Lock()
	c := r.con
	c.out = &syncBuf{}
	out := c.out
	r.mu.Unlock()
	pr, pw := io.Pipe()
	conn := &cliConn{name: "fake console", in: pw, out: out, close: func() { _ = pw.Close() }}
	end := byte('\n')
	if r.xe {
		end = '\r'
	}
	go r.serveConsole(pr, end, out)
	// consoleCLI types a line feed to wake the line: IOS XE ignores it, EOS answers.
	_ = conn.send("")
	return conn, nil
}

func (r *fakeRouter) serveConsole(in io.Reader, end byte, out *syncBuf) {
	br := bufio.NewReader(in)
	for {
		raw, err := br.ReadString(end)
		if err != nil {
			return
		}
		line := strings.Trim(raw, "\r\n")
		if r.xe && strings.Contains(raw, "\n") && !strings.Contains(raw, "\r") {
			continue
		}
		r.mu.Lock()
		r.consoleLine(line)
		r.mu.Unlock()
	}
}

// consoleLine is one Enter-ended line typed on the console.
func (r *fakeRouter) consoleLine(line string) {
	c := r.con
	say := func(s string) { _, _ = c.out.Write([]byte(s)) }
	loginPrompt := "Username: "
	if !r.xe {
		loginPrompt = r.node + " login: "
	}
	switch c.state {
	case "idle", "return":
		if r.consoleOpen() {
			// G: after `aaa new-model` alone the IOS XE console asks for nothing and is open at level 1.
			s := &fakeSess{r: r, user: "", level: 1, console: true, mode: "exec", length: 24, out: c.out}
			c.sess, c.state = s, "session"
			say("\r\n" + s.prompt())
			return
		}
		c.state = "login"
		say("\r\n" + loginPrompt)
	case "login":
		// EOS takes an empty name as a name and asks for its password; IOS XE does too.
		c.user, c.state = line, "password"
		say(line + "\r\nPassword: ") // the name is echoed, the password never
	case "password":
		a := r.authenticate(c.user, line, true)
		if !a.ok {
			c.state, c.user = "login", ""
			if r.xe {
				say("\r\n% Authentication failed\r\n\r\n" + loginPrompt)
			} else {
				say("\r\nLogin incorrect\r\n\r\n" + loginPrompt)
			}
			return
		}
		s := &fakeSess{r: r, user: c.user, level: a.level, portUser: a.portUser, console: true, mode: "exec", length: 24, out: c.out}
		c.sess, c.state = s, "session"
		say("\r\n" + s.prompt())
	case "session":
		c.sess.handle(line)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// What the tests share
// ---------------------------------------------------------------------------------------------------------------------

// fakeStopEnv is a stop pass on a fake router: the same l98Env a lab run builds, a router that plays it, and waits cut short.
func fakeStopEnv(t *testing.T, sel string) (*l98Env, *fakeRouter) {
	t.Helper()
	v, r := fakeStopEnvBeforeTheNote(t, sel)
	v.stopsBegin()
	if err := v.writeConfig(); err != nil {
		t.Fatalf("config: %v", err)
	}
	return v, r
}

// fakeStopEnvBeforeTheNote is fakeStopEnv before stopsBegin: for a test that runs the whole pass, which begins it itself.
func fakeStopEnvBeforeTheNote(t *testing.T, sel string) (*l98Env, *fakeRouter) {
	t.Helper()
	tmp := l98DryRoot(t)
	t.Setenv("TMPDIR", t.TempDir())
	oldRoot, oldYAML, oldInit := root, labYAML, l98GlobalInit
	root, labYAML = "", ""
	t.Cleanup(func() { root, labYAML, l98GlobalInit = oldRoot, oldYAML, oldInit })
	l98GlobalInit = func() error {
		root = tmp
		raw, err := os.ReadFile(filepath.Join(root, "tests", "lab", "port49d-lab.yaml"))
		labYAML = string(raw)
		return err
	}
	rows, _, err := selectPlatforms(sel)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%s: %v %v", sel, rows, err)
	}
	v, _, _ := l98Prepare(t, rows[0])
	oldQ, oldS, oldW, oldCW, oldWA, oldWN, oldCS, oldSSH, oldLook := l96Quiet, l98Settle, l98ConfigWait, l98ConsoleWindowAfter, l98WaitForAll, l98WaitForNext, l96ConsoleWake, l96SSHPromptWait, l98ConsoleLook
	l96Quiet, l98Settle, l98ConfigWait, l98ConsoleWindowAfter = 5*time.Millisecond, time.Millisecond, 300*time.Millisecond, 50*time.Millisecond
	l98WaitForAll, l98WaitForNext, l96ConsoleWake, l96SSHPromptWait, l98ConsoleLook = 3*time.Second, 20*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() {
		l96Quiet, l98Settle, l98ConfigWait, l98ConsoleWindowAfter = oldQ, oldS, oldW, oldCW
		l98WaitForAll, l98WaitForNext, l96ConsoleWake, l96SSHPromptWait, l98ConsoleLook = oldWA, oldWN, oldCS, oldSSH, oldLook
	})
	oldOwn, oldStep, oldEvery, oldWin, oldGap, oldEnd := l98RouterOwnWait, l98LoginStep, l98LoginEvery, l98LoginWindow, l98StatGap, l98XBEndWait
	l98RouterOwnWait, l98LoginStep, l98LoginEvery, l98LoginWindow, l98StatGap, l98XBEndWait = 10*time.Millisecond, 2*time.Second, 50*time.Millisecond, 2*time.Second, 10*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() {
		l98RouterOwnWait, l98LoginStep, l98LoginEvery, l98LoginWindow, l98StatGap, l98XBEndWait = oldOwn, oldStep, oldEvery, oldWin, oldGap, oldEnd
	})
	r := newFakeRouter(t, v)
	t.Cleanup(func() { v.l.removeStaged() })
	return v, r
}
