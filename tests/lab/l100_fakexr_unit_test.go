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

// A fake XR router for L100's cells. It plays what a router does as far as the cells can tell from what they type and read: the
// XR prompts, a candidate configuration that only a commit applies, a commit that fails on a placeholder and reverts, the
// question at `end` while a change is pending, `commit confirmed` with a timer, a login and a command authorized by port49d once
// the lists are in, and port49d's decision log. Its rules are fixed and written in the comments; it is not a measurement of any
// router, only a way to find a mistake in the harness before a lab run.
type fakeXR struct {
	t    *testing.T
	v    *l100Env
	node string

	mu      sync.Mutex
	running []string // the committed configuration, as typed
	last    []string // what the last commit added, for rollback
	port49d string   // "up" or "stopped"
	logPath string
	// refuseLogin makes the router answer no login at all (a router whose SSH is gone).
	refuseLogin bool
	// nx plays NX-OS: a line applies at once, there is no commit, `copy running-config startup-config` saves, and `reload` brings
	// back what was saved. ask makes the line that starts with it ask a yes/no question first.
	nx bool
	// leak is printed after every answer; logAfterPrompt is a log message the router prints right after the prompt.
	leak           []string
	logAfterPrompt string
	conAttempts    int      // wrong console passwords so far, across attaches
	deny           []string // the lab's deny_prefixes, read from the config the harness wrote
	ask            string
	startup        []string
	bootVar        string // NX-OS: the boot variable set with `boot nxos`; with none a reload leaves the switch at the loader
	bootSilent     bool   // NX-OS: `boot nxos` is never answered
	noImageLine    bool   // NX-OS: `show version` has no image file line
	nxConsoleAddr  string // NX-OS: the rem_addr a console record carries
	pager          bool   // NX-OS console sessions page their output until `terminal length 0`
	wrongSendsExec bool   // on ERROR over SSH the router sends the exec request after a wrong password too
	conEcho        bool   // the console echoes what is typed at its prompts, whole and broken over two lines
	console        bool   // records say the session came from the console
	down           bool   // the switch is reloading and answers nothing
	reloaded       bool   // the switch has been reloaded once
	startUp        string // NX-OS: the uptime shown before a reload ("0 day(s), 0 hour(s), 14 minute(s), 0 second(s)")
	noRestart      bool   // a reload that changes nothing: the uptime goes on
	saveSilent     bool   // NX-OS: the save is never answered
	// refuseLine makes a configuration line that holds it a syntax error; failCommit makes every commit fail; unchecked leaves a
	// session that was opened before the lists were in unchecked by port49 (the question A-undo asks); loginDelay makes a login slow.
	refuseLine string
	saveFails  bool // `copy running-config startup-config` fails and saves nothing
	// noPortUsers makes every token login fail: no port49 user can log in.
	noPortUsers bool
	failCommit  bool
	unchecked   bool
	loginDelay  time.Duration
	// silent plays servers that never answer: once the lists are in, a login and every command wait silentWait and are then
	// answered by the router itself, and port49 records nothing.
	silent     bool
	silentWait time.Duration
	// localRefuse makes the router refuse every command by itself, in its own words, and tell port49 nothing.
	localRefuse bool
	// confirmUndone is how many `commit confirmed` timers ran out.
	confirmUndone int
	// commitConfirms counts the `commit` lines taken while a confirmed commit was waiting.
	confirmed bool
	helps     []string // what was typed before each `?`
	pending   int      // the id of the commit confirmed that waits for its confirmation
}

func (r *fakeXR) has(prefix string) bool {
	for _, ln := range r.running {
		if strings.HasPrefix(strings.TrimSpace(ln), prefix) {
			return true
		}
	}
	return false
}

// consoleLocal and consoleCmdLocal: the console has a list of its own (the candidate lines of TestL100ConsoleLines) that names local.
func (r *fakeXR) consoleLocal() bool {
	return r.has("aaa authentication login CONSOLE local") && r.has("login authentication CONSOLE")
}
func (r *fakeXR) consoleCmdLocal() bool {
	return r.has("aaa authorization commands CONSOLE local") && r.has("authorization commands CONSOLE") && r.has("authorization exec CONSOLE")
}
func (r *fakeXR) aaaLogin() bool { return r.has("aaa authentication login default group port49") }
func (r *fakeXR) cmdAuth() bool  { return r.has("aaa authorization commands default group port49") }

func (r *fakeXR) record(event, verdict, reason, user string) {
	r.recordM(event, verdict, reason, user, "")
}

func (r *fakeXR) recordM(event, verdict, reason, user, method string) {
	rec := map[string]any{
		"ts":      time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00"),
		"event":   event,
		"verdict": verdict,
		"reason":  reason,
		"device":  map[string]any{"address": r.node, "name": r.node},
		"session": map[string]any{"ctx_id": "ctx", "username": user, "rem_addr": "172.100.100.1", "port": "ssh"},
	}
	if method != "" {
		rec["packet_fields"] = map[string]any{"authen_type": "ascii", "service": "login", "authen_method": method, "priv_lvl": 15}
	}
	if r.console {
		rem := "console"
		if r.nx {
			rem = r.nxConsoleAddr // what NX-OS sends for its console is not known: the tests try more than one value
		}
		rec["session"] = map[string]any{"ctx_id": "ctx", "username": user, "rem_addr": rem, "port": "ttyS0"}
	}
	b, _ := json.Marshal(rec)
	f, err := os.OpenFile(r.logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

func (r *fakeXR) tokenOf(user string) (string, bool) {
	r.v.l.mu.Lock()
	defer r.v.l.mu.Unlock()
	s, ok := r.v.l.seeds[user]
	return s.Login, ok
}

func (r *fakeXR) mintTokens() {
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

// login: the rules, written once.
//   - no login list from port49 in the config: the router's own users;
//   - the list in, port49d up, the router in the inventory: port49 decides, and a deny is final (break-glass is not a port49 user);
//   - the list in, the router outside the inventory or port49d stopped: port49d does not answer and the router's own users work.
func (r *fakeXR) login(user, pw string) (ok, portUser bool) {
	if r.refuseLogin || r.down {
		return false, false
	}
	own := user == breakglassUser && pw == breakglassPassword
	if !r.aaaLogin() {
		return own, false
	}
	if r.silent {
		time.Sleep(r.silentWait)
		return own, false
	}
	switch {
	case r.port49d == "error" && r.nx:
		// NX-OS on ERROR: the login lands (the exec request is not asked of port49) and port49 then refuses the commands.
		r.record("redeem", "deny", "store_unavailable", user)
		return own, false
	case r.port49d == "error":
		// As measured on XRd: the router takes the local password, then port49 answers the exec request with a failure.
		r.record("redeem", "deny", "store_unavailable", user)
		method := "not_set" // over SSH XR sent the exec request with no method, as measured
		if r.console {
			method = "local"
		}
		if own || (r.wrongSendsExec && user == breakglassUser) {
			r.recordM("authorize_session", "deny", "store_unavailable", user, method)
		}
		return false, false
	case r.port49d != "up":
		return own, false
	case r.v.inv == "out":
		r.record("redeem", "deny", "unadmitted_source", user)
		return own, false
	}
	if login, found := r.tokenOf(user); found && pw == login && !r.noPortUsers {
		r.record("redeem", "allow", "ok", user)
		return true, true
	}
	r.record("redeem", "deny", "token_not_found", user)
	return false, false
}

type fakeXRSess struct {
	r        *fakeXR
	user     string
	portUser bool
	console  bool   // opened on the console
	paged    bool   // an NX-OS console that pages its output until `terminal length 0` is typed
	mode     string // "exec", "config"
	cand     []string
	asking   bool   // `end` asked its question
	old      bool   // opened before the lists were in
	question string // NX-OS: the line a yes/no question is about; "reload" for the reload's
	out      *syncBuf
}

func (s *fakeXRSess) say(text string) { _, _ = s.out.Write([]byte(text)) }

func (s *fakeXRSess) prompt() string {
	p := "RP/0/RP0/CPU0:" + s.r.node
	if s.r.nx {
		p = s.r.node
	}
	if s.mode == "config" {
		p += "(config)"
	}
	return p + "#"
}

func (s *fakeXRSess) reply(words ...string) {
	var b strings.Builder
	for _, w := range words {
		b.WriteString(w + "\r\n")
	}
	for _, w := range s.r.leak { // lines a router prints that a note must never keep (made-up values, see the tests)
		b.WriteString(w + "\r\n")
	}
	s.say(b.String() + s.prompt())
	if s.r.logAfterPrompt != "" {
		s.say("\r\n" + s.r.logAfterPrompt + "\r\n")
	}
}

// authorized: with command authorization on, port49 answers for a port49 user (permit) and for break-glass when the router is in
// the inventory and port49d is up (deny). Otherwise the router answers by itself.
func (s *fakeXRSess) authorized(cmd string) bool {
	r := s.r
	if r.silent {
		if r.cmdAuth() {
			time.Sleep(r.silentWait)
		}
		return true
	}
	if s.console && r.consoleCmdLocal() {
		return true
	}
	if r.nx && r.port49d == "error" && r.cmdAuth() && !s.portUser {
		r.record("authorize_command", "deny", "store_unavailable", s.user)
		return false
	}
	if !r.cmdAuth() || r.port49d != "up" || r.v.inv == "out" {
		return true
	}
	if r.unchecked && s.old {
		return true
	}
	if r.localRefuse {
		return false
	}
	// The lab's own deny rules name a command and refuse it for everyone (deny_prefixes of the config the harness writes).
	for _, p := range r.deny {
		if strings.HasPrefix(cmd, p) {
			r.record("authorize_command", "deny", "no_permit_dominates_deny", s.user)
			return false
		}
	}
	if s.portUser {
		r.record("authorize_command", "permit", "permit_dominates", s.user)
		return true
	}
	// A session port49 holds no context for (break-glass is no port49 user).
	r.record("authorize_command", "deny", "context_missing", s.user)
	return false
}

func (r *fakeXR) openSSH(user, pw string) (*cliConn, error) {
	time.Sleep(r.loginDelay)
	r.mu.Lock()
	ok, portUser := r.login(user, pw)
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")
	}
	s := &fakeXRSess{r: r, user: user, portUser: portUser, mode: "exec", out: &syncBuf{}, old: !r.cmdAuth()}
	pr, pw2 := io.Pipe()
	c := &cliConn{name: "fake xr ssh", in: pw2, out: s.out, close: func() { _ = pw2.Close() }}
	r.mu.Lock()
	s.say("\r\n" + s.prompt())
	r.mu.Unlock()
	go func() {
		// XR reads a byte at a time: a `?` is answered at once, Ctrl-U clears the line, a line ending runs it.
		br := bufio.NewReader(pr)
		var buf []byte
		for {
			b, err := br.ReadByte()
			if err != nil {
				return
			}
			r.mu.Lock()
			switch b {
			case '\n':
				s.handle(strings.TrimRight(string(buf), "\r"))
				buf = nil
			case '\x15':
				buf = nil
			case '?':
				r.helps = append(r.helps, string(buf))
				s.say("\r\n  <30-300>  Commit confirmation timeout in seconds\r\n  <cr>\r\n" + s.prompt() + string(buf))
			default:
				buf = append(buf, b)
			}
			r.mu.Unlock()
		}
	}()
	return c, nil
}

func (s *fakeXRSess) handle(line string) {
	r := s.r
	t := strings.TrimSpace(line)
	s.say(line + "\r\n") // the device echoes what is typed
	if s.question != "" {
		q := s.question
		s.question = ""
		switch {
		case q == "reload" && (t == "y" || t == "yes"):
			r.reload()
			return
		case q != "reload" && t == "yes":
			s.cand = append(s.cand, q)
			r.apply(s)
		}
		s.say(s.prompt())
		return
	}
	if s.asking {
		s.asking = false
		switch t {
		case "no":
			s.cand, s.mode = nil, "exec"
		case "yes":
			r.apply(s)
			s.mode = "exec"
		}
		s.say(s.prompt())
		return
	}
	if strings.HasPrefix(t, "do ") {
		t = strings.TrimPrefix(t, "do ")
		s.exec(t, true)
		return
	}
	if s.mode == "config" {
		s.config(line, t)
		return
	}
	s.exec(t, false)
}

func (s *fakeXRSess) exec(t string, fromConfig bool) {
	r := s.r
	if t != "terminal length 0" && !s.authorized(t) {
		s.reply("% This command is not authorized")
		return
	}
	switch {
	case t == "terminal length 0":
		s.paged = false
		s.reply()
	case t == "show version" && r.nx && s.paged:
		s.say("Cisco Nexus Operating System (NX-OS) Software\r\n --More-- ")
	case t == "show version" && r.nx:
		up := "Kernel uptime is 3 day(s), 4 hour(s), 5 minute(s), 6 second(s)"
		if r.startUp != "" {
			up = "Kernel uptime is " + r.startUp
		}
		if r.reloaded && !r.noRestart {
			up = "Kernel uptime is 0 day(s), 0 hour(s), 0 minute(s), 1 second(s)"
		}
		words := []string{"Cisco Nexus Operating System (NX-OS) Software"}
		if !r.noImageLine {
			words = append(words, "  NXOS image file is: bootflash:///nxos64-cs.10.6.2.F.bin")
		}
		s.reply(append(words, up)...)
	case r.nx && t == "show boot":
		if r.bootVar == "" {
			s.reply("Current Boot Variables:", "NXOS variable = ")
		} else {
			s.reply("Current Boot Variables:", "NXOS variable = "+r.bootVar)
		}
	case r.nx && t == "dir bootflash:":
		s.reply("  1234567  Dec 19 06:00:00 2026  nxos64-cs.10.6.2.F.bin")
	case t == "show version":
		s.reply("Cisco IOS XR Software, Version 26.1.1")
	case r.nx && t == "configure terminal":
		s.mode = "config"
		s.reply()
	case r.nx && t == "copy running-config startup-config" && r.saveSilent:
		// no answer at all
	case r.nx && t == "copy running-config startup-config" && r.saveFails:
		s.reply("% Error: the copy failed")
	case r.nx && t == "copy running-config startup-config":
		r.startup = append([]string(nil), r.running...)
		s.reply("[########################################] 100%", "Copy complete.")
	case r.nx && t == "reload":
		s.question = "reload"
		s.say("This command will reboot the system. (y/n)?  [n] ")
	case t == "show running-config" || t == "show running-config aaa":
		words := []string{"Building configuration...", "!! IOS XR Configuration", "hostname " + r.node}
		if r.nx {
			words = []string{"!Command: show running-config", "hostname " + r.node}
		}
		for _, ln := range r.running {
			if strings.HasPrefix(ln, "tacacs-server host ") {
				f := strings.Fields(ln)
				words = append(words, "tacacs-server host "+f[2]+" port 49")
				continue
			}
			words = append(words, ln)
		}
		s.reply(words...)
	case t == "show configuration commit changes last 1":
		s.reply(r.last...)
	case t == "configure":
		s.mode = "config"
		s.reply()
	case t == "rollback configuration last 1":
		keep := r.running[:0]
		for _, ln := range r.running {
			drop := false
			for _, l := range r.last {
				if ln == l {
					drop = true
				}
			}
			if !drop {
				keep = append(keep, ln)
			}
		}
		r.running = keep
		s.reply("Loading Rollback Changes.", "Committing.")
	case t == "end" && !fromConfig:
		s.reply("% Invalid input detected at '^' marker.")
	default:
		s.reply("% Invalid input detected at '^' marker.")
	}
}

func (s *fakeXRSess) config(line, t string) {
	r := s.r
	if r.nx {
		s.nxConfig(line, t)
		return
	}
	switch {
	case t == "":
		s.reply()
	case strings.HasPrefix(t, "!"):
		s.reply()
	case t == "end", t == "exit":
		if !s.authorized(t) {
			s.reply("% This command is not authorized")
			return
		}
		if len(s.cand) > 0 {
			s.asking = true
			s.say("Uncommitted changes found, commit them before exiting(yes/no/cancel)? [cancel]:")
			return
		}
		s.mode = "exec"
		s.reply()
	case t == "show configuration", t == "show configuration merge":
		s.reply(s.cand...)
	case t == "show configuration failed":
		var bad []string
		for _, ln := range s.cand {
			if strings.Contains(ln, "<") {
				bad = append(bad, "!! SEMANTIC ERRORS: "+strings.TrimSpace(ln))
			}
		}
		s.reply(bad...)
	case strings.HasPrefix(t, "commit confirmed"):
		if !s.authorized(t) {
			s.reply("% This command is not authorized")
			return
		}
		if ok := r.commit(s); !ok {
			s.reply("% Failed to commit one or more configuration items during a pseudo-atomic operation. All changes made have been reverted. Please issue 'show configuration failed' from this session to view the errors")
			return
		}
		r.pending++
		id := r.pending
		undo := append([]string(nil), r.last...)
		go func() {
			time.Sleep(l100ConfirmTimer)
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.pending == id {
				keep := r.running[:0]
				for _, ln := range r.running {
					drop := false
					for _, l := range undo {
						if ln == l {
							drop = true
						}
					}
					if !drop {
						keep = append(keep, ln)
					}
				}
				r.running = keep
				r.confirmUndone++
			}
		}()
		s.reply()
	case t == "commit":
		if !s.authorized(t) {
			s.reply("% This command is not authorized")
			return
		}
		if r.pending != 0 {
			r.pending = 0 // a plain commit confirms
			s.reply()
			return
		}
		if ok := r.commit(s); !ok {
			s.reply("% Failed to commit one or more configuration items during a pseudo-atomic operation. All changes made have been reverted. Please issue 'show configuration failed' from this session to view the errors")
			return
		}
		s.reply()
	case strings.HasPrefix(t, "no aaa "), strings.HasPrefix(t, "no ") && strings.Contains(t, "CONSOLE"):
		if !s.authorized(t) {
			s.reply("% This command is not authorized")
			return
		}
		want := strings.TrimPrefix(t, "no ")
		s.cand = append(s.cand, "!no "+want)
		s.reply()
	default:
		if !s.authorized(t) {
			s.reply("% This command is not authorized")
			return
		}
		if r.refuseLine != "" && strings.Contains(t, r.refuseLine) {
			s.reply("% Invalid input detected at '^' marker.")
			return
		}
		s.cand = append(s.cand, line)
		s.reply()
	}
}

// commit applies the candidate unless a line still holds a placeholder (`<`), which reverts it all and keeps it pending.
func (r *fakeXR) commit(s *fakeXRSess) bool {
	if r.failCommit {
		return false
	}
	for _, ln := range s.cand {
		if strings.Contains(ln, "<") {
			return false
		}
	}
	r.apply(s)
	return true
}

func (r *fakeXR) apply(s *fakeXRSess) {
	r.last = nil
	for _, ln := range s.cand {
		if strings.HasPrefix(ln, "!no ") {
			want := strings.TrimPrefix(ln, "!no ")
			keep := r.running[:0]
			for _, h := range r.running {
				if strings.TrimSpace(h) != want {
					keep = append(keep, h)
				}
			}
			r.running = keep
			continue
		}
		r.running = append(r.running, strings.TrimRight(ln, " "))
		r.last = append(r.last, strings.TrimRight(ln, " "))
	}
	s.cand = nil
}

// fakeXREnv is L100's environment on a fake XR router, built as a lab run builds it, with the waits cut short.
func fakeXREnv(t *testing.T) (*l100Env, *fakeXR) { return fakeEnv(t, "xrd261") }

// fakeNXEnv is the same on a fake NX-OS switch.
func fakeNXEnv(t *testing.T) (*l100Env, *fakeXR) {
	v, r := fakeEnv(t, "nxos106")
	r.nx = true
	oldSave := l100SaveWait
	l100SaveWait = 1500 * time.Millisecond
	t.Cleanup(func() { l100SaveWait = oldSave })
	oldD, oldU, oldP, oldS, oldR := l100ReloadDown, l100ReloadUp, l100ReloadPoll, l100ReloadSettle, l100Serves
	l100ReloadDown, l100ReloadUp, l100ReloadPoll, l100ReloadSettle = 3*time.Second, 5*time.Second, 50*time.Millisecond, 10*time.Millisecond
	l100Serves = func(*l100Env) bool { r.mu.Lock(); defer r.mu.Unlock(); return !r.down }
	t.Cleanup(func() {
		l100ReloadDown, l100ReloadUp, l100ReloadPoll, l100ReloadSettle, l100Serves = oldD, oldU, oldP, oldS, oldR
	})
	return v, r
}

func fakeEnv(t *testing.T, sel string) (*l100Env, *fakeXR) {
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
		t.Fatalf("%v %v", rows, err)
	}
	v := l100Prepare(t, rows[0])
	oldQ, oldS, oldW, oldWA, oldWN, oldCS, oldSSH := l96Quiet, l98Settle, l98ConfigWait, l98WaitForAll, l98WaitForNext, l96ConsoleWake, l96SSHPromptWait
	l96Quiet, l98Settle, l98ConfigWait = 5*time.Millisecond, time.Millisecond, 500*time.Millisecond
	l98WaitForAll, l98WaitForNext, l96ConsoleWake, l96SSHPromptWait = 3*time.Second, 20*time.Millisecond, 300*time.Millisecond, 500*time.Millisecond
	oldRetry := l98OpenRetryWait
	l98OpenRetryWait = 10 * time.Millisecond
	oldQ2 := l100HelpQuiet
	l100HelpQuiet = 60 * time.Millisecond
	oldC, oldI, oldR, oldP, oldT, oldSl, oldOne, oldPU, oldPN := l100CommitWait, l100InventoryWait, l100RefusalWithin, l100ProbeEvery, l100ConfirmTimer, l100ConfirmSlack, l100OneWrite, l100PortUserWithin, l100PortUserNoAAA
	l100CommitWait, l100InventoryWait, l100RefusalWithin, l100ProbeEvery = 3*time.Second, 50*time.Millisecond, 2*time.Second, 20*time.Millisecond
	l100ConfirmTimer, l100ConfirmSlack, l100OneWrite = 3*time.Second, 500*time.Millisecond, 5*time.Second
	l100PortUserWithin, l100PortUserNoAAA = 5*time.Second, 300*time.Millisecond
	t.Cleanup(func() {
		l98OpenRetryWait, l100HelpQuiet = oldRetry, oldQ2
		l96Quiet, l98Settle, l98ConfigWait, l98WaitForAll, l98WaitForNext, l96ConsoleWake, l96SSHPromptWait = oldQ, oldS, oldW, oldWA, oldWN, oldCS, oldSSH
		l100CommitWait, l100InventoryWait, l100RefusalWithin, l100ProbeEvery, l100ConfirmTimer, l100ConfirmSlack, l100OneWrite, l100PortUserWithin, l100PortUserNoAAA = oldC, oldI, oldR, oldP, oldT, oldSl, oldOne, oldPU, oldPN
	})
	r := &fakeXR{t: t, v: v, node: v.node, port49d: "up", deny: labDenyPrefixes(t, v.cfgPath)}
	r.logPath = filepath.Join(t.TempDir(), "decisions.jsonl")
	l := v.l
	l.logPath = r.logPath
	l.errPath = filepath.Join(t.TempDir(), "port49d.err")
	l.simSSH = r.openSSH
	l.simStop = func() error { r.mu.Lock(); r.port49d = "stopped"; r.mu.Unlock(); return nil }
	l.simStart = func(cfg string, resume bool) error {
		r.mu.Lock()
		r.port49d = "up"
		if raw, err := os.ReadFile(cfg); err == nil && strings.Contains(string(raw), "fault_file") {
			r.port49d = "error" // the router answers by itself, as with port49d stopped
		}
		r.mu.Unlock()
		r.mintTokens()
		if inv, err := os.ReadFile(v.invPath); err == nil {
			if f, err := os.OpenFile(l.errPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				fmt.Fprintf(f, "port49d: listening on [::]:49, metrics on 127.0.0.1:9049, %d devices admitted\n", l98InventoryDevices(string(inv)))
				f.Close()
			}
		}
		return nil
	}
	v.guard = func() error { return nil }
	v.deployRouter = func() bool {
		r.mu.Lock()
		r.running, r.last, r.pending, r.bootVar = nil, nil, 0, ""
		r.mu.Unlock()
		_ = os.WriteFile(r.logPath, nil, 0o600)
		r.mu.Lock()
		r.port49d = "up"
		r.mu.Unlock()
		r.mintTokens()
		return true
	}
	old := l96AcceptsFn
	l96AcceptsFn = func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.port49d != "stopped" }
	t.Cleanup(func() { l96AcceptsFn = old })
	t.Cleanup(func() { v.l.removeStaged() })
	return v, r
}

func (v *l100Env) stepNamed(o *l100Obs, label string) *l100Step {
	for i := range o.Steps {
		if o.Steps[i].Label == label {
			return &o.Steps[i]
		}
	}
	return nil
}

// labDenyPrefixes is the deny_prefixes list of the daemon config the harness wrote: the fake router refuses what the real lab
// refuses, taken from the same file, so the two cannot drift apart.
func labDenyPrefixes(t *testing.T, cfgPath string) []string {
	t.Helper()
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	in := false
	for _, ln := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(trim, "deny_prefixes:"):
			in = true
		case in && strings.HasPrefix(trim, "- "):
			out = append(out, strings.Trim(strings.TrimPrefix(trim, "- "), `"`))
		case in && trim != "" && !strings.HasPrefix(trim, "#"):
			in = false
		}
	}
	if len(out) == 0 {
		t.Fatal("the lab config has no deny_prefixes: the fake router would refuse nothing the lab refuses")
	}
	return out
}

// The fake refuses what the lab refuses: `show clock` for everyone, `show version` for none.
func TestTheFakeRouterTakesItsDenyRulesFromTheLabConfig(t *testing.T) {
	_, r := fakeXREnv(t)
	has := func(p string) bool {
		for _, d := range r.deny {
			if d == p {
				return true
			}
		}
		return false
	}
	if !has("show clock") || !has("reload") || has("show version") {
		t.Errorf("deny rules read: %v", r.deny)
	}
}

// nxConfig is a line typed in NX-OS configuration mode: it applies at once. Rules, written once: a line is checked by port49
// once `aaa authorization config-commands` is in (break-glass is refused, a port49 user is allowed); a line that starts with
// the fake's ask word asks a yes/no question first and applies only if the answer is yes; a line with `bogus` is refused.
func (s *fakeXRSess) nxConfig(line, t string) {
	r := s.r
	switch {
	case t == "", strings.HasPrefix(t, "!"):
		s.reply()
	case t == "end" || t == "exit":
		if !s.authorized(t) {
			s.reply("% This command is not authorized")
			return
		}
		s.mode = "exec"
		s.reply()
	case strings.HasPrefix(t, "boot nxos ") && r.bootSilent:
		// the switch is still verifying the image: no answer, no prompt
	case strings.HasPrefix(t, "boot nxos "):
		r.bootVar = strings.TrimPrefix(t, "boot nxos ")
		s.reply()
	case strings.Contains(t, "bogus"), r.refuseLine != "" && strings.Contains(t, r.refuseLine):
		s.reply("% Invalid command at '^' marker.")
	default:
		if r.has("aaa authorization config-commands default group port49") && r.port49d == "up" && r.v.inv != "out" && !s.portUser {
			r.record("authorize_command", "deny", "no_role_for_command", s.user)
			s.reply("% Authorization failed")
			return
		}
		if r.ask != "" && strings.HasPrefix(t, r.ask) {
			s.question = line
			s.say("This changes how every command is checked. Do you want to continue? (yes/no) [n] ")
			return
		}
		s.cand = append(s.cand, line)
		r.apply(s)
		s.reply()
	}
}

// reload brings back the saved config; the switch answers nothing for a moment.
func (r *fakeXR) reload() {
	r.running = append([]string(nil), r.startup...)
	r.reloaded = true
	r.down = true
	if r.bootVar == "" {
		return // no boot variable: the switch stops at the boot loader and never comes back
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		r.mu.Lock()
		r.down = false
		r.mu.Unlock()
	}()
}
