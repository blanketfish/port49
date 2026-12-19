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
	nx      bool
	ask     string
	startup []string
	down    bool // the switch is reloading and answers nothing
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

func (r *fakeXR) aaaLogin() bool { return r.has("aaa authentication login default group port49") }
func (r *fakeXR) cmdAuth() bool  { return r.has("aaa authorization commands default group port49") }

func (r *fakeXR) record(event, verdict, reason, user string) {
	rec := map[string]any{
		"ts":      time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00"),
		"event":   event,
		"verdict": verdict,
		"reason":  reason,
		"device":  map[string]any{"nas": r.node, "name": r.node},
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
	switch {
	case r.port49d != "up":
		return own, false
	case r.v.inv == "out":
		r.record("redeem", "deny", "unadmitted_source", user)
		return own, false
	}
	if login, found := r.tokenOf(user); found && pw == login {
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
	mode     string // "exec", "config"
	cand     []string
	asking   bool   // `end` asked its question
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
	s.say(b.String() + s.prompt())
}

// authorized: with command authorization on, port49 answers for a port49 user (permit) and for break-glass when the router is in
// the inventory and port49d is up (deny). Otherwise the router answers by itself.
func (s *fakeXRSess) authorized(cmd string) bool {
	r := s.r
	if !r.cmdAuth() || r.port49d != "up" || r.v.inv == "out" {
		return true
	}
	if r.localRefuse {
		return false
	}
	if s.portUser {
		r.record("authorize_command", "permit", "ok", s.user)
		return true
	}
	r.record("authorize_command", "deny", "no_role_for_command", s.user)
	return false
}

func (r *fakeXR) openSSH(user, pw string) (*cliConn, error) {
	r.mu.Lock()
	ok, portUser := r.login(user, pw)
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")
	}
	s := &fakeXRSess{r: r, user: user, portUser: portUser, mode: "exec", out: &syncBuf{}}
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
	case t == "terminal length 0", t == "show clock":
		if t == "show clock" {
			s.reply("10:00:00.000 UTC Mon Dec 19 2026")
			return
		}
		s.reply()
	case r.nx && t == "configure terminal":
		s.mode = "config"
		s.reply()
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
	case t == "end":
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
	case strings.HasPrefix(t, "no aaa "):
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
		s.cand = append(s.cand, line)
		s.reply()
	}
}

// commit applies the candidate unless a line still holds a placeholder (`<`), which reverts it all and keeps it pending.
func (r *fakeXR) commit(s *fakeXRSess) bool {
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
	oldD, oldU, oldP, oldS, oldR := l100ReloadDown, l100ReloadUp, l100ReloadPoll, l100ReloadSettle, l100Reachable
	l100ReloadDown, l100ReloadUp, l100ReloadPoll, l100ReloadSettle = 3*time.Second, 5*time.Second, 50*time.Millisecond, 10*time.Millisecond
	l100Reachable = func(string) bool { r.mu.Lock(); defer r.mu.Unlock(); return !r.down }
	t.Cleanup(func() {
		l100ReloadDown, l100ReloadUp, l100ReloadPoll, l100ReloadSettle, l100Reachable = oldD, oldU, oldP, oldS, oldR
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
	r := &fakeXR{t: t, v: v, node: v.node, port49d: "up"}
	r.logPath = filepath.Join(t.TempDir(), "decisions.jsonl")
	l := v.l
	l.logPath = r.logPath
	l.errPath = filepath.Join(t.TempDir(), "port49d.err")
	l.simSSH = r.openSSH
	l.simStop = func() error { r.mu.Lock(); r.port49d = "stopped"; r.mu.Unlock(); return nil }
	l.simStart = func(cfg string, resume bool) error {
		r.mu.Lock()
		r.port49d = "up"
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
		r.running, r.last, r.pending = nil, nil, 0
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

// Cell C: the file is pasted with port49d stopped and committed; the router then shows every line, and answers a command.
func TestL100CellCOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellC()
	o := v.cell100("C")
	if o == nil || o.Missing != "" {
		t.Fatalf("cell C did not run: %+v", o)
	}
	if !r.aaaLogin() || !r.cmdAuth() {
		t.Errorf("the router's config does not hold the file: %v", r.running)
	}
	if got := strings.Join(o.Facts, "; "); !strings.Contains(got, "the config read back: all") {
		t.Errorf("the config was not read back as all lines: %s", got)
	}
	for _, l := range o.Lines {
		if l.Verdict != "accepted" {
			t.Errorf("line %d %s: %s", l.N, l.Text, l.Verdict)
		}
	}
}

// Cell A: outside the inventory, the pasting session works; once the router joins, port49 refuses it, and a recorded refusal comes
// before any attempt to undo. The undo is typed in the pasting session and is refused too.
func TestL100CellAUndoOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.afterOutThenIn("A-undo", []string{"configure", "no aaa authorization commands default group port49 local", "commit"})
	o := v.cell100("A-undo")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	if v.inv != "in" {
		t.Errorf("the router was not added to the inventory: %q", v.inv)
	}
	if !strings.Contains(strings.Join(o.Facts, "; "), "a probe in the pasting session: refused_with_record") {
		t.Errorf("no recorded refusal: %v", o.Facts)
	}
	st := v.stepNamed(o, "attempt 2")
	if st == nil || !st.denied() {
		t.Errorf("the undo attempt was not refused with a port49 record: %+v", st)
	}
	if !r.cmdAuth() {
		t.Error("the undo went through although port49 refused it")
	}
	if st := v.stepNamed(o, "new break-glass login"); st == nil || !strings.Contains(st.Said, "no session") {
		t.Errorf("a new break-glass login was expected to be refused by port49: %+v", st)
	}
}

// Cell A also asks a port49 user, whose commands are allowed.
func TestL100CellAGivesAPortUserAWayIn(t *testing.T) {
	v, _ := fakeXREnv(t)
	v.afterOutThenIn("A", nil)
	o := v.cell100("A")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	var found bool
	for _, s := range o.Steps {
		if strings.HasPrefix(s.Label, "port49 user (") && s.Cmd == "show clock" {
			found = true
			if !s.asked() || s.denied() {
				t.Errorf("a port49 user's command must carry a permit record: %+v", s)
			}
		}
	}
	if !found {
		t.Error("no port49 user step")
	}
}

// B-bad: the placeholder line makes the commit fail; the harness records the three views, the failed commit is read as refused,
// `end` with a change pending is answered no, and the router still has no AAA.
func TestL100CellBBadOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellBBad()
	o := v.cell100("B-bad")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	if st := v.stepNamed(o, "commit"); st == nil || v.classifyLine(st.Said) != "refused" {
		t.Errorf("a failed commit must read as refused: %+v", st)
	}
	if r.aaaLogin() {
		t.Error("the failed commit reverted nothing")
	}
	got := strings.Join(o.Facts, "; ")
	if !strings.Contains(got, "yes/no/cancel") || !strings.Contains(got, "answered no") {
		t.Errorf("the question at `end` was not recorded: %s", got)
	}
	views := 0
	for _, s := range o.Steps {
		if s.Label == "before the commit" {
			views++
		}
	}
	if views != 3 {
		t.Errorf("%d views before the commit, want 3", views)
	}
}

// B-cut: a session closed before the commit leaves nothing.
func TestL100CellBCutOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellBCut()
	o := v.cell100("B-cut")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	if r.aaaLogin() {
		t.Error("a session closed before commit left AAA on the router")
	}
	if got := strings.Join(o.Facts, "; "); !strings.Contains(got, "none") {
		t.Errorf("the read back after the cut did not say none of the lines are there: %s", got)
	}
}

// B1: after the lockout the router leaves the inventory and, after the wait, break-glass undoes the file.
func TestL100CellB1OnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellB1()
	o := v.cell100("B1")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	if !strings.Contains(strings.Join(o.Facts, "; "), "refused): true") {
		t.Errorf("the lockout was not recorded: %v", o.Facts)
	}
	if r.cmdAuth() {
		t.Error("break-glass did not undo command authorization after the router left the inventory")
	}
}

// Cell F: the file with its comments in one write is accepted and committed; the XR prompt ends the wait.
func TestL100CellFOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.cellF()
	o := v.cell100("F")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	if len(o.Lines) != 1 || o.Lines[0].Verdict != "accepted" {
		t.Errorf("the one write was not accepted: %+v", o.Lines)
	}
	if !r.aaaLogin() {
		t.Error("the commit did not apply the file")
	}
}

// E1 to E4: after the timer the AAA lines are gone when nobody confirms, and stay when the pasting session or a port49 user does.
func TestL100CellsEOnAFakeXR(t *testing.T) {
	for _, tc := range []struct {
		id      string
		wantOn  bool
		wantSay string
	}{
		{"E1", false, "break-glass reads the config"},
		{"E2", false, "break-glass reads the config"}, // break-glass is refused by port49 when it types `commit`: nobody confirmed
		{"E3", true, "port49 still refuses break-glass"},
		{"E4", false, "break-glass reads the config"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			v, r := fakeXREnv(t)
			v.cellE(tc.id)
			o := v.cell100(tc.id)
			if o == nil || o.Missing != "" {
				t.Fatalf("the cell did not run: %+v", o)
			}
			if tc.id == "E1" {
				if len(r.helps) != 1 || r.helps[0] != "commit confirmed " {
					t.Errorf("the help was asked for as %q, want one `commit confirmed ` and no line ending", r.helps)
				}
				if st := v.stepNamed(o, "the help for commit confirmed"); st == nil || !strings.Contains(st.Said, "Commit confirmation timeout") {
					t.Errorf("the help's words were not kept: %+v", st)
				}
			}
			if got := r.aaaLogin(); got != tc.wantOn {
				t.Errorf("AAA on after the timer = %v, want %v (undone %d)", got, tc.wantOn, r.confirmUndone)
			}
			if !strings.Contains(strings.Join(o.Facts, "; "), tc.wantSay) {
				t.Errorf("the judgement is %v, want it to say %q", o.Facts, tc.wantSay)
			}
		})
	}
}

// The whole XR run on the fake: every cell is there, the note renders, and no secret is in it.
func TestL100WholeRunOnAFakeXR(t *testing.T) {
	v, _ := fakeXREnv(t)
	v.run()
	out, err := v.n.render()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"S", "C", "A", "A-undo", "A-roll", "B", "B-bad", "B-cut", "B1", "F", "E1", "E2", "E3", "E4"} {
		if !strings.Contains(out, "| "+id+" | ") {
			t.Errorf("the note has no row for cell %s", id)
		}
	}
	if strings.Contains(out, "labsecret") {
		t.Error("the lab key is in the note")
	}
}

// A router that refuses the probe in its own words and records nothing: the cell says so, and types no undo (there is no
// recorded refusal to undo).
func TestL100CellAUndoNamesARefusalByTheRouterItself(t *testing.T) {
	v, r := fakeXREnv(t)
	r.localRefuse = true
	v.afterOutThenIn("A-undo", []string{"configure", "no aaa authorization commands default group port49 local", "commit"})
	o := v.cell100("A-undo")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	if got := strings.Join(o.Facts, "; "); !strings.Contains(got, "a probe in the pasting session: "+l100RefusedByRouter) {
		t.Errorf("the router's own refusal was not named: %s", got)
	}
	if v.stepNamed(o, "attempt 1") != nil {
		t.Error("an undo was typed with no recorded refusal")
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
		s.mode = "exec"
		s.reply()
	case strings.Contains(t, "bogus"):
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
	r.down = true
	go func() {
		time.Sleep(300 * time.Millisecond)
		r.mu.Lock()
		r.down = false
		r.mu.Unlock()
	}()
}
