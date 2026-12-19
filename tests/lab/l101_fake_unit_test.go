//go:build lab

package lab

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

// l101Junos plays the Junos device for the harness: a configuration with
// commits and rollbacks, sessions, and logins that get the reply the real
// policy engine gives for the files the harness wrote. Its rules are what the
// plan expects of Junos, so a clean run on it shows that the harness reads
// them right, and nothing about a router.
type l101Junos struct {
	mu        sync.Mutex
	r         *l101Run
	host      string
	conf      []string   // the active configuration, `set` lines
	history   [][]string // before each commit, newest first
	confirm   int        // reads left until an unconfirmed commit is undone, 0 for none
	up        bool       // port49d
	commits   int
	mints     int
	sshLogins int

	// The faults.
	denyShowVersion bool   // the device refuses `show version` to everyone
	failCommit      int    // this commit is refused
	loseCommit      int    // this commit says it completed and changes nothing
	refuseConfirmed bool   // `commit confirmed` is refused
	loseConfirmed   bool   // `commit confirmed` says it completed and changes nothing
	silent          string // this user's logins never reach port49d's log
	refuses         string // the device refuses this user by itself, without asking port49d
	afterToken      string // what becomes of a login port49d accepted: "no prompt", "closed" or the client's error
	syslog          string // said between every command and its answer
	garble          bool   // the first `show version` of each session, typed at once, is garbled
	closeAfter      int    // sessions end after this many commits
	cuts            int    // logins cut off for want of a template user
	logged          []string
	logsNothing     bool
	logsTyped       bool   // the device's log holds typed commands and nothing else
	compareSays     string // the answer to the compare command, if not the usual one
	cutOnce         bool   // only the first such login is cut off, the rest are refused
	noRemoteRefuses bool   // such logins are refused in SSH's words
	staysCut        bool   // logins stay cut off when the remote user is back
	dieAt           int    // port49d's start number this ends the test
	starts          int
}

type l101Session struct {
	j       *l101Junos
	user    string
	perms   []string
	class   string
	deny    *regexp.Regexp
	allow   *regexp.Regexp
	buf     string
	writes  int // writes since the last line end
	config  bool
	cand    []string
	garbled bool
	opened  int // commits when it opened
	out     *syncBuf
	done    chan struct{}
	ended   bool
}

func (j *l101Junos) open(user string) *l101Session {
	return &l101Session{j: j, user: user, out: &syncBuf{}, done: make(chan struct{}), opened: j.commits}
}

func (s *l101Session) conn() *cliConn {
	s.prompt()
	return &cliConn{name: "the fake device as " + s.user, prompt: s.user + "@" + s.j.host, in: s, out: s.out, done: s.done}
}

func (s *l101Session) prompt() {
	mark := "> "
	if s.config {
		mark = "# "
	}
	fmt.Fprintf(s.out, "\r\n%s@%s%s", s.user, s.j.host, mark)
}

func (s *l101Session) Write(p []byte) (int, error) {
	s.j.mu.Lock()
	defer s.j.mu.Unlock()
	if s.j.closeAfter > 0 && s.user != breakglassUser && s.j.commits-s.opened >= s.j.closeAfter && !s.ended {
		s.ended = true
		close(s.done)
	}
	if s.ended {
		return 0, errors.New("EOF")
	}
	s.buf += string(p)
	s.writes++
	for {
		line, rest, ok := strings.Cut(s.buf, "\n")
		if !ok {
			return len(p), nil
		}
		once := s.writes == 1
		s.buf, s.writes = rest, 0
		s.line(strings.TrimSpace(line), once)
		s.prompt()
	}
}

func (s *l101Session) may(cmd, need string) bool {
	if s.allow != nil && s.allow.MatchString(cmd) {
		return true
	}
	if s.deny != nil && s.deny.MatchString(cmd) {
		return false
	}
	return slices.Contains(s.perms, "all") || slices.Contains(s.perms, need)
}

func (s *l101Session) say(lines ...string) {
	for _, l := range lines {
		fmt.Fprintf(s.out, "\r\n%s", l)
	}
}

// refuse answers as Junos does to a refused line of several words: a prompt and a refusal for each.
func (s *l101Session) refuse() {
	s.say("       ^", "unknown command.")
	s.prompt()
	s.say("       ^", "unknown command.")
}

func (s *l101Session) line(cmd string, once bool) {
	j := s.j
	if cmd == "" {
		return
	}
	fmt.Fprint(s.out, cmd)
	if j.syslog != "" && s.user != breakglassUser {
		s.say(j.syslog)
	}
	base, _, _ := strings.Cut(cmd, " |")
	if s.config {
		s.configLine(cmd)
		return
	}
	switch {
	case base == "show cli authorization":
		s.say(fmt.Sprintf("Current user: '%s' login: '%s' class '%s'", s.class, s.user, s.class), "Permissions:")
		for _, p := range s.perms {
			s.say("    " + p + "-- Can do " + p)
		}
	case base == "show version":
		switch {
		case j.garble && once && !s.garbled:
			s.garbled = true
			s.refuse()
		case j.denyShowVersion || !s.may(base, "view"):
			s.refuse()
		default:
			s.say("Hostname: "+j.host, "Model: vmx", "Junos: 23.4R2-S2.1")
		}
	case base == "show configuration system host-name":
		if !s.may(base, "view-configuration") {
			s.refuse()
			return
		}
		s.say("host-name " + j.host + ";")
	case strings.HasPrefix(base, "show configuration "):
		prefix := "set " + strings.TrimPrefix(base, "show configuration ")
		if strings.HasSuffix(prefix, "user remote") && j.confirm > 0 {
			if j.confirm--; j.confirm == 0 {
				j.commit(j.history[0])
			}
		}
		for _, l := range j.conf {
			if strings.HasPrefix(l, prefix+" ") {
				s.say(l)
			}
		}
	case base == "show log messages":
		s.say(j.logged...)
	case base == "show system rollback compare 2 0" && s.j.compareSays != "":
		s.say(strings.Split(s.j.compareSays, "\n")...)
	case base == "show system rollback compare 2 0":
		s.say("[edit system login user remote]", "-    class p49-l101-old;", "+    class p49-remote;", "[edit system]",
			`-  x "$9$abcDEF"; ## SECRET-DATA`, `+  y "$6$salt$hash";`)
	case strings.HasPrefix(base, "show system rollback "):
		var n int
		fmt.Sscanf(base, "show system rollback %d", &n)
		if n > len(j.history) {
			s.say("error: rollback file not found")
			return
		}
		for _, l := range j.history[n-1] {
			if i := strings.Index(l, "class p49-"); i >= 0 {
				s.say("    " + l[i:] + ";")
			}
		}
	case base == "show snmp statistics":
		if !s.may(base, "view") {
			s.refuse()
			return
		}
		s.say("SNMP statistics:", "  Input:")
	case cmd == "clear" || cmd == "restart":
		if !s.may(cmd, map[string]string{"clear": "clear", "restart": "reset"}[cmd]) {
			s.refuse()
			return
		}
		s.say("         ^", "syntax error, expecting <command>.")
	case cmd == "configure":
		if !s.may(cmd, "configure") {
			s.refuse()
			return
		}
		s.config, s.cand = true, slices.Clone(j.conf)
		s.say("Entering configuration mode", "", "[edit]")
	default:
		s.refuse()
	}
}

func (j *l101Junos) commit(conf []string) {
	j.history = append([][]string{j.conf}, j.history...)
	j.conf = slices.Clone(conf)
	j.commits++
}

func (s *l101Session) configLine(cmd string) {
	j := s.j
	f := strings.Fields(cmd)
	switch {
	case cmd == "exit":
		s.config = false
		s.say("Exiting configuration mode")
		return
	case f[0] == "set":
		if !slices.Contains(s.cand, cmd) {
			s.cand = append(s.cand, cmd)
		}
	case f[0] == "delete":
		was := "set " + strings.TrimPrefix(cmd, "delete ")
		s.cand = slices.DeleteFunc(s.cand, func(l string) bool { return l == was || strings.HasPrefix(l, was+" ") })
	case f[0] == "rollback":
		var n int
		fmt.Sscanf(cmd, "rollback %d", &n)
		s.cand = slices.Clone(j.history[n-1])
		s.say("load complete")
	case strings.HasPrefix(cmd, "commit confirmed"):
		if j.refuseConfirmed {
			s.say("error: configuration check-out failed")
			break
		}
		if !j.loseConfirmed {
			j.commit(s.cand)
			if cmd == "commit confirmed 1" {
				j.confirm = 2
			}
		}
		s.say("commit confirmed will be automatically rolled back unless confirmed", "commit complete")
	case cmd == "commit":
		j.confirm = 0
		switch j.commits + 1 {
		case j.failCommit:
			s.say("error: configuration check-out failed")
		case j.loseCommit:
			j.commits++
			s.say("commit complete")
		default:
			j.commit(s.cand)
			s.say("commit complete")
		}
	}
	s.say("", "[edit]")
}

// classOf is a template user's class and its permissions, "" where the device has no such user.
func (j *l101Junos) classOf(user string) (class string, perms []string) {
	for _, l := range j.conf {
		if c, ok := strings.CutPrefix(l, "set system login user "+user+" class "); ok {
			class = c
		}
	}
	if class == "super-user" {
		return class, []string{"all"}
	}
	for _, l := range j.conf {
		if p, ok := strings.CutPrefix(l, "set system login class "+class+" permissions "); ok {
			perms = append(perms, p)
		}
	}
	return class, perms
}

func (j *l101Junos) record(event, verdict, reason, user string, attrs []string) {
	if user == j.silent || user == j.refuses {
		return
	}
	rec := map[string]any{"event": event, "verdict": verdict, "reason": reason, "session": map[string]any{"username": user}}
	if len(attrs) > 0 {
		rec["reply"] = map[string]any{"attributes": attrs}
	}
	b, _ := json.Marshal(rec)
	f, err := os.OpenFile(j.r.l.logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(append(b, '\n'))
}

// login is a person's login with a token: port49's answer from the files in force, then the device's.
func (j *l101Junos) login(user, _ string) (*cliConn, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.sshLogins++
	refused := errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")
	if !j.up || user == j.refuses {
		return nil, refused
	}
	inv, err := admission.LoadFile(filepath.Join(j.r.dir, "inventory.yaml"))
	if err != nil {
		return nil, err
	}
	text, err := os.ReadFile(filepath.Join(j.r.dir, "policy.yaml"))
	if err != nil {
		return nil, err
	}
	p, err := bundle.Parse(text, inv, policy.Env{})
	if err != nil {
		return nil, err
	}
	mail := map[string]string{l101Admin: l101AdminMail, l101RO: l101ROMail}[user]
	var attrs []string
	platform := ""
	for _, d := range p.Inventory().Devices {
		if d.Name == j.r.l.p.node {
			res, err := p.Resolve("user:"+mail, d, l101Noon)
			if err != nil {
				return nil, err
			}
			attrs, platform = res.Blob.Attributes, d.Platform
		}
	}
	j.record("redeem", "permit", "token_redeemed", user, nil)
	permitted := platform != l101Homemade
	if permitted {
		j.record("authorize_session", "permit", "session_permitted", user, attrs)
	} else {
		attrs = nil
		j.record("authorize_session", "deny", "service_unsupported", user, nil)
	}
	switch s := j.open(user); j.afterToken {
	case "":
	default:
		return nil, errors.New(j.afterToken)
	case "no prompt":
		fmt.Fprint(s.out, "--- JUNOS 23.4R2 ---\r\n")
		return &cliConn{name: "the fake device", in: s, out: s.out, done: s.done}, nil
	case "closed":
		s.ended = true
		close(s.done)
		return &cliConn{name: "the fake device", in: s, out: s.out, done: s.done}, nil
	}
	if !permitted && slices.Contains(j.conf, "set system tacplus-options strict-authorization") {
		return nil, refused
	}
	s := j.open(user)
	template := "remote"
	val := map[string]string{}
	for _, a := range attrs {
		k, v, _ := strings.Cut(a, "=")
		val[k] = v
	}
	if u := val["local-user-name"]; u != "" {
		if c, _ := j.classOf(u); c != "" {
			template = u
		}
	}
	if s.class, s.perms = j.classOf(template); s.class == "" {
		j.cuts++
		switch {
		case j.logsTyped:
			j.logged = append(j.logged, fmt.Sprintf("Dec 19 05:55:%02d  srx1 mgd[7]: User 'x', command 'show version'", j.cuts))
		case !j.logsNothing:
			j.logged = append(j.logged, fmt.Sprintf("Dec 19 05:55:%02d  srx1 sshd[42]: no template user remote for %s", j.cuts, user),
				fmt.Sprintf("Dec 19 05:55:%02d  srx1 sshd[42]: password x for %s", j.cuts, user))
		}
		switch {
		case j.cutOnce && j.cuts > 1:
			return nil, refused
		case j.noRemoteRefuses:
			return nil, refused
		}
		return nil, errors.New("ssh: handshake failed: EOF")
	}
	if j.cuts > 0 && j.staysCut {
		return nil, errors.New("ssh: handshake failed: EOF")
	}
	s.perms = append(slices.Clone(s.perms), strings.Fields(val["user-permissions"])...)
	if v := val["deny-commands"]; v != "" {
		s.deny = regexp.MustCompile(v)
	}
	if v := val["allow-commands"]; v != "" {
		s.allow = regexp.MustCompile(v)
	}
	return s.conn(), nil
}

// newL101Fake is a run against the fake device, with nothing outside the test's own directory.
func newL101Fake(t *testing.T) (*l101Run, *l101Junos) {
	t.Helper()
	l := &lab{logPath: filepath.Join(t.TempDir(), "decisions.jsonl")}
	l.p.name, l.p.node = "juniper_vjunos-router", "srx1"
	r := newL101Run(&qualEnv{t: t, l: l, cfgText: "session: {staleness_ceiling: 0s}\n"})
	r.dir = t.TempDir()
	r.cfgPath = filepath.Join(r.dir, "port49d.yaml")
	raw, err := os.ReadFile("inventory-lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r.inv = strings.Replace(string(raw), "key_ref: lab_key", "key_ref: k", 1)
	r.export = "set system tacplus-options strict-authorization\ndelete system login class p49-remote\n" +
		"set system login class p49-remote idle-timeout 720\ndelete system login user remote\nset system login user remote class p49-remote\n"
	r.agents = map[string]*l101Person{l101Admin: {user: l101Admin}, l101RO: {user: l101RO}}
	j := &l101Junos{r: r, host: "srx1", logged: []string{"Dec 18 01:00:00  srx1 sshd[1]: an older line about l101ro"}}
	r.quietFor, r.pollEvery, r.promptIn = time.Millisecond, time.Millisecond, 20*time.Millisecond
	r.checkHost = func() {}
	r.signIn = func(*l101Person) error { return nil }
	r.mintFor = func(string) (string, string) { j.mints++; return "token", "" }
	r.askNetconf = func(string) string { return "refused" }
	r.breakglass = func() (string, bool) {
		if j.denyShowVersion {
			return "refused: unknown command.", false
		}
		return "logged in and ran them", !j.up
	}
	l.simSSH = j.login
	l.simStop = func() error { j.up = false; return nil }
	r.startD = func(string) {
		j.up = true
		if j.starts++; j.starts == j.dieAt {
			runtime.Goexit() // what t.Fatalf does
		}
	}
	bg := j.open(breakglassUser)
	bg.perms = []string{"all"}
	r.bg = bg.conn()
	return r, j
}

// l101Walk runs the fake run and returns whether its end was called, after the steps.
func l101Walk(r *l101Run, short bool) (finished bool) {
	if short {
		return l101WalkSteps(r, l101Short, "This was a short run.")
	}
	return l101WalkSteps(r, func(string) bool { return true }, "")
}

func l101WalkSteps(r *l101Run, pick func(string) bool, partial string) (finished bool) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.measure(pick, partial, func() { finished = len(r.bgRows) > 0 || r.stoppedAt != "" })
	}()
	<-done
	return finished
}

func l101Row(rows []string, step, user string) string {
	for _, row := range rows {
		if strings.HasPrefix(row, "| "+step+" |") && strings.Contains(row, "`"+user+"`") {
			return row
		}
	}
	return ""
}

// On a device that does what the plan expects, every step ends as expected.
func TestL101FakeRunsThePlan(t *testing.T) {
	r, _ := newL101Fake(t)
	if !l101Walk(r, false) || r.stoppedAt != "" {
		t.Fatalf("stopped at %q", r.stoppedAt)
	}
	if want := 2 * (len(l101Move) + len(l101Traps)); len(r.rows) != want {
		t.Errorf("%d rows, want %d", len(r.rows), want)
	}
	for _, row := range r.rows {
		if !strings.Contains(row, "| as expected |") && !strings.Contains(row, "| measured, no prediction |") {
			t.Error(row)
		}
	}
	for step, want := range map[string]string{"T1s": "| view |", "T1w": "| everything |", "T2": "| " + l101Cut + " |", "T2s": "| " + l101Cut + " |"} {
		if row := l101Row(r.rows, step, l101RO); !strings.Contains(row, want) {
			t.Errorf("want %s: %s", want, row)
		}
	}
	if want := 2 * (len(l101Move) - 1); len(r.openRows) != want {
		t.Errorf("%d rows for the held sessions, want %d", len(r.openRows), want)
	}
	if row := l101Row(r.rows, "B3", l101RO); !strings.Contains(row, "permissions [view view-configuration]") {
		t.Errorf("view-configuration is not read: %s", row)
	}
	if said := strings.Join(r.facts, "\n"); !strings.Contains(said, "in `rollback 2`") || strings.Count(said, "was undone by the device") != 2 {
		t.Errorf("facts:\n%s", said)
	}
}

// Each fault ends the run where it happened, with no reading for that step and
// no fact that did not happen.
func TestL101FakeFaultsStopTheRun(t *testing.T) {
	for _, c := range []struct {
		name  string
		fault func(*l101Junos)
		want  string
	}{
		{"the probe command is denied to everybody", func(j *l101Junos) { j.denyShowVersion = true }, "B0: break-glass failed"},
		{"the first commit fails", func(j *l101Junos) { j.failCommit = 1 }, "B0: the device did not take start"},
		{"the first commit changes nothing", func(j *l101Junos) { j.loseCommit = 1 }, "B0: the device did not take start"},
		// 1 start, 2 and 3 commit confirmed and its end, 4 and 5 commit confirmed and its confirmation, 6 netops removed.
		{"a later commit fails", func(j *l101Junos) { j.failCommit = 6 }, "B7: the device did not take no_netops"},
		{"a later commit changes nothing", func(j *l101Junos) { j.loseCommit = 7 }, "W5: the device did not take netops"},
		{"commit confirmed is refused", func(j *l101Junos) { j.refuseConfirmed = true }, "B2c: the device did not take classes_expire: commit confirmed did not complete"},
		{"commit confirmed changes nothing", func(j *l101Junos) { j.loseConfirmed = true }, "B2c: the device did not take classes_expire: commit confirmed 1 was accepted, and the new classes were not seen"},
		{"port49d does not start", func(j *l101Junos) { j.dieAt = 4 }, "B2: the test ended inside this step"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, j := newL101Fake(t)
			c.fault(j)
			if !l101Walk(r, false) {
				t.Error("the note is not written")
			}
			if !strings.HasPrefix(r.stoppedAt, c.want) {
				t.Errorf("stopped at %q, want %q", r.stoppedAt, c.want)
			}
			step, _, _ := strings.Cut(c.want, ":")
			if row := l101Row(r.rows, step, l101Admin); row != "" {
				t.Errorf("a reading for the step that failed: %s", row)
			}
			if len(r.facts) > 0 && step == "B2c" {
				t.Errorf("says %q", r.facts)
			}
		})
	}
}

// The probe is refused to the two people alone: break-glass doesn't notice, and B0 does.
func TestL101FakeAProbeNobodyMayRunStopsAtTheStart(t *testing.T) {
	r, j := newL101Fake(t)
	j.denyShowVersion = true
	r.breakglass = func() (string, bool) { return "logged in and ran them", true }
	l101Walk(r, false)
	if !strings.HasPrefix(r.stoppedAt, "B0: the start is not the one the plan needs") {
		t.Errorf("stopped at %q", r.stoppedAt)
	}
}

// Without port49d's record a login says nothing, refused or not, at the start
// and where the plan expects a refusal (T5).
func TestL101FakeNoRecordIsNotMeasured(t *testing.T) {
	for name, fault := range map[string]func(*l101Junos){
		"the device lets them in by itself": func(j *l101Junos) { j.silent = l101RO },
		"the device refuses by itself":      func(j *l101Junos) { j.refuses = l101RO },
	} {
		t.Run(name, func(t *testing.T) {
			r, j := newL101Fake(t)
			fault(j)
			l101Walk(r, false)
			if !strings.HasPrefix(r.stoppedAt, "B0: the start") || !strings.Contains(l101Row(r.rows, "B0", l101RO), "| not observed |") {
				t.Errorf("stopped at %q; %q", r.stoppedAt, r.rows)
			}
			r, j = newL101Fake(t)
			start := r.startD
			r.startD = func(cfg string) {
				start(cfg)
				if raw, _ := os.ReadFile(filepath.Join(r.dir, "policy.yaml")); strings.Contains(string(raw), l101Homemade) {
					fault(j)
				}
			}
			l101Walk(r, false)
			if row := l101Row(r.rows, "T5", l101RO); !strings.Contains(row, "| not observed |") {
				t.Errorf("T5: %s", row)
			}
			if row := l101Row(r.rows, "T5", l101Admin); !strings.Contains(row, "| as expected |") {
				t.Errorf("T5, the person with a record: %s", row)
			}
		})
	}
}

// Where the plan expects a refusal (T5), a login that failed for another
// reason after port49d accepted the token isn't one.
func TestL101FakeAFailedLoginIsNoRefusal(t *testing.T) {
	for end, want := range map[string]string{
		"start shell: EOF": "| not observed |", "request pty: ssh: rejected": "| not observed |",
		"dial tcp 172.100.100.21:22: i/o timeout": "| not observed |", "no prompt": "| not observed |",
		"closed": "the device closed the session | **differs**", "": "| login refused | as expected |",
	} {
		r, j := newL101Fake(t)
		start := r.startD
		r.startD = func(cfg string) {
			start(cfg)
			if raw, _ := os.ReadFile(filepath.Join(r.dir, "policy.yaml")); strings.Contains(string(raw), l101Homemade) {
				j.afterToken = end
			}
		}
		l101Walk(r, false)
		for _, user := range []string{l101Admin, l101RO} {
			if row := l101Row(r.rows, "T5", user); !strings.Contains(row, want) {
				t.Errorf("%q: %s", end, row)
			}
		}
	}
}

func TestL101RedeemedNeedsAPermit(t *testing.T) {
	rec := func(verdict, user string) map[string]any {
		return map[string]any{"event": "redeem", "verdict": verdict, "session": map[string]any{"username": user}}
	}
	if l101Redeemed([]map[string]any{rec("deny", "a"), rec("permit", "b")}, "a") || !l101Redeemed([]map[string]any{rec("permit", "a")}, "a") {
		t.Error("a denied token, or another person's, counts as accepted")
	}
}

// What the device logs or broadcasts between a command and its answer changes no reading.
func TestL101FakeALogLineIsNoAnswer(t *testing.T) {
	for _, said := range []string{
		"Dec 19 05:55:55  srx1 mgd[4242]: UI_AUTH_EVENT: permission denied for user 'x' > y",
		"Dec 19 05:55:55  srx1 sshd: unknown command. syntax error # ",
		"Broadcast Message from root@srx1\r\n        (no tty) at 5:55 UTC...\r\nCommit was not confirmed; automatic rollback complete. > ",
		"Dec 19 05:55:55  srx1 mgd[4242]: Junos: 1.1 host-name x; Entering configuration mode",
	} {
		r, j := newL101Fake(t)
		j.syslog = said
		l101Walk(r, false)
		if r.stoppedAt != "" {
			t.Errorf("%q: stopped at %s", said, r.stoppedAt)
		}
		for _, row := range append(slices.Clone(r.rows), r.openRows...) {
			if strings.Contains(row, "not observed") || strings.Contains(row, "differs") {
				t.Errorf("%q: %s", said, row)
			}
		}
	}
}

// A first line that Junos garbles is asked again, slowly, and the note says so.
func TestL101FakeAGarbledLineIsNotLostAccess(t *testing.T) {
	r, j := newL101Fake(t)
	j.garble = true
	l101Walk(r, true)
	if r.stoppedAt != "" {
		t.Fatalf("stopped at %s", r.stoppedAt)
	}
	if row := l101Row(r.rows, "B0", l101RO); !strings.Contains(row, "| as expected |") || !strings.Contains(row, "another answer typed slowly: `show version") {
		t.Error(row)
	}
}

// A held session that the device closes is said once and not read again.
func TestL101FakeAClosedSessionIsSaidOnce(t *testing.T) {
	r, j := newL101Fake(t)
	j.closeAfter = 3
	l101Walk(r, true)
	closed := 0
	for _, row := range r.openRows {
		if strings.Contains(row, "the device closed the session") {
			closed++
		}
		if strings.Contains(row, "not observed") {
			t.Error(row)
		}
	}
	if closed != 2 || r.stoppedAt != "" {
		t.Errorf("%d rows say closed, want one for each person; stopped at %q\n%s", closed, r.stoppedAt, strings.Join(r.openRows, "\n"))
	}
	if n := len(r.openRows); strings.Contains(r.openRows[0], "closed") || !strings.Contains(r.openRows[n-1], "closed") {
		t.Errorf("read after it was closed:\n%s", strings.Join(r.openRows, "\n"))
	}
}

// A short or stopped run names every step it has no reading for.
func TestL101FakeTheNoteNamesWhatWasNotRun(t *testing.T) {
	r, _ := newL101Fake(t)
	l101Walk(r, true)
	if _, text := r.noteText(); !strings.Contains(text, "**This was a short run. Not run: B2c, W2a, T1s, T1w, T0d, T0n, T1d, B3c, B3d, W2, T2, T2s, T3, T5, T5n, T4, T6, R2.**") {
		t.Errorf("the short run:\n%s", text)
	}
	r, _ = newL101Fake(t)
	l101Walk(r, false)
	if _, text := r.noteText(); strings.Contains(text, "Not run") || strings.Contains(text, "short run") {
		t.Errorf("the full run:\n%s", text)
	}
	r, j := newL101Fake(t)
	j.refuseConfirmed = true
	l101Walk(r, false)
	if _, text := r.noteText(); !strings.Contains(text, "The run stopped at B2c: ") || !strings.Contains(text, "**Not run: B2c, B2, B3, ") {
		t.Errorf("the stopped run:\n%s", text)
	}
}

// The evidence has each record once, under the person's own name.
func TestL101FakeEvidenceHoldsEachRecordOnce(t *testing.T) {
	r, j := newL101Fake(t)
	l101Walk(r, true)
	got, err := l101Evidence(r.l.recordsSince(0), nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(got), `"event":"redeem"`); n != j.sshLogins || n == 0 {
		t.Errorf("%d accepted tokens, %d logins", n, j.sshLogins)
	}
	if strings.Contains(string(got), "{user}") || !strings.Contains(string(got), l101Admin) || !strings.Contains(string(got), l101RO) {
		t.Errorf("%s", got)
	}
}

// A lost connection alone is no result: one part of the proof missing, and T2 is not observed.
func TestL101FakeACutOffLoginNeedsItsProof(t *testing.T) {
	for _, c := range []struct {
		name  string
		fault func(*l101Run, *l101Junos)
		want  string
	}{
		{"proved", func(*l101Run, *l101Junos) {}, "| " + l101Cut + " | measured, no prediction | each of the three logins; with `remote` back: view |"},
		{"cut off once", func(_ *l101Run, j *l101Junos) { j.cutOnce = true }, "login refused | measured, no prediction | login 1 ended another way: login refused"},
		{"refused in SSH's words", func(_ *l101Run, j *l101Junos) { j.noRemoteRefuses = true }, "| login refused | measured, no prediction | login 1 ended another way: login refused; with `remote` back: view |"},
		{"one of three without a permit", func(r *l101Run, j *l101Junos) {
			mint, n := r.mintFor, 0
			r.mintFor = func(user string) (string, string) {
				if j.silent = ""; user == l101RO {
					if n++; n == 3 { // B0 is the first
						j.silent = l101RO
					}
				}
				return mint(user)
			}
		}, "| not observed, the logins ended differently: cut off; not observed"},
		{"still cut off with remote back", func(_ *l101Run, j *l101Junos) { j.staysCut = true }, "| not observed | the login with the `remote` user back says: not observed"},
		{"no record", func(r *l101Run, j *l101Junos) {
			start := r.startD
			r.startD = func(cfg string) { start(cfg); j.silent = map[bool]string{true: l101RO}[j.starts > 1] }
		}, "| not observed | login 1 has no permit from port49d"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, j := newL101Fake(t)
			c.fault(r, j)
			pick, err := l101Pick("T2 T2s")
			if err != nil {
				t.Fatal(err)
			}
			l101WalkSteps(r, pick, "x")
			if r.stoppedAt != "" || len(r.rows) != 6 {
				t.Fatalf("stopped at %q, %d rows", r.stoppedAt, len(r.rows))
			}
			row := l101Row(r.rows, "T2", l101RO)
			if !strings.Contains(row, c.want) || c.name != "proved" && strings.Contains(row, l101Cut) {
				t.Errorf("want %s: %s", c.want, row)
			}
			log := strings.Join(r.deviceLog, "\n")
			if !strings.Contains(log, "T2: Dec 19 05:55:02  srx1 sshd[42]: no template user remote") || strings.Contains(log, "password") || strings.Contains(log, "older") {
				t.Errorf("the device's log:\n%s", log)
			}
		})
	}
}

func TestL101FakeASilentDeviceLogIsSaid(t *testing.T) {
	r, j := newL101Fake(t)
	j.logsNothing = true
	pick, err := l101Pick("T2")
	if err != nil {
		t.Fatal(err)
	}
	l101WalkSteps(r, pick, "x")
	if got := strings.Join(r.deviceLog, "\n"); got != "T2: the device logged no line about these logins" {
		t.Error(got)
	}
	if row := l101Row(r.rows, "T2", l101RO); !strings.Contains(row, "| "+l101Cut+" |") {
		t.Error(row)
	}
}

func TestL101FakeSaysHowManyLogLinesAreWithheld(t *testing.T) {
	r, j := newL101Fake(t)
	j.logsTyped = true
	pick, err := l101Pick("T2")
	if err != nil {
		t.Fatal(err)
	}
	l101WalkSteps(r, pick, "x")
	if got := strings.Join(r.deviceLog, "\n"); got != fmt.Sprintf("T2: lines withheld because they quote a typed command: %d", j.cuts) || j.cuts == 0 {
		t.Error(got)
	}
	if row := l101Row(r.rows, "T2", l101RO); !strings.Contains(row, "| "+l101Cut+" |") {
		t.Error(row)
	}
}

// The compare command the page names is typed after the confirming commit, and its answer is masked.
func TestL101FakeKeepsTheCompareAnswerMasked(t *testing.T) {
	r, _ := newL101Fake(t)
	pick, err := l101Pick("W2a T1w T2 T2s")
	if err != nil {
		t.Fatal(err)
	}
	l101WalkSteps(r, pick, "x")
	if r.stoppedAt != "" {
		t.Fatal(r.stoppedAt)
	}
	_, text := r.noteText()
	if !strings.Contains(text, "break-glass typed `show system rollback compare 2 0`:") || !strings.Contains(text, "+    class p49-remote;") {
		t.Errorf("the answer is not in the note:\n%s", text)
	}
	if strings.Contains(text, "abcDEF") || strings.Contains(text, "salt") {
		t.Errorf("an encrypted value is in the note:\n%s", text)
	}
}

// A refused or empty answer to the compare command is in the note in the device's words and in ours.
func TestL101FakeSaysThatTheCompareWasRefused(t *testing.T) {
	for _, c := range []struct{ says, want string }{
		{"unknown command.", "unknown command.\n```\n\nThe device refused that command."},
		{"         ^\nsyntax error, expecting <command>.", "syntax error, expecting <command>.\n```\n\nThe device refused that command."},
		{" ", "```\n```\n\nThe device showed nothing for it."},
	} {
		r, j := newL101Fake(t)
		j.compareSays = c.says
		pick, err := l101Pick("W2a")
		if err != nil {
			t.Fatal(err)
		}
		l101WalkSteps(r, pick, "x")
		if r.stoppedAt != "" {
			t.Fatal(r.stoppedAt)
		}
		if _, text := r.noteText(); !strings.Contains(text, c.want) {
			t.Errorf("%q: the note lacks %q:\n%s", c.says, c.want, text)
		}
	}
}

// The reader of the order warning: more than with the template user, and less than in remote's class.
func TestL101FakeComparesTheReaderBeforeAndAfter(t *testing.T) {
	r, _ := newL101Fake(t)
	pick, err := l101Pick("T0d T0n T1d")
	if err != nil {
		t.Fatal(err)
	}
	l101WalkSteps(r, pick, "x")
	if r.stoppedAt != "" {
		t.Fatal(r.stoppedAt)
	}
	for step, want := range map[string]string{
		"T0d": "| both shows and `configure`, `show snmp statistics` ran, `clear` not denied, `restart` not denied |",
		"T0n": "| both shows, `configure` refused, `show snmp statistics` ran, `clear` refused, `restart` refused |",
		"T1d": "| both shows and `configure`, `show snmp statistics` refused, `clear` not denied, `restart` not denied |",
	} {
		if row := l101Row(r.rows, step, l101RO); !strings.Contains(row, want) {
			t.Errorf("want %s: %s", want, row)
		}
	}
	_, text := r.noteText()
	for _, want := range []string{
		"a smaller class (T0n), `l101ro` gained `configure`, `clear`, `restart`; lost `show snmp statistics`.",
		"class super-user (T0d), `l101ro` gained nothing; lost `show snmp statistics`.",
		"typed alone, so nothing was cleared or restarted",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the note lacks %q:\n%s", want, strings.Join(r.facts, "\n"))
		}
	}
}
