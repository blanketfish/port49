//go:build lab

package lab

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blanketfish/port49/tests/lab/labpcap"
)

// L103's two states (TestL103), on every platform the L88 plumbing loads the shipped file on. The file lists two servers:
//
//   - both: both are silent. Break-glass logs in twice over SSH, runs three commands each time, and enters
//     configuration mode once, each with its time.
//   - first: the first is silent and the second is port49d. A port49 user logs in twice and runs three commands
//     each time, which shows whether the device remembers the silent server or waits for it again; then break-glass once, which
//     a healthy port49d in the list must refuse.
//
// A silent server is a container that answers ARP and swallows the SYN (l103StartSilent). No firewall rule is changed on the lab
// host, and no timeout or dead time is set: the file is as shipped. The run counts only if the capture holds the device's SYNs
// to a silent address and no packet from one, counted by header only. In `both`, a break-glass login that gets no session is a FAIL: with
// nobody answering, that is a lockout.
const (
	l103Both  = "both"
	l103First = "first"
)

// l103Healthy is where port49d listens.
var l103Healthy, _, _ = strings.Cut(tacacsAddr, ":")

// l103ServersOf are the file's two servers in a state, in the file's order, and l103SilentOf those of them that are silent.
func l103ServersOf(state string) []string {
	if state == l103First {
		return []string{l103Silent[0], l103Healthy}
	}
	return l103Silent
}

func l103SilentOf(state string) []string {
	if state == l103First {
		return l103Silent[:1]
	}
	return l103Silent
}

// l103Runs are the platforms TestL103 runs on: those with a shipped file and a break-glass CLI on the L88 plumbing. SR Linux is
// left out: its file needs the lab's static management address and its logins a pty of their own.
var l103Runs = map[string]bool{"cisco_xrd": true, "cisco_iosxe": true, "arista_eos": true, "arista_ceos": true, "cisco_nxos": true,
	"juniper_vsrx": true, "juniper_vjunos-router": true}

// l103Clear is the lines that take the lab startup config's own server (port49d's address) off a device before the shipped file
// goes on. Without them it stays first in the list on every platform that names a server by its address, and no server of the
// file is ever silent. They are lab scaffolding, not the shipped file.
func l103Clear(p platform) []string {
	switch p.name {
	case "arista_eos", "arista_ceos", "cisco_iosxe":
		return l88Clear(p)
	case "cisco_xrd":
		return []string{"aaa group server tacacs+ port49", "no server " + l103Healthy, "exit", "no tacacs-server host " + l103Healthy + " port 49"}
	case "cisco_nxos":
		return []string{"aaa group server tacacs+ port49", "no server " + l103Healthy, "exit", "no tacacs-server host " + l103Healthy}
	case "juniper_vsrx", "juniper_vjunos-router":
		return []string{"delete system tacplus-server " + l103Healthy, "delete system accounting destination tacplus server " + l103Healthy}
	}
	return nil
}

// l103ConfigCmds are the command that enters configuration mode, the one that leaves it, and what the prompt holds inside it.
func l103ConfigCmds(p platform) (enter, leave, mark string) {
	switch {
	case l88Junos(p):
		return "configure", "exit configuration-mode", "[edit]"
	case p.name == "cisco_xrd":
		return "configure", "end", "(config"
	}
	return "configure terminal", "end", "(config"
}

// l103NoteName is the note of a state on a platform, with the image's selector where an older image shares the platform's name.
func l103NoteName(p platform, state string, repeat int, deadtime bool) string {
	name := "L103-" + state + "-silent-" + strings.TrimPrefix(l88NoteName0(p), "L88-")
	if deadtime {
		name = strings.TrimSuffix(name, ".md") + "-deadtime1.md"
	}
	if repeat > 0 {
		name = strings.TrimSuffix(name, ".md") + "-run" + strconv.Itoa(repeat) + ".md"
	}
	return name
}

// l103DeadtimeOf reads PORT49_L103_DEADTIME: empty is the file as shipped; 1, on NX-OS only, is a lab option that adds
// `deadtime 1` to the group after the load. The shipped file has no such line, and the option's note has its own name.
func l103DeadtimeOf(env string, p platform) (bool, error) {
	switch {
	case env == "":
		return false, nil
	case env != "1":
		return false, fmt.Errorf("PORT49_L103_DEADTIME is %q; it is empty for the file as shipped, or 1 for the NX-OS option with `deadtime 1`", env)
	case p.name != "cisco_nxos":
		return false, fmt.Errorf("PORT49_L103_DEADTIME=1 is an option for NX-OS only, and this is %s; unset it", p.name)
	}
	return true, nil
}

// l103DeadtimeLines is what the option types in configuration mode, and l103DeadtimeShown how the device prints the line back.
var (
	l103DeadtimeLines = []string{"aaa group server tacacs+ port49", "deadtime 1", "exit"}
	l103DeadtimeShown = regexp.MustCompile(`(?m)^\s+deadtime 1\s*$`)
)

// l103GroupLine is the kinds of line of a group that may go into a note: a server, the dead time, the VRF and the source
// interface, each with one word after it. None of them can hold a key.
var l103GroupLine = regexp.MustCompile(`^(server|deadtime|use-vrf|source-interface) \S+$`)

// l103GroupOf is the group `port49` in what the device printed, on one line: its head and the indented lines under it that
// are of a kind l103GroupLine lists. Any other line is only counted, never shown, whatever the device prints there.
func l103GroupOf(shown string) string {
	var out []string
	for _, ln := range strings.Split(strings.ReplaceAll(shown, "\r", ""), "\n") {
		in := strings.TrimSpace(ln)
		switch {
		case len(out) == 0 && in == "aaa group server tacacs+ port49" && !strings.HasPrefix(ln, " "):
			out = append(out, in)
		case len(out) == 0 || in == "":
		case !strings.HasPrefix(ln, " "):
			return strings.Join(out, " / ")
		case l103GroupLine.MatchString(in):
			out = append(out, in)
		default:
			out = append(out, "(one more line, not shown)")
		}
	}
	return strings.Join(out, " / ")
}

// afterLoad runs in the session that loaded the file: the option's line first, then the read-back of the server list.
func (x *l103Run) afterLoad(c *cliConn) error {
	x.active = time.Now()
	if x.deadtime {
		var err error
		if x.config != nil {
			err = x.config(c, l103DeadtimeLines)
		} else {
			_, err = l73CiscoRun(c, l73Lines(l103DeadtimeLines...), nil, false, l73ExtraMarks(l88Family(x.e.l.p))...)
		}
		if err != nil {
			// The device's words are not kept: a refusal may quote a line of the configuration.
			x.deadtimeErr = "the device did not take the line `deadtime 1` in the group"
			if x.config == nil {
				// The refusal leaves the session in configuration mode, where the read-back would wait out its whole time.
				_, _ = c.sendExpect("end", 30*time.Second, c.prompt)
			}
		}
		x.deadtimeAt = time.Now()
	}
	return x.readOrder(c)
}

// l103RepeatOf reads PORT49_L103_REPEAT: empty is the first run of a state, 2 to 9 a repeat of it on the same file, written to
// its own note so that the first one stays.
func l103RepeatOf(env string) (int, error) {
	if env == "" {
		return 0, nil
	}
	if len(env) != 1 || env[0] < '2' || env[0] > '9' {
		return 0, fmt.Errorf("PORT49_L103_REPEAT is %q; it is empty for the first run of a state, or 2 to 9 for a repeat that gets its own note", env)
	}
	return int(env[0] - '0'), nil
}

// l103Step is one line typed in a session.
type l103Step struct {
	Cmd      string
	Result   string // ran, refused, entered, not entered, done, no answer, or other
	Said     string // the device's words, cut short and filtered
	Took     time.Duration
	Answered bool
}

// l103Sess is one login and what was typed in it.
type l103Sess struct {
	Who, User string
	At, End   time.Time
	Login     time.Duration // from the dial to the first prompt, or to the refusal
	NoSession string        // why there was none: the SSH error's shape and its filtered words
	Refused   bool          // the SSH answer was a refusal (an authentication failure or a closed connection)
	Arrived   string        // the prompt the session arrived at: # or >
	Steps     []l103Step
	// Late names the line at whose step a step was seen to have been closed before the device had answered: more output came
	// after it, or its own output holds more than one prompt. No time of the session can be believed then.
	Late string
	// LateRaw is the raw output that showed it, scrubbed and masked as a level that cannot be read is (l96Raw), and LatePrompts
	// the number of prompts in it: enough to see what the device drew without a second run.
	LateRaw     string
	LatePrompts int
	Records     []string // port49's records for the session: event, verdict, reason and user, counted
	// RecFirst and RecLast are the times of the first and the last of them.
	RecFirst, RecLast string
	SYNs              int // the device's SYNs to a silent address during the session, from the capture
}

var (
	l103Refused = regexp.MustCompile(`(?i)authorization (failed|denied)|not authorized|permission denied`)
	// l103Version is what `show version` prints, on Junos too (`Hostname:`, `Model:`, `Junos:`; no line says "version").
	l103Version = regexp.MustCompile(`(?i)version|software|\bjunos:|\bmodel:`)
)

// l103Settle is how long port49's records are given after a session. l103Before is how long the capture must have held no SYN
// to a silent address before the first login, l103CalmMax how long the test waits for that at most, and l103CalmEvery how often
// it looks.
var (
	l103Settle  = 3 * time.Second
	l103Before  = 15 * time.Second
	l103CalmMax = 3 * time.Minute
	// After port49d is back, a port49 user is tried every l103BackEvery until they are in, for l103BackMax at most.
	l103BackEvery = 5 * time.Second
	l103BackMax   = 3 * time.Minute
	l103CalmEvery = 5 * time.Second
)

// l103Body is what a command printed: its answer without the echo, the prompts and blank lines.
func l103Body(tail, cmd string, prompts []string) string {
	var keep []string
	for _, ln := range strings.Split(strings.ReplaceAll(tail, "\r", ""), "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.Contains(t, cmd) {
			continue
		}
		prompt := false
		for _, p := range prompts {
			prompt = prompt || strings.Contains(t, p)
		}
		if !prompt {
			keep = append(keep, t)
		}
	}
	return strings.Join(keep, "\n")
}

// l103Quiet is how long the transcript must stand still at a prompt before a step is taken as answered. It is not counted in
// the step's time.
var l103Quiet = 500 * time.Millisecond

// l103Final is whether what came since a line was typed ends at a prompt: its last line that is not blank ends with one of
// prompts, or holds one of marks and ends with `#` (a configuration prompt, which a platform writes its own way).
func l103Final(tail string, prompts, marks []string) bool {
	lines := strings.Split(strings.ReplaceAll(tail, "\r", ""), "\n")
	last := ""
	for i := len(lines) - 1; i >= 0 && last == ""; i-- {
		last = strings.TrimSpace(lines[i])
	}
	for _, p := range prompts {
		if strings.HasSuffix(last, strings.TrimSpace(p)) {
			return true
		}
	}
	for _, m := range marks {
		if strings.Contains(last, m) && strings.HasSuffix(last, "#") {
			return true
		}
	}
	return false
}

// l103PromptCount is how many prompts of host a text holds: exec, user and configuration prompts.
func l103PromptCount(text, host string) int {
	return strings.Count(text, host+"#") + strings.Count(text, host+">") + strings.Count(text, host+"(config")
}

// l103Type types cmd and waits until the transcript ends at a prompt and has stood still for l103Quiet; with wantOutput the
// command must also have printed something by then, since a pty may draw the prompt again before the answer. The time is from
// the line typed to the last byte that came, read every 20 ms. A line that prints nothing cannot be told from an echo and a
// redrawn prompt by looking: the session checks before the next line that nothing more came (l103Sess.Late).
func l103Type(sh *labShell, cmd string, wantOutput bool, marks ...string) (tail string, took time.Duration, err error) {
	t0 := time.Now()
	from := len(sh.c.transcript())
	if err := sh.c.send(cmd); err != nil {
		return "", 0, err
	}
	deadline, last, changed := t0.Add(l103Wait), -1, t0
	for {
		tr := sh.c.transcript()
		if len(tr) != last {
			last, changed = len(tr), time.Now()
		}
		tail = tr[min(from, len(tr)):]
		if l103Final(tail, sh.prompts, marks) && (!wantOutput || l103Body(tail, cmd, sh.prompts) != "") && time.Since(changed) >= l103Quiet {
			return tail, changed.Sub(t0), nil
		}
		if time.Now().After(deadline) {
			return tail, time.Since(t0), fmt.Errorf("`%s` did not end at a prompt within %s", cmd, l103Wait)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// l103Run is one state on one device.
type l103Run struct {
	e     *l88Env
	state string
	// login gives a port49 user and a new token; flush makes the capture whole on disk. A test of the harness plays both.
	login func() (user, secret string)
	flush func()
	// quietly, in a test of the harness, is the SYNs the device sent a silent address between two times while the test waits
	// for it to go quiet.
	quietly func(from, to time.Time) (int, error)
	sess    []l103Sess
	// order is the servers of the device's own list, in its order, read back from the device in the session that loaded the
	// file; orderErr is why it could not be read.
	order    []string
	orderErr string
	// repeat is which run of the state this is, when it is not the first.
	repeat int
	// deadtime is the NX-OS option: `deadtime 1` typed into the group after the load. deadtimeErr is why it was not taken,
	// deadtimeShown whether the device printed the line back in the group. config, in a test of the harness, stands in for
	// the typing.
	deadtime, deadtimeShown bool
	deadtimeErr             string
	deadtimeAt              time.Time // when the line had been taken
	// active is when the loaded file was in force: the moment the load returned (on Junos, after its commit).
	active time.Time
	// group is the group `port49` as the device printed it back, its own lines and no other, for the note of an option that
	// was not taken.
	group  string
	config func(c *cliConn, lines []string) error
	// loaded is when the file had been loaded and its server list read back; backAt when the first try of H0 began.
	loaded, backAt time.Time
	// show, in a test of the harness, stands in for the device's answer to the read-back.
	show func(c *cliConn, cmd string) (string, error)
}

// session logs user in over SSH, takes paging off, types `show version` three times and, with config, enters configuration
// mode and leaves it. Every step keeps its time.
func (x *l103Run) session(who, user, pw string, config bool) {
	l := x.e.l
	s := l103Sess{Who: who, User: user, At: time.Now()}
	off := l.mark()
	var c *cliConn
	closed, closedCmd := -1, ""
	flag := func(cmd, raw string) {
		if s.Late != "" {
			return
		}
		clean, _ := l96Scrub(raw, withRunSecrets(x.e.n.secrets))
		s.Late, s.LateRaw, s.LatePrompts = cmd, x.e.n.mask(l96Raw(clean, 600)), l103PromptCount(raw, l.hostName())
	}
	late := func() {
		if c != nil && closed >= 0 && strings.TrimSpace(c.transcript()[closed:]) != "" {
			flag(closedCmd, c.transcript()[closed:])
		}
	}
	defer func() {
		s.End = time.Now()
		if c != nil {
			time.Sleep(2 * l103Quiet)
			late()
			c.Close()
		}
		time.Sleep(l103Settle)
		recs := l.recordsSince(off)
		s.Records = l103Records(recs)
		if len(recs) > 0 {
			s.RecFirst, s.RecLast = str(recs[0], "ts"), str(recs[len(recs)-1], "ts")
		}
		x.sess = append(x.sess, s)
	}()
	prompts := []string{l.hostName() + "#", l.hostName() + ">"}
	var err error
	c, err = l.sshCLI(user, pw)
	if err == nil {
		var out string
		if out, err = c.expect(l103Wait, prompts...); err != nil {
			c.Close()
			c = nil
			err = fmt.Errorf("the login was taken and no prompt came within %s", l103Wait)
		} else if s.Arrived = ">"; strings.Contains(out, prompts[0]) {
			s.Arrived = "#"
		}
	}
	s.Login = time.Since(s.At)
	if err != nil {
		shape := l93ShapeOf(err)
		s.Refused = l93Refusal(shape)
		s.NoSession = shape + ": " + x.e.n.redact(l73Err(err))
		c = nil
		return
	}
	sh := &labShell{c: c, prompts: prompts}
	step := func(cmd string, wantOutput bool, also ...string) (l103Step, string) {
		late()
		tail, took, err := l103Type(sh, cmd, wantOutput, also...)
		closed, closedCmd = len(c.transcript()), cmd
		if l103PromptCount(tail, l.hostName()) > 1 {
			// One line typed, one prompt after it. A second prompt is one drawn before the answer, here or left over from the
			// line before, which was then closed before the device had answered it.
			flag(cmd, tail)
		}
		body := l103Body(tail, cmd, prompts)
		st := l103Step{Cmd: cmd, Took: took, Answered: err == nil, Said: l88Brief(x.e.n.redact(l88Evidence(body))), Result: "done"}
		if err != nil {
			st.Result = "no answer"
		}
		s.Steps = append(s.Steps, st)
		return st, tail
	}
	paging := "terminal length 0"
	if l88Junos(l.p) {
		paging = "set cli screen-length 0"
	}
	if st, _ := step(paging, false); !st.Answered {
		return
	}
	for i := 0; i < 3; i++ {
		st, _ := step("show version", true)
		last := &s.Steps[len(s.Steps)-1]
		switch {
		case !st.Answered:
			return
		case l103Refused.MatchString(st.Said) || l88Refused(st.Said):
			last.Result = "refused"
		case l103Version.MatchString(st.Said):
			last.Result = "ran"
		default:
			last.Result = "other"
		}
	}
	if !config {
		return
	}
	enter, leave, mark := l103ConfigCmds(l.p)
	st, tail := step(enter, false, mark)
	last := &s.Steps[len(s.Steps)-1]
	if !st.Answered {
		return
	}
	if !strings.Contains(tail, mark) {
		last.Result = "not entered"
		return
	}
	last.Result = "entered"
	step(leave, false)
}

// l103FastSaid is the sentence for a session on a busy device whose login waited and whose commands did not.
func l103FastSaid(p platform, s l103Sess, least time.Duration) string {
	switch {
	case !s.fastCommands(least):
		return ""
	case l88Junos(p):
		return "Its commands were faster than a timeout: Junos decides about a command by its own classes and asks no server whether a command is allowed (decision 21; tests/lab/results/L41-juniper_vsrx.md). "
	}
	return "Its commands were faster than a timeout: after the login the device did not wait for a silent server for each of them. "
}

// l103Opens is the device's SYNs to servers between from and to, and from how many different source ports they came. Headers only.
func l103Opens(path, router string, servers []string, from, to time.Time) (syns, ports int, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	f, err := labpcap.Parse(raw)
	if err != nil {
		return 0, 0, err
	}
	seen := map[uint16]bool{}
	for i, r := range f.Records {
		if at := f.TimeOf(i); at.Before(from) || at.After(to) {
			continue
		}
		fl, ok := labpcap.FlowOf(f.Link, f.Bytes(r))
		if !ok || !fl.SYN() || fl.Src.String() != router || !slices.Contains(servers, fl.Dst.String()) {
			continue
		}
		syns++
		seen[fl.SrcPort] = true
	}
	return syns, len(seen), nil
}

// l103Records counts port49's records by event, verdict, reason and user.
func l103Records(recs []map[string]any) []string {
	count := map[string]int{}
	for _, r := range recs {
		k := strings.TrimSpace(str(r, "event") + " " + str(r, "verdict") + " " + str(r, "reason"))
		if s := sub(r, "session"); s != nil && str(s, "username") != "" {
			k += " (" + str(s, "username") + ")"
		}
		count[k]++
	}
	var out []string
	for k, n := range count {
		out = append(out, fmt.Sprintf("%s x%d", k, n))
	}
	sort.Strings(out)
	return out
}

// l103TimeoutOf is the least a login takes that waited for one silent server on a platform, a little under its timeout, and
// where the timeout is known from.
//   - Junos: the reply timeout was measured at about 3.3 s (between 2 s and 3.3 s) on vJunos-router, and the shipped file sets
//     none. The least is 2.5 s.
//   - IOS XE: `timeout 5` in the shipped file. NX-OS and EOS: 5 s by default, measured in the L4-error notes. IOS XR: no note has
//     its default; 5 s is taken as on the others, and a shorter one would make a busy XR's sessions NOT MEASURED, which says so.
//     The least is 4 s.
var l103TimeoutOf = func(p platform) (least time.Duration, source string) {
	if l88Junos(p) {
		return 2500 * time.Millisecond, "Junos' reply timeout was measured at about 3.3 s in tests/lab/results/L13-juniper_vjunos-router.md, and the shipped file sets none"
	}
	if p.name == "cisco_iosxr" || p.name == "cisco_xrd" {
		return 4 * time.Second, "no note has IOS XR's default timeout; 5 s is taken, as on the other platforms"
	}
	if p.name == "cisco_iosxe" {
		return 4 * time.Second, "`timeout 5` in the shipped file"
	}
	return 4 * time.Second, "the default timeout is 5 s, measured in this platform's L4-error note"
}

// waited is whether the session's own login shows that it asked a silent server: it took at least one timeout, whether it
// ended in a session or not. A device that asks by itself all the time has SYNs in every window, so on such a device this, and
// not the SYN count, is what shows the session's own asking. The commands are not asked the same: a device may stop waiting
// after the login, and Junos asks no server about a command at all.
func (s l103Sess) waited(least time.Duration) bool { return s.Login >= least }

// fastCommands is whether the session ran a `show version` in less than one timeout.
func (s l103Sess) fastCommands(least time.Duration) bool {
	for _, st := range s.Steps {
		if st.Cmd == "show version" && st.Answered && st.Took < least {
			return true
		}
	}
	return false
}

// has is whether one of the session's records starts with prefix.
func (s l103Sess) has(prefix string) bool {
	for _, r := range s.Records {
		if strings.HasPrefix(r, prefix) {
			return true
		}
	}
	return false
}

// times is the times of the session's steps that typed cmd, each with its result.
func (s l103Sess) times(cmd string) string {
	var out []string
	for _, st := range s.Steps {
		if st.Cmd == cmd {
			out = append(out, st.Result+" "+l103Secs(st.Took))
		}
	}
	if len(out) == 0 {
		return "not typed"
	}
	return strings.Join(out, ", ")
}

// observation is the session in one sentence, and evidence its steps, one per line.
func (s l103Sess) observation(p platform) string {
	var b strings.Builder
	if s.NoSession != "" {
		fmt.Fprintf(&b, "%s (%s): no session after %s (%s)", s.Who, s.User, l103Secs(s.Login), s.NoSession)
	} else {
		paging := "terminal length 0"
		if l88Junos(p) {
			paging = "set cli screen-length 0"
		}
		fmt.Fprintf(&b, "%s (%s): logged in after %s, at the `%s` prompt; `%s`: %s; three `show version`: %s", s.Who, s.User,
			l103Secs(s.Login), s.Arrived, paging, s.times(paging), s.times("show version"))
		if enter, leave, _ := l103ConfigCmds(p); s.times(enter) != "not typed" {
			fmt.Fprintf(&b, "; `%s`: %s; `%s`: %s", enter, s.times(enter), leave, s.times(leave))
		}
	}
	recs := "none"
	if len(s.Records) > 0 {
		recs = strings.Join(s.Records, ", ")
	}
	fmt.Fprintf(&b, "; port49's records: %s; the device's SYNs to a silent address in the capture meanwhile: %d", recs, s.SYNs)
	if s.SYNs == 0 {
		b.WriteString(" (the device asked no silent server in this session)")
	}
	return b.String()
}

func (s l103Sess) evidence() string {
	lines := []string{fmt.Sprintf("login as %s at %s: %s", s.User, s.At.UTC().Format("15:04:05.000"), l103Secs(s.Login))}
	if s.NoSession != "" {
		lines[0] += ", no session: " + s.NoSession
	}
	for _, st := range s.Steps {
		lines = append(lines, fmt.Sprintf("`%s`: %s, %s: %s", st.Cmd, st.Result, l103Secs(st.Took), st.Said))
	}
	return strings.Join(lines, "\n")
}

// l103ListOrder is the addresses of the port49 server list in a device's own configuration text, in the device's order.
//   - Junos (`show configuration system tacplus-server | display set`): each address at its first line.
//   - IOS XE (`show running-config`): the `server name` lines of the group, each with the address of its `tacacs server` block.
//   - EOS, NX-OS, IOS XR (`show running-config`): the `server` lines of the group.
func l103ListOrder(p platform, shown string) ([]string, error) {
	lines := strings.Split(strings.ReplaceAll(shown, "\r", ""), "\n")
	var out []string
	add := func(a string) {
		if a != "" && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if l88Junos(p) {
		for _, ln := range lines {
			if f := strings.Fields(ln); len(f) >= 4 && f[0] == "set" && f[1] == "system" && f[2] == "tacplus-server" {
				add(f[3])
			}
		}
	} else {
		// block is the indented lines under the line that is head.
		block := func(head string) []string {
			for i, ln := range lines {
				if strings.TrimSpace(ln) != head || strings.HasPrefix(ln, " ") {
					continue
				}
				var in []string
				for _, next := range lines[i+1:] {
					if !strings.HasPrefix(next, " ") {
						break
					}
					in = append(in, strings.TrimSpace(next))
				}
				return in
			}
			return nil
		}
		for _, ln := range block("aaa group server tacacs+ port49") {
			f := strings.Fields(ln)
			switch {
			case len(f) >= 3 && f[0] == "server" && f[1] == "name":
				for _, in := range block("tacacs server " + f[2]) {
					if a := strings.Fields(in); len(a) >= 3 && a[0] == "address" && a[1] == "ipv4" {
						add(a[2])
					}
				}
			case len(f) >= 2 && f[0] == "server":
				add(f[1])
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no server of the port49 list was found in what the device printed")
	}
	return out, nil
}

// l103OrderCmds is what the read-back types: the server list alone, so that the rest of the configuration, its key lines among
// it, is never read. IOS XE names its servers in the group and gives the addresses in another block, which
// also holds the shared secret; the second command takes the name and the address lines only.
func l103OrderCmds(p platform) []string {
	switch {
	case l88Junos(p):
		return []string{"show configuration system tacplus-server | display set"}
	case p.name == "cisco_xrd":
		return []string{"show running-config aaa group server tacacs+ port49"}
	case p.name == "cisco_iosxe":
		return []string{"show running-config | section ^aaa group server tacacs", "show running-config | include ^tacacs server|^ address ipv4"}
	case p.name == "cisco_nxos":
		return []string{`show running-config | section "aaa group server"`}
	}
	return []string{"show running-config | section aaa group server"}
}

// l103OrderWait is how long one command of the read-back may take.
const l103OrderWait = 120 * time.Second

// readOrder reads the device's own server list back, over the session that loaded the file.
func (x *l103Run) readOrder(c *cliConn) error {
	p := x.e.l.p
	defer func() { x.loaded = time.Now() }()
	var shown string
	for _, cmd := range l103OrderCmds(p) {
		var out string
		var err error
		switch {
		case x.show != nil:
			out, err = x.show(c, cmd)
		case l88Junos(p):
			out, err = c.sendExpect(cmd, l103OrderWait, junosOpPrompt)
		default:
			out, err = c.sendExpect(cmd, l103OrderWait, c.prompt)
		}
		if err != nil {
			// The error of a read that stops early holds what the device printed so far. None of it is kept.
			x.order, x.orderErr = nil, fmt.Sprintf("`%s` did not end at a prompt within %s", cmd, l103Secs(l103OrderWait))
			return nil
		}
		shown += out + "\n"
	}
	x.deadtimeShown = l103DeadtimeShown.MatchString(strings.ReplaceAll(shown, "\r", ""))
	if x.deadtime {
		x.group = l103GroupOf(shown)
	}
	// Only the servers' names and addresses are taken from what was printed; a list that cannot be read gives a fixed sentence.
	if order, err := l103ListOrder(p, shown); err != nil {
		x.order, x.orderErr = nil, "`"+strings.Join(l103OrderCmds(p), "` and `")+"` showed no server of the port49 list"
	} else {
		x.order = order
	}
	return nil // a list that cannot be read makes a result uncounted later; it does not stop the run
}

// remembers is whether a run with no SYN to a silent address during its sessions counts as a device that skips a server it
// found dead. said is the sentence for the cells when it does; missing is what is lacking when it does not. With one silent
// server the rule is here: the device asked it before the sessions, lists it first, and port49 recorded each session. With
// both silent it is skipsBoth's.
func (x *l103Run) remembers(silent []string, started, ended time.Time) (said string, missing []string) {
	e, p := x.e, x.e.l.p
	if x.state == l103Both {
		return x.skipsBoth(silent, started, ended)
	}
	n, last, err := l103LastOpen(e.l.capAbs, p.addr, silent, started)
	switch {
	case err != nil:
		missing = append(missing, "the capture could not be read for the time before the first login")
	case n == 0:
		missing = append(missing, "the capture holds no SYN of the device's to "+silent[0]+" before the first login, so nothing shows that it ever asked it")
	}
	switch {
	case x.orderErr != "":
		missing = append(missing, "the device's own server list could not be read back ("+x.orderErr+")")
	case len(x.order) == 0 || x.order[0] != silent[0]:
		missing = append(missing, fmt.Sprintf("the device's own server list, read back, does not have %s first: %s", silent[0], strings.Join(x.order, ", ")))
	}
	for _, s := range x.sess {
		if len(s.Records) == 0 {
			missing = append(missing, "port49 recorded nothing for `"+s.Who+"`")
		}
	}
	if len(missing) > 0 {
		return "", missing
	}
	return fmt.Sprintf("The device sent no SYN to the silent address during the sessions: it asked this server before the sessions, lists it first, and did not ask it during them. How long it goes on skipping the server is not measured. Shown by three things: before the first login it sent %d SYNs to %s and none was answered, the last one %s before the first login; its own server list, read back from the device after the file was loaded, has that address first (%s); and port49 recorded each session.",
		n, silent[0], l103Secs(started.Sub(last)), strings.Join(x.order, ", ")), nil
}

// skipsBoth is remembers with both servers silent: the device asked both addresses before the first login, unanswered; its
// own list holds exactly these two; port49 recorded nothing and no packet went to port49d while the sessions ran. That the
// silent servers stayed silent is the run's own check, which unmeasures every result when it fails.
func (x *l103Run) skipsBoth(silent []string, started, ended time.Time) (said string, missing []string) {
	e, p := x.e, x.e.l.p
	var asked []string
	for _, a := range silent {
		n, last, err := l103LastOpen(e.l.capAbs, p.addr, []string{a}, started)
		switch {
		case err != nil:
			missing = append(missing, "the capture could not be read for the time before the first login")
		case n == 0:
			missing = append(missing, "the capture holds no SYN of the device's to "+a+" before the first login, so nothing shows that it ever asked it")
		case n == 1:
			asked = append(asked, fmt.Sprintf("1 SYN to %s, %s before the first login", a, l103Secs(started.Sub(last))))
		default:
			asked = append(asked, fmt.Sprintf("%d SYNs to %s, the last one %s before the first login", n, a, l103Secs(started.Sub(last))))
		}
	}
	want, got := slices.Sorted(slices.Values(silent)), slices.Sorted(slices.Values(x.order))
	switch {
	case x.orderErr != "":
		missing = append(missing, "the device's own server list could not be read back ("+x.orderErr+")")
	case !slices.Equal(want, got):
		missing = append(missing, fmt.Sprintf("the device's own server list, read back, is not exactly the two silent servers: %s", strings.Join(x.order, ", ")))
	}
	for _, s := range x.sess {
		if len(s.Records) > 0 {
			missing = append(missing, "port49 has a record for `"+s.Who+"`, so the device reached a port49d")
		}
	}
	if own, err := l103Count(e.l.capAbs, p.addr, []string{l103Healthy}, started, ended); err != nil {
		missing = append(missing, "the capture could not be read for packets to port49d's own address")
	} else if own.RouterTo > 0 {
		missing = append(missing, "the device sent packets to port49d's own address while the sessions ran")
	}
	if len(missing) > 0 {
		return "", missing
	}
	return fmt.Sprintf("The device sent no SYN to a silent address during the sessions: it asked both before the sessions and neither during them. How long it goes on skipping them is not measured. Shown by this: before the first login it sent %s, and none was answered; its own server list, read back from the device after the file was loaded, holds exactly these two (%s); port49 recorded nothing and no packet went to port49d while the sessions ran; and both addresses were still silent when they were looked at right before the first login and after the sessions.",
		strings.Join(asked, " and "), strings.Join(x.order, ", ")), nil
}

// l103LastOpen is the device's SYNs to servers before a time, and when the last of them was. Headers only.
func l103LastOpen(path, router string, servers []string, before time.Time) (syns int, last time.Time, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, last, err
	}
	f, err := labpcap.Parse(raw)
	if err != nil {
		return 0, last, err
	}
	for i, r := range f.Records {
		at := f.TimeOf(i)
		if !at.Before(before) {
			continue
		}
		fl, ok := labpcap.FlowOf(f.Link, f.Bytes(r))
		if !ok || !fl.SYN() || fl.Src.String() != router || !slices.Contains(servers, fl.Dst.String()) {
			continue
		}
		syns++
		if at.After(last) {
			last = at
		}
	}
	return syns, last, nil
}

// calm waits until the capture has held no SYN of the device's to a silent address for l103Before, for at most l103CalmMax.
// The capture started just before, so the first look comes after l103Before.
func (x *l103Run) calm(silent []string) (waited time.Duration, quiet bool, last int, err error) {
	t0 := time.Now()
	for {
		time.Sleep(l103CalmEvery)
		if time.Since(t0) >= l103Before {
			now := time.Now()
			n, err := x.syns(silent, now.Add(-l103Before), now)
			if err != nil {
				return time.Since(t0), false, 0, err
			}
			if last = n; n == 0 {
				return time.Since(t0), true, 0, nil
			}
		}
		if time.Since(t0) >= l103CalmMax {
			return time.Since(t0), false, last, nil
		}
	}
}

// syns is the device's SYNs to a silent address in the capture between from and to, the capture flushed first. A test of the
// harness plays it through quietly.
func (x *l103Run) syns(silent []string, from, to time.Time) (int, error) {
	if x.quietly != nil {
		return x.quietly(from, to)
	}
	x.flush()
	n, err := l103Count(x.e.l.capAbs, x.e.l.p.addr, silent, from, to)
	return n.RouterSYN, err
}

// l103Try is one login of a port49 user after port49d came back.
type l103Try struct {
	At      time.Time
	Took    time.Duration
	In      bool
	Shape   string   // how a try that got no session ended; only "unable to authenticate" is the device's answer to the login
	Records []string // what port49 recorded for it
	// ToPort49d is the device's packets to port49d's address while the try ran, from the finished capture. A refused try
	// with none and no record is the device refusing by itself; with some and no record it is not known whose refusal it was.
	ToPort49d int
}

// l103Back is cell H0: the tries from the moment port49d was back until a port49 user was in.
type l103Back struct {
	Since  time.Time
	Loaded time.Time // when the file had been loaded and read back, port49d still stopped
	Up     time.Time // when port49d was listening again; zero in a test of the harness
	Order  []string  // the device's own server list, read back
	Tries  []l103Try
	// Down is when port49d was stopped for the load. Zero in a test of the harness that sets no time: the count then starts
	// with the capture. With the NX-OS option, Line is when `deadtime 1` was taken, and AfterLine the device's SYNs to
	// port49d's address from then until port49d was back.
	Down      time.Time
	Commit    bool // Down is the commit of the file: Junos keeps its old server list until then
	Option    bool
	Line      time.Time
	AfterLine int
	// Silent is the silent server's address. AskedSilent and AskedPort49d are the device's SYNs to it and to port49d's own
	// address from Down until port49d was back, from the finished capture, and LastPort49d is when the last of those to
	// port49d was sent. counted says they were taken.
	Silent                    string
	AskedSilent, AskedPort49d int
	LastPort49d               time.Time
	counted                   bool
}

// count fills in each try's packets to port49d from the finished capture, by header only.
func (b *l103Back) count(path, router string) error {
	for i := range b.Tries {
		t := &b.Tries[i]
		n, err := l103Count(path, router, []string{l103Healthy}, t.At, t.At.Add(t.Took))
		if err != nil {
			return err
		}
		t.ToPort49d = n.RouterTo
	}
	// What the device sent while port49d was stopped. Only a device that tried port49d then can have found it dead.
	start := b.Down
	if start.IsZero() {
		start = time.Unix(1, 0) // a zero time means no window to l103Count
	}
	silent, err := l103Count(path, router, []string{b.Silent}, start, b.from())
	if err != nil {
		return err
	}
	own, err := l103Count(path, router, []string{l103Healthy}, start, b.from())
	if err != nil {
		return err
	}
	_, last, err := l103LastOpen(path, router, []string{l103Healthy}, b.from())
	if err != nil {
		return err
	}
	if b.Option {
		after, err := l103Count(path, router, []string{l103Healthy}, b.Line, b.from())
		if err != nil {
			return err
		}
		b.AfterLine = after.RouterSYN
	}
	b.AskedSilent, b.AskedPort49d, b.LastPort49d, b.counted = silent.RouterSYN, own.RouterSYN, last, true
	return nil
}

// from is the moment the cell's times are counted from: port49d listening again, or the first try where that is not known.
func (b *l103Back) from() time.Time {
	if !b.Up.IsZero() {
		return b.Up
	}
	return b.Since
}

// back tries a port49 user's login every l103BackEvery until one is in, for l103BackMax at most. Each try has a new token, so
// that a spent token is never taken for the device's refusal. A try only logs in and leaves: it types nothing.
func (x *l103Run) back() *l103Back {
	l := x.e.l
	b := &l103Back{Since: time.Now(), Loaded: x.loaded, Up: l.daemonBack, Down: l.daemonStopped, Order: x.order, Silent: l103SilentOf(x.state)[0]}
	if x.deadtime {
		b.Option, b.Line = true, x.deadtimeAt
	}
	if l88Junos(l.p) && !x.active.IsZero() {
		// port49d is stopped before the file is loaded, and Junos asks its old servers until the commit. A SYN from before
		// the commit was sent under the old list, so the count starts there.
		b.Down, b.Commit = x.active, true
	}
	x.backAt = b.Since
	prompts := []string{l.hostName() + "#", l.hostName() + ">"}
	for {
		user, secret := x.login()
		x.e.n.addSecret(secret)
		off := l.mark()
		t := l103Try{At: time.Now()}
		c, err := l.sshCLI(user, secret)
		if err == nil {
			if _, err = c.expect(l103Wait, prompts...); err != nil {
				err = fmt.Errorf("the login was taken and no prompt came within %s", l103Wait)
			}
			c.Close()
		}
		t.Took, t.In = time.Since(t.At), err == nil
		if err != nil {
			t.Shape = l93ShapeOf(err)
		}
		time.Sleep(l103Settle)
		t.Records = l103Records(l.recordsSince(off))
		b.Tries = append(b.Tries, t)
		if t.In || time.Since(b.Since) >= l103BackMax {
			return b
		}
		if rest := l103BackEvery - time.Since(t.At); rest > 0 {
			time.Sleep(rest)
		}
	}
}

// refused is whether the device answered the login with a refusal. A reset, an EOF or a timeout is not that: a device over its
// SSH rate limit resets a session, and such a try says nothing about port49d.
func (t l103Try) refused() bool { return !t.In && t.Shape == "unable to authenticate" }

func (b *l103Back) in() bool { return len(b.Tries) > 0 && b.Tries[len(b.Tries)-1].In }

// said is the cell's sentence.
func (b *l103Back) said() string {
	refused, unasked, unknown := 0, 0, 0
	other := map[string]int{}
	for _, t := range b.Tries {
		switch {
		case t.In:
		case !t.refused():
			other[t.Shape]++
		case len(t.Records) == 0 && t.ToPort49d == 0:
			refused++
			unasked++
		case len(t.Records) == 0:
			refused++
			unknown++
		default:
			refused++
		}
	}
	were := fmt.Sprintf("%d tries were refused", refused)
	if refused == 1 {
		were = "1 try was refused"
	}
	were += fmt.Sprintf(", %d of them without port49d being asked (the device sent port49d no packet during the try, and port49 recorded nothing)", unasked)
	if refused == 0 {
		were = "no try was refused"
	}
	// unaskedTries is "the 1 try" or "the N tries" that were refused without a packet to port49d.
	unaskedTries, wereRefused, stillShow, inThose := fmt.Sprintf("%d tries", unasked), "were refused", "show", "in those tries"
	if unasked == 1 {
		unaskedTries, wereRefused, stillShow, inThose = "1 try", "was refused", "shows", "in that try"
	}
	if unknown > 0 {
		were += fmt.Sprintf(". In %d of them the device sent port49d packets and port49 recorded nothing: whose refusal that was is not shown, and it is not counted as the device's", unknown)
	}
	if len(other) > 0 {
		n, names := 0, []string{}
		for _, shape := range slices.Sorted(maps.Keys(other)) {
			n += other[shape]
			names = append(names, fmt.Sprintf("%s: %d", shape, other[shape]))
		}
		ended := fmt.Sprintf("%d tries ended another way", n)
		if n == 1 {
			ended = "1 try ended another way"
		}
		were += fmt.Sprintf(". %s (%s): that is not the device's answer to the login, and it says nothing about port49d", ended, strings.Join(names, ", "))
	}
	var out string
	last := b.Tries[len(b.Tries)-1]
	after := l103Secs(last.At.Add(last.Took).Sub(b.from()))
	switch {
	case !b.in():
		out = fmt.Sprintf("After port49d came back, no port49 user got in within %s: %s.", after, were)
	case len(b.Tries) == 1:
		out = fmt.Sprintf("After port49d came back, a port49 user got in after %s, at the first try.", after)
	default:
		out = fmt.Sprintf("After port49d came back, a port49 user got in after %s, at try %d. Before that %s.", after, len(b.Tries), were)
	}
	out += fmt.Sprintf(" A try is a login alone, one every %s, each with a new token.", l103Secs(l103BackEvery))
	switch {
	case !b.Up.IsZero():
		out += fmt.Sprintf(" The times are counted from the moment port49d was listening again; the first try began %s after it.", l103Secs(b.Since.Sub(b.Up)))
	case !b.Loaded.IsZero():
		out += fmt.Sprintf(" The tries began %s after the file had been loaded and read back; port49d is stopped while the file is loaded and was started again in between, so \"after port49d came back\" is counted from the first try.", l103Secs(b.Since.Sub(b.Loaded)))
	}
	if len(b.Order) > 0 {
		out += " The device's own server list, read back: " + strings.Join(b.Order, ", ") + "."
	}
	if b.counted {
		syns := func(n int) string {
			switch n {
			case 0:
				return "no SYN"
			case 1:
				return "1 SYN"
			}
			return fmt.Sprintf("%d SYNs", n)
		}
		span := "Before port49d was listening again"
		switch {
		case b.Commit:
			span = fmt.Sprintf("From the commit of the file until port49d was listening again (%s)", l103Secs(b.from().Sub(b.Down)))
		case !b.Down.IsZero():
			span = fmt.Sprintf("While port49d was stopped (%s, until it was listening again)", l103Secs(b.from().Sub(b.Down)))
		}
		switch {
		case b.Option:
			// The option's cell gives both counts, before and after the line, and says what they and the refused tries show.
			sinceLine := l103Secs(b.from().Sub(b.Line))
			afterLine := "none"
			if b.AfterLine > 0 {
				afterLine = strconv.Itoa(b.AfterLine)
			}
			if b.AskedPort49d == 0 {
				out += fmt.Sprintf(" %s the device sent no SYN to its address (%s), before or after `deadtime 1` was taken (%s before port49d was back).", span, l103Healthy, sinceLine)
			} else {
				out += fmt.Sprintf(" %s the device sent %s to its address (%s): %d before `deadtime 1` was taken and %s in the %s after it, the last one %s before port49d was back.",
					span, syns(b.AskedPort49d), l103Healthy, b.AskedPort49d-b.AfterLine, afterLine, sinceLine, l103Secs(b.from().Sub(b.LastPort49d)))
			}
			out += fmt.Sprintf(" It sent %s to the silent server (%s) in that time.", syns(b.AskedSilent), b.Silent)
			switch {
			case b.AskedPort49d > 0:
				// Shown: the device tried port49d and was refused, and how many tries after the return went unasked. That the
				// dead time is the cause is a reading, and the cell says so.
				out += " So the device had tried port49d and was refused (port49d was stopped)"
				if b.AfterLine == 0 {
					out += "; all of those SYNs were sent before the line was taken, none after it"
				}
				if unasked > 0 {
					out += fmt.Sprintf(". After port49d was back, %s %s without a packet to port49d: %s the device did not ask it.", unaskedTries, wereRefused, inThose)
					if b.in() {
						out += " That reads as the dead time at work, and it is a reading. The comparison is the note of the same state without the line: this note's name without `-deadtime1`."
					} else {
						// Nobody in: no reading is offered. Past one minute the dead time alone does not explain it, and the cell says so.
						out += fmt.Sprintf(" No user got in within %s", after)
						if last.At.Add(last.Took).Sub(b.from()) > time.Minute {
							out += ", which is longer than the dead time of one minute, so the dead time alone does not explain it"
						}
						out += "."
					}
				} else if !b.in() || len(b.Tries) > 1 {
					out += ". No try was refused without a packet to port49d, so nothing here shows the device keeping away from port49d after its return."
				} else {
					out += fmt.Sprintf(". It let the first try in after %s, and no try was refused without a packet to port49d. That says nothing about the dead time if the last SYN to port49d was sent longer before the return than the dead time, one minute; here it was %s.", after, l103Secs(b.from().Sub(b.LastPort49d)))
				}
			case unasked > 0:
				out += fmt.Sprintf(" So the capture does not show the device trying port49d while it was stopped. The %s refused without a packet to port49d still %s that it was not asking port49d then; what made it stop asking is not shown.", unaskedTries, stillShow)
			default:
				out += " So the device did not try port49d while it was stopped, and this cell does not show how soon a dead server is taken back."
			}
		case b.AskedPort49d == 0 && unasked > 0:
			// No SYN in the window, yet tries refused without a packet: the cell must not say that it shows nothing.
			out += fmt.Sprintf(" %s the device sent no SYN to its address (%s) and %s to the silent server (%s): the capture does not show it trying port49d in that time. The %s refused without a packet to port49d still %s that it was not asking port49d then; what made it stop asking is not shown.", span, l103Healthy, syns(b.AskedSilent), b.Silent, unaskedTries, stillShow)
		case b.AskedPort49d == 0 && b.Commit:
			// Before the commit Junos did ask port49d, as one of its old servers: only the time under the loaded file counts.
			out += fmt.Sprintf(" %s the device sent no SYN to its address (%s) and %s to the silent server (%s): it did not try port49d between the commit and port49d's return (before the commit Junos asks its old servers), so this cell does not show how soon a dead server is taken back.", span, l103Healthy, syns(b.AskedSilent), b.Silent)
		case b.AskedPort49d == 0:
			out += fmt.Sprintf(" %s the device sent no SYN to its address (%s) and %s to the silent server (%s): it did not try port49d while it was stopped, so this cell does not show how soon a dead server is taken back.", span, l103Healthy, syns(b.AskedSilent), b.Silent)
		default:
			out += fmt.Sprintf(" %s the device sent %s to its address (%s), the last one %s before port49d was back, and %s to the silent server (%s).", span, syns(b.AskedPort49d), l103Healthy, l103Secs(b.from().Sub(b.LastPort49d)), syns(b.AskedSilent), b.Silent)
		}
	}
	return out
}

// evidence is one line per try.
func (b *l103Back) evidence() string {
	var lines []string
	for i, t := range b.Tries {
		ln := fmt.Sprintf("try %d at %s (+%s): ", i+1, t.At.UTC().Format("15:04:05.000"), l103Secs(t.At.Sub(b.Since)))
		if t.In {
			ln += "logged in after " + l103Secs(t.Took)
		} else {
			if t.refused() {
				ln += "refused after " + l103Secs(t.Took) + " (" + t.Shape + ")"
			} else {
				ln += "ended with no answer to the login after " + l103Secs(t.Took) + " (" + t.Shape + ")"
			}
		}
		ln += fmt.Sprintf("; the device sent port49d %d packets", t.ToPort49d)
		if len(t.Records) == 0 {
			ln += "; port49 recorded nothing"
		} else {
			ln += "; port49 recorded: " + strings.Join(t.Records, ", ")
		}
		lines = append(lines, ln)
	}
	return strings.Join(lines, "\n")
}

// stayed looks at the silent servers once more, when the sessions (or the tries) are over: each address still unanswered, and
// the containers the ones that were started, still running. notSilent is why not, for the cells.
func (x *l103Run) stayed(silent []string, ident, when string) (notSilent string, problems []string) {
	e := x.e
	for _, a := range silent {
		how, err := l103Unanswered(a)
		if err != nil {
			problems = append(problems, fmt.Sprintf("INVALID: %s %v", when, err))
			how = "answered: " + err.Error()
			notSilent = fmt.Sprintf("%s %v, so nothing shows that the address was a silent server throughout", when, err)
		}
		e.n.fact(fmt.Sprintf("%s a connection from the lab host to %s port 49: %s", when, a, how))
	}
	if identEnd, err := l103SilentIdent(); err != nil || identEnd != ident {
		if err == nil {
			err = errors.New("a silent container at the end of the run is not the one that was started: its ID or creation time differs")
		}
		problems = append(problems, fmt.Sprintf("INVALID: %v", err))
		e.n.fact(fmt.Sprintf("The silent containers did not stay as they were started: %v.", err))
		if notSilent == "" {
			notSilent = fmt.Sprintf("%v, so nothing shows that the address was a silent server throughout", err)
		}
	} else if ident != "" {
		e.n.fact("The silent containers at the end of the run are the ones that were started, still running (same ID and creation time).")
	}
	return notSilent, problems
}

// run is the state's sessions, the proof, and the note's cells. It returns what makes the run INVALID or a FAIL, for the test
// to report once the note is written.
func (x *l103Run) run() (problems []string) {
	e, p := x.e, x.e.l.p
	silent := l103SilentOf(x.state)
	ids := []string{"N1", "N2"}
	if x.state == l103First {
		ids = []string{"H1", "H2", "H3"}
	}
	if x.deadtime && (x.deadtimeErr != "" || !x.deadtimeShown) {
		why := x.deadtimeErr
		if why == "" {
			why = "the group the device printed back does not hold the line `deadtime 1`"
		}
		why += ", so this is not the option's run and no session was opened"
		if x.state == l103First {
			e.n.cell("H0", "NOT MEASURED", why, "")
		}
		for _, id := range ids {
			e.n.cell(id, "NOT MEASURED", why, "")
		}
		if x.group != "" {
			e.n.fact("The group as the device printed it back: " + e.n.redact(x.group))
		} else {
			e.n.fact("The device printed no group `port49` back.")
		}
		e.n.factFirst("L103, state `" + x.state + "`, with `deadtime 1`: nothing was measured. " + why + ".")
		return []string{"INVALID: " + why}
	}
	ident, err := l103SilentIdent()
	if err != nil {
		why := fmt.Sprintf("%v before the sessions, so no session was opened", err)
		for _, id := range ids {
			e.n.cell(id, "NOT MEASURED", why, "")
		}
		e.n.factFirst("L103, state `" + x.state + "`: nothing was measured. " + why + ".")
		return []string{"INVALID: " + why}
	}
	// With port49d second in the list: it was stopped while the file was loaded, and a device may go on treating it as dead
	// for a while after it is back. A port49 user is tried until one is in, and only then are the sessions run.
	var back *l103Back
	if x.state == l103First {
		back = x.back()
		e.n.fact("Cell H0 is how long the device went on refusing port49 users after port49d was back. Not excluded: a try may itself keep the device from asking port49d again (a timer that starts again with each refused login), so a device left alone may take port49d back sooner or later than the cell says. The last SYN to port49d before it was back can be the loading session's own logout: the test closes that session and then starts port49d, which takes about half a second, so that time says nothing about the device.")
		if !back.in() {
			why := fmt.Sprintf("no port49 user got in within %s after port49d came back, so the sessions were not run", l103Secs(l103BackMax))
			// Nobody in is a result only if the silent server was one throughout: the checks the sessions get.
			hard, problems := x.stayed(silent, ident, "after the tries")
			x.flush()
			if all, err := l103Count(e.l.capAbs, p.addr, silent, time.Time{}, time.Time{}); err != nil {
				hard = "the capture could not be read: with no capture nothing shows that no silent address answered"
				problems = append(problems, "INVALID: the capture could not be read")
			} else if all.From > 0 {
				hard = fmt.Sprintf("a silent address answered: %d packet(s) in the capture came from %s", all.From, strings.Join(silent, " or "))
				problems = append(problems, "INVALID: "+hard)
			} else if err := back.count(e.l.capAbs, p.addr); err != nil {
				hard = "the capture could not be read for the tries"
				problems = append(problems, "INVALID: "+hard)
			}
			if hard != "" {
				e.n.cell("H0", "NOT MEASURED", e.n.redact(hard+". What the tries did: "+back.said()), e.n.redact(back.evidence()))
			} else {
				e.n.cell("H0", "OBSERVED", e.n.redact(back.said()), e.n.redact(back.evidence()))
			}
			for _, id := range ids {
				e.n.cell(id, "NOT MEASURED", why, "")
			}
			e.n.factFirst("L103, state `" + x.state + "`: H1 to H3 were not measured. " + why + ".")
			return append(problems, "INVALID: "+why)
		}
	}
	// notRun writes H0 when the run stops before the sessions.
	notRun := func(why string) {
		if back != nil {
			e.n.cell("H0", "NOT MEASURED", e.n.redact(why+". What the tries did: "+back.said()), e.n.redact(back.evidence()))
		}
	}
	// The silent addresses are looked at after H0's tries, so that the first try is made as soon as port49d is back.
	for _, a := range silent {
		how, err := l103Unanswered(a)
		if err != nil {
			why := fmt.Sprintf("before the sessions %v, so no session was opened", err)
			notRun(why)
			for _, id := range ids {
				e.n.cell(id, "NOT MEASURED", why, "")
			}
			e.n.factFirst("L103, state `" + x.state + "`: nothing was measured. " + why + ".")
			return []string{"INVALID: " + why}
		}
		e.n.fact(fmt.Sprintf("before the sessions a connection from the lab host to %s port 49: %s", a, how))
	}
	// The session that loaded the file may still be asking the silent servers (its accounting, sent again). No login is made
	// until the capture has held no SYN to a silent address for l103Before.
	waited, quiet, lastLook, err := x.calm(silent)
	if err != nil {
		why := "the capture could not be read while waiting for the device to go quiet (" + e.n.redact(l88Err(err)) + "), so no session was opened"
		notRun(why)
		for _, id := range ids {
			e.n.cell(id, "NOT MEASURED", why, "")
		}
		e.n.factFirst("L103, state `" + x.state + "`: nothing was measured. " + why + ".")
		return []string{"INVALID: " + why}
	}
	// What the note says about the wait is written once the capture is finished: the look that ended the wait was taken some
	// seconds before the first login was dialled (the silent addresses are checked once more in between).
	calmSaid := ""
	if quiet {
		calmSaid = fmt.Sprintf("Before the first login the test waited %s, until the capture had held no SYN of the device's to a silent address for %s.", l103Secs(waited), l103Before)
	} else {
		calmSaid = fmt.Sprintf("Before the first login the test waited %s for the capture to hold no SYN of the device's to a silent address for %s. It never did: the device keeps asking by itself. The sessions were opened all the same, and each counts only by the rule its cell names.", l103Secs(waited), l103Before)
	}
	// Once more right before the first login: a silent container that died while the test waited would leave an address with
	// no answer to ARP, and a device that sends no SYN there for that reason is not one that skips a dead server.
	for _, a := range silent {
		if _, err := l103Unanswered(a); err != nil {
			why := fmt.Sprintf("right before the first login %v, so no session was opened", err)
			notRun(why)
			e.n.fact(calmSaid)
			for _, id := range ids {
				e.n.cell(id, "NOT MEASURED", why, "")
			}
			e.n.factFirst("L103, state `" + x.state + "`: nothing was measured. " + why + ".")
			return []string{"INVALID: " + why}
		}
	}
	if x.state == l103First {
		for _, who := range []string{"a port49 user, first session", "a port49 user, second session"} {
			user, secret := x.login()
			e.n.addSecret(secret)
			x.session(who, user, secret, false)
		}
		x.session("break-glass", breakglassUser, breakglassPassword, false)
	} else {
		x.session("break-glass, first session", breakglassUser, breakglassPassword, false)
		x.session("break-glass, second session", breakglassUser, breakglassPassword, true)
	}
	ended := time.Now()
	notSilent, stayedProblems := x.stayed(silent, ident, "after the sessions")
	problems = append(problems, stayedProblems...)

	// The proof, by header only: no packet from a silent address in the whole capture.
	busy, remembered := "", ""
	var notWaited []int
	var missing []string
	x.flush()
	both := strings.Join(silent, " or ")
	unmeasured, hard := "", ""
	all, err := l103Count(e.l.capAbs, p.addr, silent, time.Time{}, time.Time{})
	switch {
	case err != nil:
		unmeasured = "the capture could not be read: with no capture nothing shows that no silent address answered"
		e.n.fact("The capture could not be read (" + e.n.redact(l88Err(err)) + "), so nothing shows that no silent address answered.")
		problems = append(problems, fmt.Sprintf("INVALID: the capture could not be read: %v", err))
		hard = unmeasured
	case all.From > 0:
		unmeasured = fmt.Sprintf("a silent address answered: %d packet(s) in the capture came from %s", all.From, both)
		e.n.fact(fmt.Sprintf("The capture holds %d packet(s) from %s: something answered there.", all.From, both))
		problems = append(problems, fmt.Sprintf("INVALID: %d packet(s) in the capture came from %s", all.From, both))
		hard = unmeasured
	default:
		// What validates the run is what the device sent while the sessions ran: the capture starts right after the session that
		// loaded the file, and that session's own retries are not the sessions' asking.
		started := ended
		if len(x.sess) > 0 {
			started = x.sess[0].At // the first login's dial: nothing before it is a session's asking
		}
		during, _ := l103Count(e.l.capAbs, p.addr, silent, started, ended)
		before, _ := l103Count(e.l.capAbs, p.addr, silent, started.Add(-l103Before), started.Add(-time.Microsecond))
		if quiet && before.RouterSYN > 0 {
			// The look that ended the wait saw none, and the finished capture holds some in the time before the first login:
			// the device had not gone quiet, and the note says the one thing.
			calmSaid = fmt.Sprintf("Before the first login the test waited %s: a look at the capture then showed no SYN of the device's to a silent address for %s. The first login was dialled some seconds later (the silent addresses are checked once more first), and the finished capture holds %d SYNs in the %s before it. So the device had not gone quiet: it keeps asking by itself. The sessions were opened all the same, and each counts only by the rule its cell names.", l103Secs(waited), l103Before, before.RouterSYN, l103Before)
			quiet = false
		}
		e.n.fact(calmSaid)
		calmSaid = ""
		var per []string
		for _, a := range silent {
			if n, err := l103Count(e.l.capAbs, p.addr, []string{a}, started, ended); err == nil {
				per = append(per, fmt.Sprintf("%d to %s", n.RouterSYN, a))
			}
		}
		e.n.fact(fmt.Sprintf("The capture is `tcp port 49`, and ICMP from a silent address, on every interface of the lab host, %d packets. Counted by IP and TCP header only, no payload read: no packet came from %s, TCP or ICMP (ARP is not captured and does not count). While the sessions ran the device sent %d packets there, %d of them SYNs: %s. A SYN sent again counts again, and a packet seen on two interfaces counts twice. \"While the sessions ran\" is from the first login's dial to the end of the last session. In the %s before the first login the device sent %d SYNs to a silent address.",
			all.Total, both, during.RouterTo, during.RouterSYN, strings.Join(per, ", "), l103Before, before.RouterSYN))
		if !quiet && before.RouterSYN == 0 {
			before.RouterSYN = lastLook // the last look of the wait saw them
		}
		if before.RouterSYN > 0 {
			// The device asks a silent server by itself, so a SYN in a session's window is not proof that the session asked. Each
			// session is then judged by its own steps (l103Sess.waited) or by port49's records.
			busy = fmt.Sprintf("the device never went quiet: %d SYNs to a silent address in the %s before the first login", before.RouterSYN, l103Before)
			e.n.fact("The times of this run were taken while the device was also sending its own requests to the silent servers. A login or a command may have waited behind them, so a time here can be longer than the same step on a device that is doing nothing else, and two logins of one run can differ for that reason alone.")
			syns, ports, err := l103Opens(e.l.capAbs, p.addr, silent, started.Add(-time.Minute), started.Add(-time.Microsecond))
			if err != nil {
				e.n.fact("What kept the device busy could not be counted from the capture: " + e.n.redact(l88Err(err)) + ".")
			} else {
				e.n.fact(fmt.Sprintf("What kept the device busy, from the capture's headers (times, ports and flags only): in the minute before the first login it sent %d SYNs to a silent address from %d different source ports. One port with many SYNs is one connection tried again; many ports are new connections, one after another, as a record sent again and again makes them.", syns, ports))
			}
		}
		if during.RouterSYN == 0 {
			// No SYN during the sessions may be a device that skips a server it found dead. With one silent server that counts
			// only with all three: it asked the address before, unanswered; its own config lists the address first; port49
			// recorded each session. With both silent: it asked both before, its list is exactly these two, and port49 saw nothing.
			remembered, missing = x.remembers(silent, started, ended)
		}
		if during.RouterSYN == 0 && remembered == "" {
			unmeasured = "no SYN of the device's to a silent address is in the capture while the sessions ran, so nothing shows that it asked one"
			if len(missing) > 0 {
				unmeasured += ". It does not count as a device that skips a dead server either: " + strings.Join(missing, "; ")
			}
			problems = append(problems, "INVALID: no SYN of the device's to "+both+" is in the capture while the sessions ran")
		}
		for i := range x.sess {
			from := x.sess[i].At.Add(-time.Second)
			if i == 0 {
				from = x.sess[i].At // nothing before the first login is counted for it
			}
			if n, err := l103Count(e.l.capAbs, p.addr, silent, from, x.sess[i].End.Add(time.Second)); err == nil {
				x.sess[i].SYNs = n.RouterSYN
			}
		}
		// What the device sent port49d itself while the sessions ran: nothing when both servers are silent.
		if own, err := l103Count(e.l.capAbs, p.addr, []string{l103Healthy}, started, ended); err == nil {
			e.n.fact(fmt.Sprintf("While the sessions ran the device sent %d packets to port49d's own address, %s.", own.RouterTo, l103Healthy))
			if x.state == l103Both && own.RouterTo > 0 {
				unmeasured = fmt.Sprintf("the device still asked port49d: %d packet(s) to %s, so a third server is in its list", own.RouterTo, l103Healthy)
				problems = append(problems, "INVALID: the device still sent packets to port49d with both listed servers silent")
			}
		}
	}

	if calmSaid != "" {
		e.n.fact(calmSaid)
	}
	least, source := l103TimeoutOf(p)
	if notSilent != "" && unmeasured == "" {
		// A silent address that answered, or was gone, when it was looked at again: whatever the capture says, the run shows
		// nothing about a silent server.
		unmeasured = notSilent
	}
	if notSilent != "" {
		remembered = "" // its sentence says the servers stayed silent
		if hard == "" {
			hard = notSilent
		}
	}
	// H0 needs only that the silent server was a silent server throughout; the rules about the sessions' own SYNs are not its.
	if back != nil && len(x.sess) > 0 {
		last := back.Tries[len(back.Tries)-1]
		e.n.fact(fmt.Sprintf("H1 to H3 ran after H0's tries: the first of them was dialled %s after the last try ended.", l103Secs(x.sess[0].At.Sub(last.At.Add(last.Took)))))
	}
	if back != nil && hard == "" {
		if err := back.count(e.l.capAbs, p.addr); err != nil {
			hard = "the capture could not be read for the tries"
		}
	}
	if back != nil && hard != "" {
		e.n.cell("H0", "NOT MEASURED", e.n.redact(hard+". What the tries did: "+back.said()), e.n.redact(back.evidence()))
	} else if back != nil {
		e.n.cell("H0", "OBSERVED", e.n.redact(back.said()), e.n.redact(back.evidence()))
	}
	for i, s := range x.sess {
		verdict, obs := "OBSERVED", s.observation(p)
		if remembered != "" {
			obs = remembered + " " + obs
		}
		if busy != "" && remembered == "" {
			// A busy device: say so in every cell, and by which rule the session counts or does not.
			switch {
			case ids[i] == "H3":
				obs = busy + ". " + obs
			case s.waited(least) && s.NoSession != "":
				obs = fmt.Sprintf("%s. The login counts because it waited itself: it ended with no session after %s, at least one timeout (%s or more counts: %s). %s", busy, l103Secs(s.Login), l103Secs(least), source, obs)
			case s.waited(least):
				obs = fmt.Sprintf("%s. The session counts because its own login waited: %s, at least one timeout (%s or more counts: %s). %s%s", busy, l103Secs(s.Login), l103Secs(least), source, l103FastSaid(p, s, least), obs)
			case s.NoSession != "" && !(x.state == l103First && len(s.Records) > 0):
				notWaited = append(notWaited, i)
				obs = fmt.Sprintf("%s, and the login ended with no session after %s, less than one timeout (%s or more counts: %s), so nothing shows that this login asked a silent server itself. %s", busy, l103Secs(s.Login), l103Secs(least), source, obs)
			case s.NoSession != "":
				obs = fmt.Sprintf("%s, and the login ended with no session after %s, less than one timeout (%s or more counts: %s). It counts because port49 recorded it (between %s and %s): the healthy server answered. %s", busy, l103Secs(s.Login), l103Secs(least), source, s.RecFirst, s.RecLast, obs)
			case x.state == l103First && s.has("redeem allow"):
				obs = fmt.Sprintf("%s, and the session's login took %s, less than one timeout (%s or more counts: %s). The session counts because port49 recorded it (between %s and %s): the healthy server answered. %s", busy, l103Secs(s.Login), l103Secs(least), source, s.RecFirst, s.RecLast, obs)
			default:
				notWaited = append(notWaited, i)
				obs = fmt.Sprintf("%s, and the session's login took %s, less than one timeout (%s or more counts: %s), so nothing shows that this session asked a silent server itself. %s", busy, l103Secs(s.Login), l103Secs(least), source, obs)
			}
		}
		switch {
		case unmeasured != "":
			verdict, obs = "NOT MEASURED", unmeasured+". What the session did: "+obs
		case slices.Contains(notWaited, i):
			verdict = "NOT MEASURED"
			problems = append(problems, "INVALID: the device never went quiet and the login of `"+s.Who+"` did not wait a timeout")
		case s.Late != "":
			verdict, obs = "NOT MEASURED", "at `"+s.Late+"` the device drew its prompt more than once for one line, or printed more after the line was taken as answered: a step was closed too early, so the times below are not to be used. "+fmt.Sprintf("What the device sent at that step, %d prompt(s) in it, control characters shown as they are: %s. ", s.LatePrompts, s.LateRaw)+obs
			problems = append(problems, "INVALID: a step of `"+s.Who+"` was closed before the device had answered")
		case x.state == l103Both && s.NoSession != "" && len(s.Records) == 0:
			// Nobody answers and the device's own account does not get in: the operator is locked out.
			verdict, obs = "FAIL", "break-glass got no session with every listed server silent: a lockout. "+obs
			problems = append(problems, "FAIL: break-glass got no session with every listed server silent")
		case x.state == l103Both && len(s.Records) > 0:
			verdict, obs = "NOT MEASURED", "port49 recorded the session, so a server answered. "+obs
			problems = append(problems, "INVALID: port49 recorded a session with both listed servers silent")
		case ids[i] == "H3" && s.NoSession == "":
			verdict, obs = "FAIL", "break-glass logged in with a healthy port49d second in the list. "+obs
			problems = append(problems, "FAIL: break-glass logged in with a healthy port49d second in the list")
		case ids[i] == "H3" && s.Refused && s.has("redeem deny"):
			verdict, obs = "PASS", "break-glass was refused, and port49 recorded the refusal. "+obs
		}
		e.n.cell(ids[i], verdict, e.n.redact(obs), e.n.redact(s.evidence()))
	}

	what := "both servers of the file are silent: " + strings.Join(l103Silent, " and ")
	if x.state == l103First {
		what = "the file's first server is " + l103Silent[0] + ", silent, and its second is port49d (" + l103Healthy + "), healthy"
	}
	if x.repeat > 0 {
		what = fmt.Sprintf("run %d of this state, on a new deploy of the same file with the same servers (the first run is in %s). %s", x.repeat, l103NoteName(p, x.state, 0, x.deadtime), what)
	}
	file := "The shipped file is unchanged apart from the addresses: no timeout and no dead time was set."
	if x.deadtime {
		file = "This is a lab option and not the file as shipped: after the shipped file was loaded, with its addresses changed and nothing else, the test typed `deadtime 1` into the group `port49`, and the device printed the line back. The shipped file has no such line. No timeout was set."
	}
	e.n.factFirst("L103, state `" + x.state + "`: " + what + ". " + file + " A silent address is held by a container on the lab network that answers ARP and nothing else: it has no route back, so a SYN gets no SYN-ACK, no RST and no ICMP. No firewall rule was changed on the lab host. The cells are observed, not graded, with two exceptions: in `first`, H3 (break-glass must be refused while a healthy port49d is in the list); in `both`, a break-glass login that gets no session is a FAIL, since with every server silent that is a lockout.")
	e.n.fact("Every login time is from the dial to the first prompt (or to the refusal), and every command's from the line typed to the prompt after its answer, the login read every 250 ms and a command every 20 ms. A command is taken as answered when the transcript ends at a prompt and has stood still for " + l103Quiet.String() + ", which is not counted. The first line of a session takes paging off and is timed like any other. A session's SYN count is taken from one second before its login (the first session's from its login) to one second after its end, so a retry left over from the session before it is counted too.")
	e.n.fact("Not covered: the first login right after a server stops answering (here the servers have been silent since the file was loaded, a minute or more before the first login), a server address that does not answer ARP either (a machine gone from the device's own subnet), the console, TLS, the two servers in the other order, a server that stops answering while a session is open, how long a device goes on skipping a server it found dead, and SR Linux.")
	return problems
}
