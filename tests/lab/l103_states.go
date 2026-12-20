//go:build lab

package lab

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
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
// to a silent address and no packet from one, counted by header only.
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
func l103NoteName(p platform, state string) string {
	return "L103-" + state + "-silent-" + strings.TrimPrefix(l88NoteName0(p), "L88-")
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
	Records   []string // port49's records for the session: event, verdict, reason and user, counted
	SYNs      int      // the device's SYNs to a silent address during the session, from the capture
}

var (
	l103Refused = regexp.MustCompile(`(?i)authorization (failed|denied)|not authorized|permission denied`)
	l103Version = regexp.MustCompile(`(?i)version|software`)
)

// l103Settle is how long port49's records are given after a session, and l103PromptSettle how long a configuration prompt is
// given to be whole before the next line is typed.
var (
	l103Settle       = 3 * time.Second
	l103PromptSettle = time.Second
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

// l103Type types cmd and waits for a prompt (or one of also). With wantOutput it waits on while only the echo and a prompt
// have come: a pty may draw the prompt again before the answer. The time is from the line typed to the prompt, read every 250 ms.
func l103Type(sh *labShell, cmd string, wantOutput bool, also ...string) (tail string, took time.Duration, err error) {
	t0 := time.Now()
	from := len(sh.c.transcript())
	if err := sh.c.send(cmd); err != nil {
		return "", 0, err
	}
	deadline := t0.Add(l103Wait)
	for {
		tail, err = sh.c.expectFrom(from, time.Until(deadline), append(also, sh.prompts...)...)
		took = time.Since(t0)
		if err != nil || !wantOutput || l103Body(tail, cmd, sh.prompts) != "" {
			return tail, took, err
		}
		if time.Now().After(deadline) {
			return tail, took, fmt.Errorf("`%s` printed nothing within %s", cmd, l103Wait)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// l103Run is one state on one device.
type l103Run struct {
	e     *l88Env
	state string
	// login gives a port49 user and a new token; flush makes the capture whole on disk. A test of the harness plays both.
	login func() (user, secret string)
	flush func()
	sess  []l103Sess
}

// session logs user in over SSH, takes paging off, types `show version` three times and, with config, enters configuration
// mode and leaves it. Every step keeps its time.
func (x *l103Run) session(who, user, pw string, config bool) {
	l := x.e.l
	s := l103Sess{Who: who, User: user, At: time.Now()}
	off := l.mark()
	defer func() {
		s.End = time.Now()
		time.Sleep(l103Settle)
		s.Records = l103Records(l.recordsSince(off))
		x.sess = append(x.sess, s)
	}()
	prompts := []string{l.hostName() + "#", l.hostName() + ">"}
	c, err := l.sshCLI(user, pw)
	if err == nil {
		var out string
		if out, err = c.expect(l103Wait, prompts...); err != nil {
			c.Close()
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
		return
	}
	defer c.Close()
	sh := &labShell{c: c, prompts: prompts}
	step := func(cmd string, wantOutput bool, also ...string) (l103Step, string) {
		tail, took, err := l103Type(sh, cmd, wantOutput, also...)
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
	// The wait ended at the mark, which may be before the prompt was whole: let it come, so that the next line is not typed into it.
	time.Sleep(l103PromptSettle)
	step(leave, false)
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

// run is the state's sessions, the proof, and the note's cells. It returns what makes the run INVALID or a FAIL, for the test
// to report once the note is written.
func (x *l103Run) run() (problems []string) {
	e, p := x.e, x.e.l.p
	silent := l103SilentOf(x.state)
	started := time.Now()
	for _, a := range silent {
		how, err := l103Unanswered(a)
		if err != nil {
			e.n.fact(fmt.Sprintf("before the sessions a connection from the lab host to %s port 49 was answered (%v): nothing was measured", a, err))
			return []string{fmt.Sprintf("INVALID: %v", err)}
		}
		e.n.fact(fmt.Sprintf("before the sessions a connection from the lab host to %s port 49: %s", a, how))
	}
	ids := []string{"N1", "N2"}
	if x.state == l103First {
		ids = []string{"H1", "H2", "H3"}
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
	for _, a := range silent {
		how, err := l103Unanswered(a)
		if err != nil {
			problems = append(problems, fmt.Sprintf("INVALID: after the sessions %v", err))
			how = "answered: " + err.Error()
		}
		e.n.fact(fmt.Sprintf("after the sessions a connection from the lab host to %s port 49: %s", a, how))
	}

	// The proof, by header only: no packet from a silent address in the whole capture.
	x.flush()
	both := strings.Join(silent, " or ")
	unmeasured := ""
	all, err := l103Count(e.l.capAbs, p.addr, silent, time.Time{}, time.Time{})
	switch {
	case err != nil:
		unmeasured = "the capture could not be read: with no capture nothing shows that no silent address answered"
		e.n.fact("The capture could not be read (" + e.n.redact(l88Err(err)) + "), so nothing shows that no silent address answered.")
		problems = append(problems, fmt.Sprintf("INVALID: the capture could not be read: %v", err))
	case all.From > 0:
		unmeasured = fmt.Sprintf("a silent address answered: %d packet(s) in the capture came from %s", all.From, both)
		e.n.fact(fmt.Sprintf("The capture holds %d packet(s) from %s: something answered there.", all.From, both))
		problems = append(problems, fmt.Sprintf("INVALID: %d packet(s) in the capture came from %s", all.From, both))
	default:
		var per []string
		for _, a := range silent {
			if n, err := l103Count(e.l.capAbs, p.addr, []string{a}, time.Time{}, time.Time{}); err == nil {
				per = append(per, fmt.Sprintf("%d to %s", n.RouterSYN, a))
			}
		}
		e.n.fact(fmt.Sprintf("The capture is `tcp port 49`, and ICMP from a silent address, on every interface of the lab host, %d packets. Counted by IP and TCP header only, no payload read: no packet came from %s, TCP or ICMP (ARP is not captured and does not count); the device sent %d packets there, %d of them SYNs: %s (a packet seen on two interfaces counts twice).",
			all.Total, both, all.RouterTo, all.RouterSYN, strings.Join(per, ", ")))
		if all.RouterSYN == 0 {
			unmeasured = "no SYN of the device's to a silent address is in the capture, so nothing shows that it asked one"
			problems = append(problems, "INVALID: no SYN of the device's to "+both+" is in the capture")
		}
		for i := range x.sess {
			if n, err := l103Count(e.l.capAbs, p.addr, silent, x.sess[i].At.Add(-time.Second), x.sess[i].End.Add(time.Second)); err == nil {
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

	for i, s := range x.sess {
		verdict, obs := "OBSERVED", s.observation(p)
		switch {
		case unmeasured != "":
			verdict, obs = "NOT MEASURED", unmeasured+". What the session did: "+obs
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
	e.n.factFirst("L103, state `" + x.state + "`: " + what + ". The shipped file is unchanged apart from the addresses: no timeout and no dead time was set. A silent address is held by a container on the lab network that answers ARP and nothing else: it has no route back, so a SYN gets no SYN-ACK, no RST and no ICMP. No firewall rule was changed on the lab host. The cells are observed, not graded, except H3 (break-glass must be refused while a healthy port49d is in the list).")
	e.n.fact("Every login time is from the dial to the first prompt (or to the refusal), and every command's from the line typed to the prompt after its answer, both read every 250 ms. The first line of a session takes paging off and is timed like any other.")
	e.n.fact("Not covered: a server address that does not answer ARP either (a machine gone from the device's own subnet), the console, TLS, the two servers in the other order, a server that stops answering while a session is open, and SR Linux.")
	return problems
}
