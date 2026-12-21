//go:build lab

package lab

import (
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// XRd's console. XRd has no serial port: the container's own terminal is the console, and `docker attach` is the documented way to
// reach it. The harness attaches with detach keys and without signal proxying, so that closing the attach leaves the container
// running. It never uses `docker exec` into the CLI: that would bypass the login, which is what L100's console cells measure.
// (By hand, 2026-12-19, XRd 26.1.1: the container has a tty and open stdin, Enter gives "User Access Verification" and
// "Username:", break-glass logs in, `show users` names the line con0/RP0/CPU0.)
//
// `docker attach` wants a terminal on its own side; `script` gives it one. Everything read from the console passes through
// l100Redact and the note's mask before it is kept, the error texts and the router's log messages included.

// l100XRContainer is the name of the XRd container of the running lab, found by its containerlab label and node name.
var l100XRContainer = func(node string) (string, error) {
	out, err := exec.Command("docker", "ps", "--filter", "label=containerlab", "--format", "{{.Names}}").Output()
	if err != nil {
		return "", fmt.Errorf("docker ps: %w", err)
	}
	var found []string
	for _, n := range strings.Fields(string(out)) {
		if strings.HasSuffix(n, "-"+node) {
			found = append(found, n)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("the lab has %d containers named like %s", len(found), node)
	}
	return found[0], nil
}

// xrConsole attaches to XRd's console. The session is a cliConn that types into the attach, with the line ending a console
// takes (a carriage return), and reads from it.
func (l *lab) xrConsole() (*cliConn, error) {
	name, err := l100XRContainer(l.p.node)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("script", "-qfec", "docker attach --sig-proxy=false --detach-keys ctrl-p,ctrl-q "+name, "/dev/null")
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	buf := &syncBuf{}
	cmd.Stdout, cmd.Stderr = buf, buf
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("script docker attach: %w", err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	c := &cliConn{name: "XRd console (docker attach " + name + ")", in: &l100NLWriter{w: in, nl: "\r", opened: time.Now()}, out: buf, done: done}
	c.close = func() {
		_, _ = io.WriteString(in, "\x10\x11") // the detach keys: the container keeps running
		_ = in.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
	_ = c.send("") // a console that has been idle shows nothing until something is typed
	return c, nil
}

// l100NLWriter writes what the cell types with the line ending the console takes, and keeps what was typed, with the time, so
// that a result can be tied to the line that caused it. The password is never kept.
type l100NLWriter struct {
	w      io.Writer
	nl     string
	mu     sync.Mutex
	log    []string
	opened time.Time
}

func (n *l100NLWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(n.w, strings.ReplaceAll(string(p), "\n", n.nl)); err != nil {
		return 0, err
	}
	// A credential is replaced by what it is, not by the prompt it was typed at: any registered secret in the line goes.
	text := l100MaskPool(strings.TrimRight(string(p), "\r\n"))
	n.mu.Lock()
	if n.opened.IsZero() {
		n.opened = time.Now()
	}
	n.log = append(n.log, time.Now().UTC().Format("15:04:05.000")+" "+text)
	n.mu.Unlock()
	return len(p), nil
}

// conTyped is what was typed into a console so far, with times; nil for a console that keeps no such record.
func (v *l100Env) conTyped(c *cliConn) []string {
	n, ok := c.in.(*l100NLWriter)
	if !ok {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []string{"attached " + n.opened.UTC().Format("15:04:05.000")}
	out = append(out, n.log...)
	return append(out, "detached about "+time.Now().UTC().Format("15:04:05.000"))
}

// l100XRLogLine is a message the router prints on its own, with the card and a date where a prompt has the node's name:
// `RP/0/RP0/CPU0:Dec 19 05:40:56.623 UTC: exec[66198]: %SECURITY-LOGIN-4-AUTHEN_FAILED : ...`. One can arrive at any time, after
// a prompt, between a command and its answer, or after `Username:`. A prompt ends in `#` and has the node's name after the colon.
var l100XRLogLine = regexp.MustCompile(`^RP/\d+/[A-Za-z0-9]+/CPU\d+:[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d(?:\.\d+)? [A-Za-z]{2,5}:`)

// l100StripLog is text with the router's own log lines taken out: what a command's answer or a prompt is read from.
func l100StripLog(s string) string {
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		if l100XRLogLine.MatchString(strings.TrimSpace(strings.TrimRight(ln, "\r"))) {
			continue
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// l100ConsoleKind reads where a console stands from the end of what it printed, log lines left out: "username", "password",
// "return" (Press RETURN to get started), "prompt", "config" (a configuration prompt) or "".
func (v *l100Env) l100ConsoleKind(tail string) string {
	lines := strings.Split(strings.ReplaceAll(l96Clean(l100StripLog(tail)), "\r", ""), "\n")
	last := ""
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			last = t
			break
		}
	}
	if v.fam == "nxos" {
		// NX-OS's console is a serial line: `nx1 login:`, `Password:`, then `nx1#` or `nx1(config)#`.
		switch {
		case strings.HasSuffix(last, "login:"):
			return "username"
		case strings.HasSuffix(last, "assword:"):
			return "password"
		case l100NXPrompt(v.node).MatchString(last):
			if strings.Contains(last, "(config") {
				return "config"
			}
			return "prompt"
		}
		return ""
	}
	switch {
	case strings.HasSuffix(last, "Username:"):
		return "username"
	case strings.HasSuffix(last, "Password:"):
		return "password"
	case strings.Contains(last, "Press RETURN to get started"):
		return "return"
	case l100XRPrompt(v.node).MatchString(last):
		if strings.Contains(last, "(config") {
			return "config"
		}
		return "prompt"
	}
	return ""
}

// l100ConWake is how long a console that has just been attached is given to show something before an Enter is typed.
var l100ConWake = 3 * time.Second

// l100ConQuiet is how long what the console printed must stand still before its end is believed.
var l100ConQuiet = 400 * time.Millisecond

// l100ConCmdWait is how long a command typed on the console is given. L103 gives it longer.
var l100ConCmdWait = 60 * time.Second

// l100ConUserWait is how long the console is given to ask for the password after the name. L103 gives it longer: XR may ask a
// server before it asks for the password.
var l100ConUserWait = 30 * time.Second

// conWait waits until the console stands at one of the wanted kinds (any kind when none is given) and has been still for
// l100ConQuiet; it returns the kind, and the text since from.
func (v *l100Env) conWait(c *cliConn, from int, within time.Duration, want ...string) (kind, tail string) {
	end := time.Now().Add(within)
	var last string
	var since time.Time
	for time.Now().Before(end) {
		t := c.transcript()
		tail = t[min(from, len(t)):]
		k := v.l100ConsoleKind(tail)
		ok := k != ""
		if len(want) > 0 {
			ok = false
			for _, w := range want {
				ok = ok || w == k
			}
		}
		if ok {
			if tail != last {
				last, since = tail, time.Now()
			} else if time.Since(since) >= l100ConQuiet {
				return k, tail
			}
		} else {
			last = ""
		}
		time.Sleep(20 * time.Millisecond)
	}
	return "", tail
}

// words is what the console printed since from, as the note may keep it: log lines out, redacted, masked, in one line.
func (v *l100Env) words(c *cliConn, from int) string {
	t := c.transcript()
	return strings.Join(strings.Fields(v.n.mask(l100Redact(l96Clean(l100StripLog(t[min(from, len(t)):]))))), " ")
}

// conLogin takes a fresh console attach to a login prompt, types break-glass's name and password, and says how it ended:
// "session", "refused" (a new login prompt, or the device's own refusal words) or the harness's reason ("console_unreachable",
// "console_no_prompt", "prompt_timeout"). recs are port49's records from before the password, settled.
func (v *l100Env) conLogin() (c *cliConn, outcome, said string, recs []string) {
	c, err := v.l.consoleCLI()
	if err != nil {
		return nil, "console_unreachable", v.x.say(err.Error()), nil
	}
	if _, ok := c.in.(*l100NLWriter); !ok && c.in != nil {
		// A serial console reached by telnet: keep what is typed on it as the XRd console does, credentials masked.
		c.in = &l100NLWriter{w: c.in, nl: "\n", opened: time.Now()}
	}
	v.conBefore, v.conWalked = "", false
	from := 0
	kind, _ := v.conWait(c, from, l100ConWake)
	if kind == "" {
		// An idle console shows nothing until something is typed, and the first Enter may have gone before the attach was ready.
		from = len(c.transcript())
		_ = c.send("")
		kind, _ = v.conWait(c, from, 25*time.Second)
	}
	for step := 0; kind != "username"; step++ {
		var serr error
		switch {
		case kind == "" || step >= 4:
			return c, "console_no_prompt", v.l100KnownWords(v.words(c, 0), kind), nil
		case kind == "prompt" || kind == "config":
			v.conWalked = true
			serr = c.send("end")
			if serr == nil {
				_, _ = v.conWait(c, len(c.transcript()), 10*time.Second)
				serr = c.send("exit") // left logged in: the next result would inherit its session
			}
		default: // "return" or "password": an empty line moves on
			serr = c.send("")
		}
		if serr != nil {
			return c, "console_no_prompt", "the console was closed", nil
		}
		from = len(c.transcript())
		kind, _ = v.conWait(c, from, 25*time.Second)
	}
	v.conBefore = v.words(c, 0)
	mark := v.l.mark()
	from = len(c.transcript())
	user, pass := v.conCreds()
	v.conUserWait, v.conPassWait = 0, 0
	t0 := time.Now()
	if c.send(user) != nil {
		return c, "prompt_timeout", "the console was closed", nil
	}
	k, _ := v.conWait(c, from, l100ConUserWait, "password")
	v.conUserWait = max(time.Since(t0)-l100ConQuiet, 0)
	if k != "password" {
		return c, "prompt_timeout", v.l100KnownWords(v.words(c, from), k), nil
	}
	from = len(c.transcript())
	if c.send(pass) != nil {
		return c, "prompt_timeout", "the console was closed", nil
	}
	t0 = time.Now()
	kind, tail := v.conWait(c, from, 90*time.Second, "prompt", "config", "username", "return")
	v.conPassWait = max(time.Since(t0)-l100ConQuiet, 0)
	said = v.l100KnownWords(tail, kind)
	switch {
	case kind == "prompt" || kind == "config":
		outcome = "session"
	case kind == "username" || kind == "return" || strings.Contains(l96Clean(tail), "% Authentication failed") || strings.Contains(l96Clean(tail), "is now available"):
		outcome = "refused"
	default:
		outcome = "prompt_timeout"
	}
	if v.l.daemon != nil || v.l.simStop != nil {
		time.Sleep(l98Settle)
		recs = v.l100Records(mark)
	}
	return c, outcome, said, recs
}

// conLogout ends a console session and proves it: `end` if the session is in configuration mode, then `exit`, then the login
// prompt (or "Press RETURN") seen again. The result is a step. When it cannot be proved the console may still be logged in, and
// every later console result is NOT MEASURED.
func (v *l100Env) conLogout(c *cliConn, o *l100Obs, cc *cliConn) bool {
	if v.inConfig(cc) {
		v.xrEnd(cc, o)
	}
	from := len(c.transcript())
	off := v.l.mark()
	st := l100Step{Label: "console: logout", Cmd: "exit"}
	if c.send("exit") != nil {
		st.Said = "the console was closed"
	} else if kind, _ := v.conWait(c, from, 30*time.Second, "username", "return"); kind != "" {
		st.Answered, st.Said = true, "the login prompt came back ("+kind+")"
	} else {
		st.Said = "the login prompt did not come back: " + v.l100KnownWords(v.words(c, from), "")
	}
	if o.Port49d != "stopped" {
		time.Sleep(l98Settle)
		st.Records = v.l100Records(off)
	}
	o.Steps = append(o.Steps, st)
	if !st.Answered {
		v.conUnproved = true
	}
	return st.Answered
}

// consoleStep logs break-glass in on the console, runs the commands, and logs out. what says how the login ended. With
// wantRecord (port49d running, the lists in) a result with no port49 record may be the router answering by itself, so the login
// is repeated until a record comes or l100RefusalWithin passes; the step then says which it was.
func (v *l100Env) consoleStep(o *l100Obs, label string, wantRecord bool, cmds ...string) string {
	if v.conUnproved {
		o.Steps = append(o.Steps, l100Step{Label: label + ": break-glass on the console", Said: "not tried: an earlier console session was not proved logged out"})
		return "not_measured_after_an_unproved_logout"
	}
	end := time.Now().Add(l100RefusalWithin)
	for {
		c, outcome, said, recs := v.conLogin()
		o.Steps = append(o.Steps, v.conBeforeStep(label))
		st := l100Step{Label: label + ": " + v.conWho() + " on the console", Said: outcome + ": " + said, Records: recs, Answered: outcome == "session" || outcome == "refused",
			Took: v.conUserWait + v.conPassWait}
		hasRecord := false
		for _, r := range recs {
			if v.conWantRec != "" {
				hasRecord = hasRecord || strings.Contains(r, v.conWantRec)
			} else {
				hasRecord = hasRecord || strings.HasPrefix(r, "redeem")
			}
		}
		if !wantRecord || o.Port49d == "stopped" || hasRecord || time.Now().After(end) {
			if wantRecord && o.Port49d != "stopped" && !hasRecord && st.Answered {
				st.Said += " [no record from port49 within " + l100RefusalWithin.String() + ": the router may have answered by itself]"
				outcome += "_without_record"
			}
			o.Steps = append(o.Steps, st)
			if c == nil {
				return outcome
			}
			if strings.HasPrefix(outcome, "session") {
				cc := *c
				if v.fam == "nxos" {
					// A serial console pages its output: without this `show version` stops at --More--.
					v.say(&cc, o, label+": on the console", "terminal length 0", 60*time.Second)
				}
				for _, cmd := range cmds {
					v.say(&cc, o, label+": on the console", cmd, l100ConCmdWait)
				}
				v.conLogout(c, o, &cc)
			}
			o.Steps = append(o.Steps, v.conTypedStep(label, c))
			c.Close()
			return outcome
		}
		o.Steps = append(o.Steps, st)
		if c != nil {
			if strings.HasPrefix(outcome, "session") {
				cc := *c
				v.conLogout(c, o, &cc)
			}
			o.Steps = append(o.Steps, v.conTypedStep(label, c))
			c.Close()
		}
		time.Sleep(l100ProbeEvery)
	}
}

// finishConsole is the note of the console test alone: its cells, and what it does not cover.
func (v *l100Env) finishConsole() {
	v.noteCells()
	defer v.checkNoSecrets()
	v.n.fact("This note is the XRd console part of L100 (TestL100Console), run alone. The console is reached with `docker attach` (detach keys, no signal proxying), never with `docker exec` into the CLI, which would skip the login. A hardware router's console, the SSH cells, TLS and a second port49d are not covered.")
}

// conRecover is the console after a logout that could not be proved: with port49d stopped, the console is taken to its login
// prompt again (conLogin ends a session left logged in) and logged out with proof. Only then do later console results count.
func (v *l100Env) conRecover(o *l100Obs) {
	v.conUnproved = false
	c, outcome, said, _ := v.conLogin()
	st := l100Step{Label: "console: walked out after an unproved logout", Said: outcome + ": " + said, Answered: outcome == "session" || outcome == "refused"}
	o.Steps = append(o.Steps, st)
	if c == nil {
		v.conUnproved = true
		return
	}
	if outcome == "session" {
		cc := *c
		v.conLogout(c, o, &cc)
	} else if outcome != "refused" {
		v.conUnproved = true
	}
	c.Close()
}

// conBeforeStep is what the console showed before the login, and whether a session left logged in had to be walked out first.
func (v *l100Env) conBeforeStep(label string) l100Step {
	said := "the console showed: " + v.conBefore
	if v.conWalked {
		said = "a session was found logged in and was ended (`end`, `exit`) before the login; " + said
	}
	return l100Step{Label: label + ": console before the login", Said: said, Answered: true}
}

// conTypedStep is every line typed into this console attach, with the time, as the way to tie a router's record of a command to
// the line that caused it.
func (v *l100Env) conTypedStep(label string, c *cliConn) l100Step {
	t := v.conTyped(c)
	if t == nil {
		return l100Step{Label: label + ": typed on the console", Said: "not kept", Answered: true}
	}
	return l100Step{Label: label + ": typed on the console", Said: v.n.mask(strings.Join(t, " | ")), Answered: true}
}

// conCreds is who logs in on the console: break-glass, or the login a cell set for a port49 user.
func (v *l100Env) conCreds() (user, pass string) {
	if v.conUser != "" {
		return v.conUser, v.conPass
	}
	return breakglassUser, breakglassPassword
}

// conWho is who the console login is: break-glass, or the port49 user whose token the cell types.
func (v *l100Env) conWho() string {
	if v.conUser != "" {
		return "a port49 user"
	}
	return "break-glass"
}
