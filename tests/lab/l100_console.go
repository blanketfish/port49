//go:build lab

package lab

import (
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// XRd's console. XRd has no serial port: the container's own terminal is the console, and `docker attach` is the documented way to
// reach it. The harness attaches with a detach key and without signal proxying, so that closing the attach (Ctrl-] and then the
// pipe) leaves the container running. It never uses `docker exec` into the CLI: that would bypass the login, which is the thing
// L100's console cell measures.
//
// `docker attach` wants a terminal on its own side; `script` gives it one. Nothing the harness types is echoed into the note
// unredacted: the transcript goes through the same redaction as every other session.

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

// xrConsole attaches to XRd's console. The session is a cliConn that types into the attach and reads from it.
func (l *lab) xrConsole() (*cliConn, error) {
	name, err := l100XRContainer(l.p.node)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("script", "-qfec", "docker attach --detach-keys=ctrl-] --sig-proxy=false "+name, "/dev/null")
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
	c := &cliConn{name: "XRd console (docker attach " + name + ")", in: in, out: buf, done: done}
	c.close = func() {
		_, _ = io.WriteString(in, "\x1d") // the detach key: the container keeps running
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

// l100NLWriter writes what the cell types with the line ending the console took.
type l100NLWriter struct {
	w  io.Writer
	nl string
}

func (n l100NLWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(n.w, strings.ReplaceAll(string(p), "\n", n.nl)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// consoleStep logs break-glass in on the console, runs the commands, and logs out. what says how the login ended:
// "session", "refused" (the device's own words and a new login prompt), or the harness's own reason ("console_unreachable",
// "prompt_timeout").
func (v *l100Env) consoleStep(o *l100Obs, label string, cmds ...string) string {
	con, arrival, session, missing := v.x.consoleLogin(breakglassUser, breakglassPassword, nil)
	what := "session"
	switch {
	case missing != "":
		what = missing
	case !session:
		what = "refused"
	}
	o.Steps = append(o.Steps, l100Step{Label: label + ": break-glass on the console", Said: what + map[bool]string{true: " (arrived at " + arrival + ")"}[session], Answered: missing == ""})
	if what != "session" {
		return what
	}
	cc := *con.cliConn // the console's own line ending, whichever one worked
	cc.in = l100NLWriter{w: con.in, nl: con.nl}
	for _, cmd := range cmds {
		v.say(&cc, o, label+": on the console", cmd, 60*time.Second)
	}
	v.x.logout(con)
	return what
}

// cellConsole is S: break-glass on the console of a router that is in the inventory, port49d running, before and after the
// shipped file is committed, and after it with port49d stopped. The router starts with no AAA. It runs alone (TestL100Console).
func (v *l100Env) cellConsole() {
	c, o := v.begin("S", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	before := v.consoleStep(o, "before the commit", "show clock")
	o.Facts = append(o.Facts, "before the commit, break-glass on the console: "+before)
	if before != "session" {
		o.Missing = "console_not_reached: " + before + " (a console that cannot be logged in to with no AAA says nothing about the lists)"
		v.finishCell(c, o)
		return
	}
	if !v.commitFile(c, o, v.lines) {
		v.finishCell(c, o)
		return
	}
	v.xrEnd(c, o)
	after := v.consoleStep(o, "after the commit, port49d running", "show clock", "configure")
	o.Facts = append(o.Facts, "after the commit, port49d running, router in the inventory, break-glass on the console: "+after)
	if err := v.l.stopDaemon(); err != nil {
		o.Facts = append(o.Facts, "port49d could not be stopped: "+v.x.say(err.Error()))
	} else {
		o.Port49d = "stopped"
		down := v.consoleStep(o, "after the commit, port49d stopped", "show clock")
		o.Facts = append(o.Facts, "after the commit, port49d stopped, break-glass on the console: "+down)
	}
	v.finishCell(c, o)
}

// finishConsole is the note of the console test alone: its cells, and what it does not cover.
func (v *l100Env) finishConsole() {
	v.noteCells()
	v.n.fact("This note is the XRd console cell of L100 (TestL100Console), run alone. The console is reached with `docker attach` (a detach key, no signal proxying), never with `docker exec` into the CLI, which would skip the login. A hardware router's console, the SSH cells, TLS and a second port49d are not covered.")
}
