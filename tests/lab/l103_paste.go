//go:build lab

package lab

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/blanketfish/port49/tests/lab/labpcap"
)

// L103's first paste on IOS XR (TestL103Paste): break-glass when no port49d machine answers at all (a power cut, a dead link), as
// against a port49d that is stopped and refuses the connection at once. The shipped file is pasted onto a router with no AAA, on
// L100's harness, with two addresses of the lab subnet that nothing has as its servers. Nothing is blocked and nothing is dropped
// by the lab: there is nobody to answer. The cell is observed, not graded: it records how long a login and each command took.
// The two states on every platform are TestL103 (l103_states.go); this file also holds what both share: the addresses, the
// lab host's check of them, and the count of the capture.

// l103Silent are the two server addresses: in the lab subnet, given to no node of any topology and to nothing on the lab host.
// The cell checks that before it pastes and after it is done, and the capture is counted for a packet from either.
var l103Silent = []string{"172.100.100.253", "172.100.100.254"}

// l103Harmless is the line the cell commits after the file, with a word of its own for SSH and for the console.
const l103Harmless = "interface Loopback149 description l103"

// l103Wait is how long a login or a command is given: XR asks each server in turn before it answers by itself.
var l103Wait = 180 * time.Second

// l103OwnWords is how much of the router's own account of its servers the note keeps.
const l103OwnWords = 1500

// l103DialWait is how long the lab host waits for an answer from a server address.
const l103DialWait = 4 * time.Second

// l103Dial opens a TCP connection from the lab host to addr, port 49, and closes it. A test of the harness plays it.
var l103Dial = func(addr string) error {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(addr, "49"), l103DialWait)
	if err == nil {
		c.Close()
	}
	return err
}

// l103Unanswered says how a connection from the lab host to addr ended when nothing answered it. An accepted or a refused
// connection is an error: something has the address. So is an ending this function does not know.
func l103Unanswered(addr string) (how string, err error) {
	derr := l103Dial(addr)
	var ne net.Error
	switch {
	case derr == nil:
		return "", fmt.Errorf("%s accepted a connection on port 49", addr)
	case errors.Is(derr, syscall.ECONNREFUSED):
		return "", fmt.Errorf("%s refused a connection on port 49, so a machine has the address", addr)
	case errors.Is(derr, syscall.EHOSTUNREACH):
		return "no route to host (nothing answered the ARP request)", nil
	case errors.Is(derr, os.ErrDeadlineExceeded) || (errors.As(derr, &ne) && ne.Timeout()):
		return "no answer within " + l103DialWait.String(), nil
	}
	return "", fmt.Errorf("a connection to %s port 49 ended in a way the test does not know: %v", addr, derr)
}

// l103Counts is what a capture holds for the server addresses, read from the IP and TCP headers only.
type l103Counts struct {
	Total     int // every packet of the capture
	From      int // packets whose source is a server address: an answer
	RouterTo  int // packets from the router to a server address
	RouterSYN int // and how many of them open a connection
	OtherTo   int // packets to a server address from anything else (the lab host's own check)
}

// l103Count counts the capture at path, or with from and to set, its packets taken between them. No payload is read.
func l103Count(path, router string, servers []string, from, to time.Time) (l103Counts, error) {
	var n l103Counts
	raw, err := os.ReadFile(path)
	if err != nil {
		return n, err
	}
	f, err := labpcap.Parse(raw)
	if err != nil {
		return n, err
	}
	is := func(ip net.IP) bool {
		for _, s := range servers {
			if ip.Equal(net.ParseIP(s)) {
				return true
			}
		}
		return false
	}
	for i, r := range f.Records {
		if at := f.TimeOf(i); !from.IsZero() && (at.Before(from) || at.After(to)) {
			continue
		}
		n.Total++
		b := f.Bytes(r)
		src, dst, ok := labpcap.IPv4Of(f.Link, b)
		if !ok {
			continue
		}
		if is(src) {
			n.From++
		}
		if !is(dst) {
			continue
		}
		if !src.Equal(net.ParseIP(router)) {
			n.OtherTo++
			continue
		}
		n.RouterTo++
		if fl, ok := labpcap.FlowOf(f.Link, b); ok && fl.SYN() {
			n.RouterSYN++
		}
	}
	return n, nil
}

// l103Secs is a time as the note shows it.
func l103Secs(d time.Duration) string { return fmt.Sprintf("%.1fs", d.Seconds()) }

// l103Took is the time of each of the cell's steps with this label, in order; a step with no answer says so.
func l103Took(o *l100Obs, label string) string {
	var out []string
	for _, s := range o.Steps {
		if s.Label != label {
			continue
		}
		if !s.Answered {
			out = append(out, "no answer")
			continue
		}
		out = append(out, l103Secs(s.Took))
	}
	if len(out) == 0 {
		return "not tried"
	}
	return strings.Join(out, ", ")
}

// silentCheck asks each server address from the lab host and says how it ended. It is false when something answered.
func (v *l100Env) silentCheck(o *l100Obs, when string) bool {
	for _, a := range l103Silent {
		how, err := l103Unanswered(a)
		if err != nil {
			o.Facts = append(o.Facts, fmt.Sprintf("%s a connection from the lab host to %s port 49 was answered: %v", when, a, err))
			if o.Missing == "" {
				o.Missing = fmt.Sprintf("server_address_in_use: %s (%v)", a, err)
			}
			return false
		}
		o.Facts = append(o.Facts, fmt.Sprintf("%s a connection from the lab host to %s port 49: %s", when, a, how))
	}
	return true
}

// cellSilent is the one cell of L103. The router starts with no AAA and break-glass pastes the shipped file, whose two servers
// are the silent addresses, and commits it. Then: the pasting session, a new break-glass login over SSH with three
// `show version`, a `configure` and a `commit` of a harmless line, and the same on the console. Every step keeps its time.
func (v *l100Env) cellSilent() {
	c, o := v.begin("N", true, true)
	o.Timed = true
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.silentCheck(o, "before the paste") {
		v.finishCell(c, o)
		return
	}
	v.say(c, o, "before the paste, no AAA", l100Probe, l103Wait)
	if !v.commitFile(c, o, v.lines) {
		v.finishCell(c, o)
		return
	}
	commit := o.lastStep()
	o.Facts = append(o.Facts, fmt.Sprintf("the commit of the file was %s, after %s", v.stepVerdict(commit), l103Secs(commit.Took)))
	if v.failIf(c, o, v.stepVerdict(commit) == "accepted", "commit_not_accepted: nothing was applied to ask about") {
		return
	}

	// The pasting session: opened before the lists were in.
	v.say(c, o, "the pasting session after the commit, in configuration mode", "do "+l100Probe, l103Wait)
	left := v.xrEnd(c, o)
	v.say(c, o, "the pasting session after the commit", l100Probe, l103Wait)
	o.Facts = append(o.Facts, fmt.Sprintf("the pasting session after the commit: `do %s` in configuration mode took %s, `end` %s (left configuration mode: %v), `%s` %s; the config read back: %s",
		l100Probe, l103Took(o, "the pasting session after the commit, in configuration mode"), l103Took(o, "end"), left,
		l100Probe, l103Took(o, "the pasting session after the commit"), v.readConfig(c, o, "read back")))

	v.silentSSH(o)

	got := v.consoleStep(o, "console", false, l100Probe, l100Probe, l100Probe, "configure", l103Harmless+" console", "commit")
	o.Facts = append(o.Facts, fmt.Sprintf("on the console break-glass: %s; the password prompt came %s after the name, and the answer %s after the password; then three `%s`, `configure`, a harmless line and `commit` took %s",
		got, l103Secs(v.conUserWait), l103Secs(v.conPassWait), l100Probe, l103Took(o, "console: on the console")))

	if recs := v.recs(o.off); len(recs) == 0 {
		o.Facts = append(o.Facts, "port49 recorded nothing from the router in this cell: port49d ran on the lab host, and the file does not name it")
	} else {
		o.Facts = append(o.Facts, fmt.Sprintf("UNEXPLAINED: port49 recorded %d record(s) from the router in this cell, though the file does not name port49d's address", len(recs)))
	}
	v.silentCheck(o, "after the cell")
	v.finishCell(c, o)
}

// silentSSH is a new break-glass login over SSH, timed from the dial to the prompt, and what it then types.
func (v *l100Env) silentSSH(o *l100Obs) {
	st := l100Step{Label: "SSH: break-glass login"}
	t0 := time.Now()
	c, err := v.l.sshCLI(breakglassUser, breakglassPassword)
	if err == nil {
		c.prompt = v.node + "#"
		if _, err = c.expect(l103Wait, c.prompt); err != nil {
			c.Close()
			err = fmt.Errorf("no prompt within %s", l103Wait)
		}
	}
	st.Took = time.Since(t0)
	if err != nil {
		st.Said = "no session: " + l100MaskPool(v.n.mask(v.x.say(err.Error())))
		o.Steps = append(o.Steps, st)
		o.Facts = append(o.Facts, fmt.Sprintf("over SSH break-glass got no session (%s after %s)", st.Said, l103Secs(st.Took)))
		return
	}
	defer c.Close()
	st.Said, st.Answered = "session", true
	o.Steps = append(o.Steps, st)
	v.say(c, o, "SSH: terminal length 0", "terminal length 0", l103Wait)
	for i := 0; i < 3; i++ {
		v.say(c, o, "SSH: show version", l100Probe, l103Wait)
	}
	if cfg := v.say(c, o, "SSH: configure", "configure", l103Wait); strings.Contains(cfg.Prompt, "(config") {
		v.say(c, o, "SSH: a harmless line", l103Harmless+" ssh", l103Wait)
		v.say(c, o, "SSH: commit", "commit", l100CommitWait)
		v.xrEnd(c, o)
	}
	// What the router itself says of its servers, and of the first one's address: asked last, so that it changes no time above.
	for _, cmd := range []string{"show tacacs", "show arp " + l103Silent[0]} {
		s := v.say(c, o, "SSH: "+cmd, cmd, l103Wait)
		words := strings.Join(strings.Fields(s.Said), " ")
		if len(words) > l103OwnWords {
			words = words[:l103OwnWords] + "..."
		}
		o.Facts = append(o.Facts, fmt.Sprintf("the router's own `%s` after all of that: %s", cmd, words))
	}
	o.Facts = append(o.Facts, fmt.Sprintf("over SSH break-glass logged in after %s (from the dial to the prompt, read every 250 ms); `terminal length 0` took %s; three `%s`: %s; `configure`: %s; `commit` of a harmless line: %s",
		l103Secs(st.Took), l103Took(o, "SSH: terminal length 0"), l100Probe, l103Took(o, "SSH: show version"), l103Took(o, "SSH: configure"), l103Took(o, "SSH: commit")))
}

// silentProof is the proof that nothing answered: the run's capture, flushed, holds no packet whose source is a server
// address. It is counted by header only. A packet from one, or a capture that cannot be read, makes the cell NOT MEASURED and
// is returned as an error.
func (v *l100Env) silentProof() error {
	if v.flushCap != nil {
		v.flushCap()
	} else {
		v.l.flushCapture(v.t)
	}
	both := strings.Join(l103Silent, " or ")
	n, err := l103Count(v.l.capAbs, v.addr, l103Silent, time.Time{}, time.Time{})
	unmeasure := func(why string) {
		for i := range v.cells {
			if v.cells[i].Missing == "" {
				v.cells[i].Missing = why
			}
		}
	}
	if err != nil {
		unmeasure("capture_not_read: with no capture nothing shows that no server answered")
		v.n.fact("The capture could not be read (" + v.x.say(err.Error()) + "), so nothing shows that no server answered: the cell is NOT MEASURED.")
		return fmt.Errorf("the capture could not be read: %v", err)
	}
	what := fmt.Sprintf("The capture is `tcp port 49` on every interface of the lab host, %d packets. Counted by IP and TCP header only, no payload read: ", n.Total)
	sent := fmt.Sprintf("the router sent %d packets to them, %d of them SYNs (a packet seen on two interfaces counts twice)", n.RouterTo, n.RouterSYN)
	if n.OtherTo > 0 {
		sent += fmt.Sprintf("; %d more came from the lab host's own check of the addresses", n.OtherTo)
	}
	if n.From > 0 {
		unmeasure(fmt.Sprintf("a_server_address_answered: %d packet(s) in the capture came from %s", n.From, both))
		v.n.fact(fmt.Sprintf("%s%d packet(s) came from %s, so something answered there; %s. The cell is NOT MEASURED.", what, n.From, both, sent))
		return fmt.Errorf("%d packet(s) in the capture came from %s: something answered", n.From, both)
	}
	v.n.fact(fmt.Sprintf("%sno packet came from %s; %s.", what, both, sent))
	if n.RouterSYN == 0 {
		v.n.fact("No SYN of the router's is in the capture. The server addresses are in the router's own subnet, so it asks for each by ARP first, and with no answer to that it has nothing to send a SYN to. What was measured is a port49d machine that is gone from the router's own subnet. A machine behind another router, or behind a firewall that drops the packets, is not measured here: there the SYN leaves and gets no answer.")
	}
	return nil
}

// finishSilent is the note of L103: its one cell and what it does and does not cover.
func (v *l100Env) finishSilent() {
	v.noteCells()
	defer v.checkNoSecrets()
	v.n.factFirst("This note is L103's first paste on IOS XR (TestL103Paste): break-glass when no port49d machine answers. The shipped file (deploy/device-aaa/cisco_iosxr.cfg, plain TCP) was pasted onto a router with no AAA, with " + strings.Join(l103Silent, " and ") + " as its two servers: addresses of the lab subnet that nothing has. Nothing was blocked or dropped by the lab. The cell is observed, not graded.")
	v.n.fact("Every time is from the line typed to the prompt that followed it, read every 100 ms; the SSH login is from the dial to the prompt, read every 250 ms; the console's two waits are each less the " + l100ConQuiet.String() + " the test waits for the console to stand still.")
	v.n.fact("The file has no `timeout` line, so the wait for each server is XR's default; `show tacacs` in the cell's evidence is the router's own account of its servers.")
	v.n.fact("Measured on XRd 26.1.1 only (`docker attach` to the container's terminal for the console, never `docker exec`). Not covered: a hardware router and its serial console, TLS, one silent server with the other answering, a server that stops answering while a session is open, and a port49 user (there is no port49d to ask). The two states on a router that already has the file, with the first server silent and the second healthy, are in the other L103 notes.")
}
