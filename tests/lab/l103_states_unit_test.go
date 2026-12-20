//go:build lab

package lab

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// l103Device plays a device over SSH for L103's two states: a login and every command wait `wait`, break-glass is refused when
// refuseBreakglass is set (with a port49 record of it), and a port49 user's login and commands are recorded as port49 records
// them. redraw makes it draw the prompt again before a command's answer, as a pty may.
type l103Device struct {
	host             string
	junos            bool
	wait             time.Duration
	refuseBreakglass bool
	record           bool // port49 answers: it records a port49 user's login and commands
	redraw           bool
	log              string
	mu               sync.Mutex
	typed            []string
}

func (d *l103Device) rec(event, verdict, reason, user string) {
	b, _ := json.Marshal(map[string]any{"ts": time.Now().UTC().Format(time.RFC3339Nano), "event": event, "verdict": verdict, "reason": reason,
		"device": map[string]any{"name": d.host}, "session": map[string]any{"username": user}})
	f, err := os.OpenFile(d.log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

func (d *l103Device) open(user, pw string) (*cliConn, error) {
	time.Sleep(d.wait)
	if user == breakglassUser {
		if d.refuseBreakglass {
			d.rec("redeem", "deny", "token_not_found", user)
			return nil, errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")
		}
	} else if d.record {
		d.rec("redeem", "allow", "ok", user)
	}
	out := &syncBuf{}
	pr, pw2 := io.Pipe()
	prompt, mode := d.host+"#", ""
	if d.junos {
		prompt = user + "@" + d.host + "> "
	}
	say := func(s string) { _, _ = out.Write([]byte(s)) }
	say("\r\n" + prompt)
	go func() {
		br := bufio.NewReader(pr)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.TrimSpace(line)
			d.mu.Lock()
			d.typed = append(d.typed, cmd)
			d.mu.Unlock()
			say(cmd + "\r\n")
			if d.redraw {
				say(prompt)
			}
			time.Sleep(d.wait)
			if user != breakglassUser && d.record {
				d.rec("authorize_command", "permit", "permit_dominates", user)
			}
			switch {
			case cmd == "show version":
				say("\r\nSoftware version 1.2.3\r\n")
			case cmd == "configure terminal" || (cmd == "configure" && !d.junos):
				mode = "(config)"
			case cmd == "configure":
				say("Entering configuration mode\r\n\r\n[edit]\r\n")
				mode = "cfg"
			case cmd == "end" || cmd == "exit configuration-mode":
				mode = ""
			}
			switch {
			case mode == "cfg":
				say(user + "@" + d.host + "# ")
			case d.junos:
				say(prompt)
			default:
				say(d.host + mode + "#")
			}
		}
	}()
	return &cliConn{name: "the fake device", in: pw2, out: out, close: func() { _ = pw2.Close() }}, nil
}

// l103StateEnv is one state of L103 on a fake device of the row sel names.
func l103StateEnv(t *testing.T, sel, state string) (*l103Run, *l103Device) {
	t.Helper()
	rows, _, err := selectPlatforms(sel)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	p := rows[0]
	l103NoDocker(t)
	oldDial, oldWait, oldSettle, oldPrompt := l103Dial, l103Wait, l103Settle, l103PromptSettle
	l103Dial = func(string) error { return l103TimedOut }
	l103Wait, l103Settle, l103PromptSettle = 5*time.Second, 10*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { l103Dial, l103Wait, l103Settle, l103PromptSettle = oldDial, oldWait, oldSettle, oldPrompt })
	l := &lab{p: p}
	d := &l103Device{host: l.hostName(), junos: l88Junos(p), wait: 300 * time.Millisecond, log: filepath.Join(t.TempDir(), "decisions.jsonl")}
	l.simSSH, l.logPath = d.open, d.log
	l.capAbs = l103Pcap(t, []l103Packet{{p.addr, l103Silent[0], tcpSYN}})
	n := 0
	x := &l103Run{e: &l88Env{t: t, l: l, n: newL88Note(p, "tcp")}, state: state, flush: func() {},
		login: func() (string, string) {
			n++
			return "alice0" + string(rune('0'+n)), "token-of-the-test-" + string(rune('0'+n))
		}}
	x.e.n.id = "L103"
	return x, d
}

func l103Cell(t *testing.T, x *l103Run, id string) l88Cell {
	t.Helper()
	for _, c := range x.e.n.cells {
		if c.id == id {
			return c
		}
	}
	t.Fatalf("no cell %s in %+v", id, x.e.n.cells)
	return l88Cell{}
}

// Both servers silent: break-glass logs in twice, each step is timed, and the second session enters configuration mode and
// leaves it, in each platform's own words.
func TestL103BothSilentTimesBreakGlassOnEveryPlatform(t *testing.T) {
	for sel, enter := range map[string]string{"xrd261": "configure", "iosxe": "configure terminal", "eos": "configure terminal", "nxos": "configure terminal", "vsrx": "configure"} {
		t.Run(sel, func(t *testing.T) {
			x, d := l103StateEnv(t, sel, l103Both)
			if problems := x.run(); len(problems) != 0 {
				t.Fatalf("the run has problems: %v", problems)
			}
			if len(x.sess) != 2 {
				t.Fatalf("%d sessions, want 2", len(x.sess))
			}
			for i, s := range x.sess {
				if s.NoSession != "" || s.Login < d.wait || s.User != breakglassUser {
					t.Errorf("session %d: %+v", i, s)
				}
				ran := 0
				for _, st := range s.Steps {
					if st.Took < d.wait || !st.Answered {
						t.Errorf("session %d, `%s`: answered %v after %s, want at least %s", i, st.Cmd, st.Answered, st.Took, d.wait)
					}
					if st.Cmd == "show version" && st.Result == "ran" {
						ran++
					}
				}
				if ran != 3 {
					t.Errorf("session %d ran `show version` %d times, want 3: %+v", i, ran, s.Steps)
				}
			}
			if len(x.sess[0].Steps) != 4 || len(x.sess[1].Steps) != 6 || x.sess[1].Steps[4].Cmd != enter || x.sess[1].Steps[4].Result != "entered" {
				t.Errorf("configuration mode was not entered once, in the second session: %+v", x.sess[1].Steps)
			}
			for _, id := range []string{"N1", "N2"} {
				if c := l103Cell(t, x, id); c.verdict != "OBSERVED" || !strings.Contains(c.observation, "three `show version`: ran ") ||
					!strings.Contains(c.observation, "SYNs to a silent address in the capture meanwhile: 0") {
					t.Errorf("cell %s: %+v", id, c)
				}
			}
			out, err := x.e.n.render()
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"L103, state `both`", "no packet came from 172.100.100.253 or 172.100.100.254", "1 of them SYNs", "sent 0 packets to port49d's own address"} {
				if !strings.Contains(out, want) {
					t.Errorf("the note lacks %q:\n%s", want, out)
				}
			}
		})
	}
}

// The first server silent and port49d second: two port49 users, each recorded by port49, then break-glass, refused with a record.
func TestL103FirstSilentRunsPort49UsersThenBreakGlass(t *testing.T) {
	x, d := l103StateEnv(t, "nxos", l103First)
	d.record, d.refuseBreakglass = true, true
	if problems := x.run(); len(problems) != 0 {
		t.Fatalf("the run has problems: %v", problems)
	}
	if len(x.sess) != 3 || x.sess[0].User == x.sess[1].User || x.sess[2].User != breakglassUser {
		t.Fatalf("the sessions are not two port49 users and break-glass: %+v", x.sess)
	}
	for _, id := range []string{"H1", "H2"} {
		c := l103Cell(t, x, id)
		if c.verdict != "OBSERVED" || !strings.Contains(c.observation, "redeem allow ok") || !strings.Contains(c.observation, "authorize_command permit permit_dominates") {
			t.Errorf("cell %s: %+v", id, c)
		}
	}
	if c := l103Cell(t, x, "H3"); c.verdict != "PASS" || !strings.Contains(c.observation, "break-glass was refused, and port49 recorded the refusal") {
		t.Errorf("cell H3: %+v", c)
	}
	out, err := x.e.n.render()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "token-of-the-test") || !strings.Contains(out, "L103, state `first`") || strings.Contains(out, "172.100.100.254") {
		t.Errorf("the note holds a token, or is not the first state's:\n%s", out)
	}
	for _, typed := range d.typed {
		if strings.HasPrefix(typed, "configure") {
			t.Errorf("a port49 user's session typed %q", typed)
		}
	}
}

// Break-glass that gets in while a healthy port49d is in the list is a FAIL, and the run is told.
func TestL103BreakGlassGettingInBesideAHealthyServerIsAFail(t *testing.T) {
	x, d := l103StateEnv(t, "eos", l103First)
	d.record = true
	problems := x.run()
	if len(problems) != 1 || !strings.HasPrefix(problems[0], "FAIL: break-glass logged in") {
		t.Fatalf("problems: %v", problems)
	}
	if c := l103Cell(t, x, "H3"); c.verdict != "FAIL" {
		t.Errorf("cell H3: %+v", c)
	}
}

// A packet from a silent address, a session port49 recorded with both servers silent, a packet to port49d with both silent, or
// an address that answers the lab host: nothing counts.
func TestL103WhatUnmeasuresAState(t *testing.T) {
	t.Run("a packet from a silent address", func(t *testing.T) {
		x, _ := l103StateEnv(t, "iosxe", l103Both)
		x.e.l.capAbs = l103Pcap(t, []l103Packet{{l103Silent[1], x.e.l.p.addr, tcpSYN | tcpACK}})
		problems := x.run()
		if len(problems) != 1 || !strings.HasPrefix(problems[0], "INVALID: 1 packet(s) in the capture came from") {
			t.Fatalf("problems: %v", problems)
		}
		for _, id := range []string{"N1", "N2"} {
			if c := l103Cell(t, x, id); c.verdict != "NOT MEASURED" || !strings.Contains(c.observation, "a silent address answered") {
				t.Errorf("cell %s: %+v", id, c)
			}
		}
	})
	t.Run("no SYN of the device's to a silent address", func(t *testing.T) {
		x, _ := l103StateEnv(t, "eos", l103First)
		x.e.l.capAbs = l103Pcap(t, []l103Packet{{x.e.l.p.addr, l103Healthy, tcpSYN}})
		problems := x.run()
		if len(problems) == 0 || !strings.HasPrefix(problems[0], "INVALID: no SYN of the device's") || l103Cell(t, x, "H1").verdict != "NOT MEASURED" {
			t.Fatalf("problems: %v, H1 %+v", problems, l103Cell(t, x, "H1"))
		}
	})
	t.Run("port49 recorded a session", func(t *testing.T) {
		x, d := l103StateEnv(t, "iosxe", l103Both)
		d.refuseBreakglass = true // the fake records the refusal, as a port49d that was asked would
		problems := x.run()
		if len(problems) != 2 || l103Cell(t, x, "N1").verdict != "NOT MEASURED" {
			t.Fatalf("problems: %v, N1 %+v", problems, l103Cell(t, x, "N1"))
		}
	})
	t.Run("the device still asked port49d", func(t *testing.T) {
		x, _ := l103StateEnv(t, "xrd261", l103Both)
		x.e.l.capAbs = filepath.Join(t.TempDir(), "later.pcap")
		x.flush = func() { // the packet is stamped while the sessions ran
			raw := l103PcapAt(t, time.Now().Add(-time.Second), []l103Packet{{x.e.l.p.addr, l103Healthy, tcpSYN}, {x.e.l.p.addr, l103Silent[0], tcpSYN}})
			if err := os.Rename(raw, x.e.l.capAbs); err != nil {
				t.Fatal(err)
			}
		}
		problems := x.run()
		if len(problems) != 1 || !strings.Contains(problems[0], "still sent packets to port49d") || l103Cell(t, x, "N2").verdict != "NOT MEASURED" {
			t.Fatalf("problems: %v, N2 %+v", problems, l103Cell(t, x, "N2"))
		}
	})
	t.Run("a silent address answers the lab host", func(t *testing.T) {
		x, d := l103StateEnv(t, "vsrx", l103First)
		l103Dial = func(string) error { return syscall.ECONNREFUSED }
		problems := x.run()
		if len(problems) != 1 || !strings.HasPrefix(problems[0], "INVALID:") || len(x.sess) != 0 || len(d.typed) != 0 {
			t.Fatalf("problems: %v, sessions %d", problems, len(x.sess))
		}
	})
}

// A pty that draws the prompt again before the answer: the command's time runs until its answer, not until that prompt.
func TestL103ACommandIsTimedUntilItsAnswer(t *testing.T) {
	x, d := l103StateEnv(t, "iosxe", l103Both)
	d.redraw = true
	x.session("break-glass", breakglassUser, breakglassPassword, false)
	if len(x.sess) != 1 || len(x.sess[0].Steps) != 4 {
		t.Fatalf("%+v", x.sess)
	}
	for _, st := range x.sess[0].Steps[1:] {
		if st.Result != "ran" || st.Took < d.wait {
			t.Errorf("`%s`: %s after %s, want ran after at least %s", st.Cmd, st.Result, st.Took, d.wait)
		}
	}
}

// Each platform's own lines: what takes the lab's own server off, the servers of each state, and the note's name.
func TestL103PerPlatformParts(t *testing.T) {
	for _, sel := range []string{"xrd261", "iosxe", "eos", "nxos", "vsrx", "vjunos"} {
		rows, _, err := selectPlatforms(sel)
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %v %v", sel, rows, err)
		}
		p := rows[0]
		if !l103Runs[p.name] || len(l103Clear(p)) == 0 || l88Opener(p) == nil || l88Refs[p.name] == "" {
			t.Errorf("%s (%s) lacks a part: runs %v, clear %v", sel, p.name, l103Runs[p.name], l103Clear(p))
		}
		if !strings.Contains(strings.Join(l103Clear(p), "\n"), l103Healthy) && p.name != "cisco_iosxe" {
			t.Errorf("%s: the clear lines do not name port49d's address: %v", sel, l103Clear(p))
		}
		for _, state := range []string{l103Both, l103First} {
			if err := l88ApplyWith(p, "tcp", l103ServersOf(state), func(lines []string) error {
				file := strings.Join(lines, "\n")
				if !strings.Contains(file, l103Silent[0]) || strings.Contains(file, l103Healthy) != (state == l103First) {
					t.Errorf("%s, %s: the rendered file names the wrong servers", sel, state)
				}
				if strings.Contains(file, "deadtime") || strings.Count(file, "timeout") != strings.Count(l103Shipped(t, p), "timeout") {
					t.Errorf("%s, %s: the rendered file sets a timeout or a dead time the shipped file does not", sel, state)
				}
				return nil
			}); err != nil {
				t.Errorf("%s, %s: %v", sel, state, err)
			}
		}
	}
	rows, _, _ := selectPlatforms("iosxe")
	if got := l103NoteName(rows[0], l103First); got != "L103-first-silent-cisco_iosxe.md" {
		t.Errorf("note name %q", got)
	}
	if got := l103ServersOf(l103First); got[0] != l103Silent[0] || got[1] != "172.100.100.1" || len(l103SilentOf(l103First)) != 1 || len(l103SilentOf(l103Both)) != 2 {
		t.Errorf("servers of the first state: %v", got)
	}
}

// l103Shipped is the shipped file of p without its comment lines.
func l103Shipped(t *testing.T, p platform) string {
	t.Helper()
	real, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	ext := ".cfg"
	if l88Junos(p) {
		ext = ".set"
	}
	raw, err := os.ReadFile(filepath.Join(real, "deploy", "device-aaa", l88Refs[p.name]+ext))
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, ln := range strings.Split(string(raw), "\n") {
		if t := strings.TrimSpace(ln); t != "" && !strings.HasPrefix(t, "!") && !strings.HasPrefix(t, "#") {
			keep = append(keep, ln)
		}
	}
	return strings.Join(keep, "\n")
}
