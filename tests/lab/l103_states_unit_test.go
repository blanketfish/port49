//go:build lab

package lab

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
	silentRefusal    bool // a refused break-glass login leaves no port49 record: the device refused by itself
	redraw           bool
	twoPart          bool // `show version` answers in two parts, a moment apart
	fastCmds         bool // a command is answered at once, whatever the login waited
	deadTries        int  // the first logins of a port49 user are refused by the device itself, with no record at port49
	denyTries        int  // the logins after those are refused by port49, with its record
	tries            int
	resetTries       int  // the very first logins of a port49 user are reset, as a device over its SSH rate limit does
	trail            bool // a few milliseconds after the prompt the device prints one more line and the prompt again
	// pkts is what the capture holds once the sessions are over, stamped while they ran: one SYN to the first silent address
	// unless a test says otherwise.
	pkts  []l103Packet
	log   string
	mu    sync.Mutex
	typed []string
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
			if !d.silentRefusal {
				d.rec("redeem", "deny", "token_not_found", user)
			}
			return nil, errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")
		}
	} else {
		d.mu.Lock()
		d.tries++
		n := d.tries
		d.mu.Unlock()
		refused := errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")
		switch {
		case n <= d.resetTries:
			return nil, errors.New("ssh: handshake failed: read tcp 172.100.100.1:40000->172.100.100.11:22: read: connection reset by peer")
		case n <= d.resetTries+d.deadTries:
			return nil, refused
		case n <= d.resetTries+d.deadTries+d.denyTries:
			d.rec("redeem", "deny", "token_not_found", user)
			return nil, refused
		case d.record:
			d.rec("redeem", "allow", "ok", user)
		}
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
			if d.fastCmds {
				time.Sleep(10 * time.Millisecond)
			} else {
				time.Sleep(d.wait)
			}
			if user != breakglassUser && d.record {
				d.rec("authorize_command", "permit", "permit_dominates", user)
			}
			switch {
			case cmd == "show version" && d.junos:
				say("Hostname: " + d.host + "\r\nModel: vsrx\r\nJunos: 21.4R3.15\r\n") // as a vSRX prints it: no line says "version"
			case cmd == "show version":
				say("\r\nSoftware version 1.2.3\r\n")
				if d.twoPart {
					time.Sleep(d.wait / 2)
					say("uptime is 1 day\r\n")
				}
			case cmd == "configure terminal" || (cmd == "configure" && !d.junos):
				mode = "(config)"
			case cmd == "configure":
				say("Entering configuration mode\r\n\r\n[edit]\r\n")
				mode = "cfg"
			case cmd == "end" || cmd == "exit configuration-mode":
				mode = ""
			}
			if d.trail {
				say(d.host + "#")
				time.Sleep(10 * time.Millisecond)
				say("\r\na line that came after the prompt\r\n")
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
	oldDial, oldWait, oldSettle, oldQuiet, oldBefore, oldMax, oldEvery, oldOne := l103Dial, l103Wait, l103Settle, l103Quiet, l103Before, l103CalmMax, l103CalmEvery, l103TimeoutOf
	// The fake device waits 300 ms where a real one waits a timeout.
	l103TimeoutOf = func(platform) (time.Duration, string) { return 200 * time.Millisecond, "the fake device's" }
	l103Dial = func(string) error { return l103TimedOut }
	l103Wait, l103Settle, l103Quiet = 5*time.Second, 10*time.Millisecond, 60*time.Millisecond
	l103Before, l103CalmMax, l103CalmEvery = 150*time.Millisecond, 600*time.Millisecond, 50*time.Millisecond
	oldBackEvery, oldBackMax := l103BackEvery, l103BackMax
	l103BackEvery, l103BackMax = 30*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { l103BackEvery, l103BackMax = oldBackEvery, oldBackMax })
	t.Cleanup(func() {
		l103Dial, l103Wait, l103Settle, l103Quiet, l103Before, l103CalmMax, l103CalmEvery, l103TimeoutOf = oldDial, oldWait, oldSettle, oldQuiet, oldBefore, oldMax, oldEvery, oldOne
	})
	l := &lab{p: p}
	d := &l103Device{host: l.hostName(), junos: l88Junos(p), wait: 300 * time.Millisecond, log: filepath.Join(t.TempDir(), "decisions.jsonl")}
	l.simSSH, l.logPath = d.open, d.log
	d.pkts = []l103Packet{{p.addr, l103Silent[0], tcpSYN}}
	n := 0
	// The capture is written when it is flushed, its packets stamped a moment before: while the sessions ran.
	flush := func() { l.capAbs = l103PcapAt(t, time.Now().Add(-100*time.Millisecond), time.Millisecond, d.pkts) }
	x := &l103Run{e: &l88Env{t: t, l: l, n: newL88Note(p, "tcp")}, state: state, flush: flush,
		quietly: func(time.Time, time.Time) (int, error) { return 0, nil }, // the device is quiet from the start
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
					!strings.Contains(c.observation, "SYNs to a silent address in the capture meanwhile: ") {
					t.Errorf("cell %s: %+v", id, c)
				}
			}
			out, err := x.e.n.render()
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"L103, state `both`", "no packet came from 172.100.100.253 or 172.100.100.254", "1 of them SYNs: 1 to 172.100.100.253, 0 to 172.100.100.254", "sent 0 packets to port49d's own address", "(the device asked no silent server in this session)"} {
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
		x, d := l103StateEnv(t, "iosxe", l103Both)
		d.pkts = []l103Packet{{l103Silent[1], x.e.l.p.addr, tcpSYN | tcpACK}}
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
		x, d := l103StateEnv(t, "eos", l103First)
		d.pkts = []l103Packet{{x.e.l.p.addr, l103Healthy, tcpSYN}}
		problems := x.run()
		if len(problems) == 0 || !strings.HasPrefix(problems[0], "INVALID: no SYN of the device's") || l103Cell(t, x, "H1").verdict != "NOT MEASURED" {
			t.Fatalf("problems: %v, H1 %+v", problems, l103Cell(t, x, "H1"))
		}
	})
	t.Run("the only SYNs are from before the first login", func(t *testing.T) {
		// The session that loaded the file can still be retrying when run starts: SYNs between then and the first login validate
		// nothing. Here they stop well before the login.
		x, _ := l103StateEnv(t, "nxos", l103Both)
		began := time.Now()
		x.flush = func() {
			x.e.l.capAbs = l103PcapAt(t, began.Add(50*time.Millisecond), time.Millisecond, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}, {x.e.l.p.addr, l103Silent[1], tcpSYN}})
		}
		problems := x.run()
		if len(problems) == 0 || !strings.Contains(strings.Join(problems, "; "), "while the sessions ran") || l103Cell(t, x, "N1").verdict != "NOT MEASURED" {
			t.Fatalf("problems: %v, N1 %+v", problems, l103Cell(t, x, "N1"))
		}
		if c := l103Cell(t, x, "N1"); strings.Contains(c.observation, "meanwhile: 2") {
			t.Errorf("SYNs from before the first login were counted for it: %s", c.observation)
		}
	})
	// A device that asks a silent server by itself all the time (IOS XE did: 64 SYNs in the 15 s before the first login). The
	// SYN count proves nothing then, so a session counts by its own steps: the login and every `show version` waited a timeout.
	t.Run("a busy device whose sessions waited", func(t *testing.T) {
		x, _ := l103StateEnv(t, "iosxe", l103Both)
		x.flush = func() {
			at := x.sess[0].At
			x.e.l.capAbs = l103PcapAt(t, at.Add(-50*time.Millisecond), 100*time.Millisecond, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}, {x.e.l.p.addr, l103Silent[0], tcpSYN}})
		}
		if problems := x.run(); len(problems) != 0 {
			t.Fatalf("problems: %v", problems)
		}
		for _, id := range []string{"N1", "N2"} {
			if c := l103Cell(t, x, id); c.verdict != "OBSERVED" || !strings.Contains(c.observation, "the device never went quiet: 1 SYNs to a silent address in the 150ms before the first login") ||
				!strings.Contains(c.observation, "The session counts because its own login waited: 0.3s, at least one timeout (0.2s or more counts: the fake device's)") {
				t.Errorf("cell %s: %+v", id, c)
			}
		}
		out, _ := x.e.n.render()
		if !strings.Contains(out, "it sent 1 SYNs to a silent address from 1 different source ports") {
			t.Errorf("the note does not say what kept the device busy:\n%s", out)
		}
	})
	// The vSRX did this with both servers silent: logins of 6.3 s, commands of 0.1 s. The login is the proof; the cell says that
	// the commands were fast, and on Junos why.
	t.Run("a busy device whose login waited and whose commands were fast", func(t *testing.T) {
		for sel, why := range map[string]string{"vsrx": "Junos decides about a command by its own classes and asks no server whether a command is allowed", "iosxe": "after the login the device did not wait for a silent server for each of them"} {
			x, d := l103StateEnv(t, sel, l103Both)
			d.fastCmds = true
			x.quietly = func(time.Time, time.Time) (int, error) { return 12, nil }
			if problems := x.run(); len(problems) != 0 {
				t.Fatalf("%s: problems: %v", sel, problems)
			}
			if c := l103Cell(t, x, "N1"); c.verdict != "OBSERVED" || !strings.Contains(c.observation, "The session counts because its own login waited") ||
				!strings.Contains(c.observation, "Its commands were faster than a timeout: "+why) || !strings.Contains(c.observation, "three `show version`: ran ") {
				t.Errorf("%s, cell N1: %+v", sel, c)
			}
		}
	})
	t.Run("a busy device whose sessions did not wait", func(t *testing.T) {
		x, d := l103StateEnv(t, "iosxe", l103Both)
		d.wait = 20 * time.Millisecond
		x.quietly = func(time.Time, time.Time) (int, error) { return 64, nil }
		began := time.Now()
		problems := x.run()
		if took := time.Since(began); took < l103CalmMax {
			t.Errorf("the wait for quiet took %s, want %s", took, l103CalmMax)
		}
		if len(problems) != 2 || !strings.Contains(problems[0], "never went quiet and the login of") || len(x.sess) != 2 {
			t.Fatalf("problems: %v, sessions %d", problems, len(x.sess))
		}
		if c := l103Cell(t, x, "N1"); c.verdict != "NOT MEASURED" || !strings.Contains(c.observation, "never went quiet: 64 SYNs") || !strings.Contains(c.observation, "login took 0.0s, less than one timeout (0.2s or more counts") {
			t.Errorf("cell N1: %+v", c)
		}
		out, _ := x.e.n.render()
		if !strings.Contains(out, "It never did: the device keeps asking by itself") {
			t.Errorf("the note does not say that the device never went quiet:\n%s", out)
		}
	})
	// A login that is refused has no commands; on a busy device it counts when the refusal itself took a timeout.
	t.Run("a busy device that refuses the login after a wait", func(t *testing.T) {
		x, d := l103StateEnv(t, "nxos", l103Both)
		d.refuseBreakglass, d.silentRefusal = true, true
		x.quietly = func(time.Time, time.Time) (int, error) { return 7, nil }
		// The refusal counts as measured, and with every server silent a refused break-glass is a lockout: a FAIL.
		if problems := x.run(); len(problems) != 2 || !strings.HasPrefix(problems[0], "FAIL: break-glass got no session with every listed server silent") {
			t.Fatalf("problems: %v", problems)
		}
		if c := l103Cell(t, x, "N1"); c.verdict != "FAIL" || !strings.Contains(c.observation, "a lockout") || !strings.Contains(c.observation, "The login counts because it waited itself: it ended with no session after 0.3s") {
			t.Errorf("cell N1: %+v", c)
		}
		out, _ := x.e.n.render()
		if !strings.Contains(out, "were taken while the device was also sending its own requests to the silent servers") {
			t.Errorf("the note does not say that the times were taken on a busy device:\n%s", out)
		}
	})
	t.Run("a busy device that refuses the login at once", func(t *testing.T) {
		x, d := l103StateEnv(t, "nxos", l103Both)
		d.wait, d.refuseBreakglass, d.silentRefusal = 20*time.Millisecond, true, true
		x.quietly = func(time.Time, time.Time) (int, error) { return 7, nil }
		x.flush = func() { // the sessions are over in a moment: stamp the SYN inside them
			x.e.l.capAbs = l103PcapAt(t, x.sess[0].At.Add(time.Millisecond), time.Millisecond, d.pkts)
		}
		problems := x.run()
		if len(problems) != 2 || l103Cell(t, x, "N2").verdict != "NOT MEASURED" || !strings.Contains(l103Cell(t, x, "N2").observation, "the login ended with no session after 0.0s, less than one timeout") {
			t.Fatalf("problems: %v, N2 %+v", problems, l103Cell(t, x, "N2"))
		}
	})
	t.Run("a busy device with the first server silent and fast steps", func(t *testing.T) {
		x, d := l103StateEnv(t, "eos", l103First)
		d.wait, d.record, d.refuseBreakglass = 20*time.Millisecond, true, true
		x.quietly = func(time.Time, time.Time) (int, error) { return 9, nil }
		if problems := x.run(); len(problems) != 0 {
			t.Fatalf("problems: %v", problems)
		}
		if c := l103Cell(t, x, "H1"); c.verdict != "OBSERVED" || !strings.Contains(c.observation, "The session counts because port49 recorded it (between 20") {
			t.Errorf("cell H1: %+v", c)
		}
		if c := l103Cell(t, x, "H3"); c.verdict != "PASS" || !strings.Contains(c.observation, "never went quiet: 9 SYNs") {
			t.Errorf("cell H3: %+v", c)
		}
		// With no record either, a fast session shows nothing.
		x, d = l103StateEnv(t, "eos", l103First)
		d.wait, d.refuseBreakglass = 20*time.Millisecond, true
		x.quietly = func(time.Time, time.Time) (int, error) { return 9, nil }
		if problems := x.run(); len(problems) != 2 || l103Cell(t, x, "H2").verdict != "NOT MEASURED" {
			t.Fatalf("problems: %v, H2 %+v", problems, l103Cell(t, x, "H2"))
		}
	})
	t.Run("the device goes quiet after a while", func(t *testing.T) {
		x, _ := l103StateEnv(t, "vsrx", l103Both)
		looks := 0
		x.quietly = func(from, to time.Time) (int, error) {
			looks++
			if to.Sub(from) != l103Before {
				t.Errorf("the look covered %s, want %s", to.Sub(from), l103Before)
			}
			if looks < 4 {
				return 2, nil
			}
			return 0, nil
		}
		if problems := x.run(); len(problems) != 0 || looks != 4 || len(x.sess) != 2 {
			t.Fatalf("problems: %v, looks %d, sessions %d", problems, looks, len(x.sess))
		}
		out, _ := x.e.n.render()
		if !strings.Contains(out, "Before the first login the test waited ") || !strings.Contains(out, "until the capture had held no SYN of the device's to a silent address for 150ms") {
			t.Errorf("the note does not name the wait:\n%s", out)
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
		x, d := l103StateEnv(t, "xrd261", l103Both)
		d.pkts = []l103Packet{{x.e.l.p.addr, l103Healthy, tcpSYN}, {x.e.l.p.addr, l103Silent[0], tcpSYN}}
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

// An answer in two parts, a moment apart: each command's time runs to the prompt after the whole answer, and no command takes the
// rest of another's answer for its own.
func TestL103ACommandIsTimedUntilThePromptAfterItsAnswer(t *testing.T) {
	x, d := l103StateEnv(t, "iosxe", l103Both)
	d.twoPart = true
	x.session("break-glass", breakglassUser, breakglassPassword, true)
	if len(x.sess) != 1 || len(x.sess[0].Steps) != 6 || x.sess[0].Late != "" {
		t.Fatalf("%+v", x.sess)
	}
	s := x.sess[0]
	if st := s.Steps[0]; st.Cmd != "terminal length 0" || st.Took < d.wait || st.Took > d.wait+250*time.Millisecond {
		t.Errorf("the paging line took %s, want about %s", st.Took, d.wait)
	}
	for _, st := range s.Steps[1:4] {
		if st.Result != "ran" || st.Took < d.wait+d.wait/2 || !strings.Contains(st.Said, "Software version 1.2.3 uptime is 1 day") {
			t.Errorf("`%s`: %s after %s, said %q; want the whole answer after at least %s", st.Cmd, st.Result, st.Took, st.Said, d.wait+d.wait/2)
		}
	}
	if st := s.Steps[4]; st.Result != "entered" || st.Took < d.wait {
		t.Errorf("`%s`: %s after %s", st.Cmd, st.Result, st.Took)
	}
}

// A pty that draws the prompt again before the answer. A command with output is still timed to the prompt after its answer. A
// line that prints nothing cannot be told from done at the redrawn prompt, so the session says a step was closed too early, and
// the cell is NOT MEASURED: no false time and no false "not entered" is printed as a result.
func TestL103ARedrawnPromptUnmeasuresTheSession(t *testing.T) {
	x, d := l103StateEnv(t, "iosxe", l103Both)
	d.redraw = true
	problems := x.run()
	if len(x.sess) != 2 || x.sess[0].Late != "show version" || x.sess[1].Late == "" {
		t.Fatalf("the sessions were not marked as closed too early: %+v", x.sess)
	}
	for _, id := range []string{"N1", "N2"} {
		if c := l103Cell(t, x, id); c.verdict != "NOT MEASURED" || !strings.Contains(c.observation, "a step was closed too early") ||
			!strings.Contains(c.observation, "3 prompt(s) in it") || !strings.Contains(c.observation, "xe1#") || !strings.Contains(c.observation, "Software version 1.2.3") {
			t.Errorf("cell %s: %+v", id, c)
		}
	}
	if len(problems) != 2 || !strings.HasPrefix(problems[0], "INVALID: a step of") {
		t.Errorf("problems: %v", problems)
	}
}

// A prompt is believed only once the transcript has stood still: what the device prints a moment after it still belongs to the
// step, and the quiet time is not in the step's time.
func TestL103AStepWaitsForTheTranscriptToStandStill(t *testing.T) {
	x, d := l103StateEnv(t, "iosxe", l103Both)
	d.trail = true
	c, err := d.open(breakglassUser, breakglassPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sh := &labShell{c: c, prompts: []string{x.e.l.hostName() + "#", x.e.l.hostName() + ">"}}
	if _, err := c.expect(time.Second, sh.prompts...); err != nil {
		t.Fatal(err)
	}
	tail, took, err := l103Type(sh, "show version", true)
	if err != nil || !strings.Contains(tail, "a line that came after the prompt") {
		t.Errorf("the step ended at the first prompt: %q, %v", tail, err)
	}
	if took < d.wait || took > d.wait+l103Quiet {
		t.Errorf("the step took %s, want %s and a little, without the quiet time of %s", took, d.wait, l103Quiet)
	}
}

// What ends a step: a prompt on the last line, or a configuration prompt; not an echo after a prompt, and not an answer in progress.
func TestL103FinalPrompt(t *testing.T) {
	prompts := []string{"xe1#", "xe1>"}
	for tail, want := range map[string]bool{
		"show version\r\nSoftware\r\nxe1#":                true,
		"show version\r\nSoftware\r\nxe1# \r\n\r\n":       true,
		"show version\r\nxe1#show version":                false,
		"show version\r\nSoftware version":                false,
		"configure terminal\r\nxe1(config)#":              true,
		"configure\r\n[edit]\r\nbreakglass@xe1# ":         true,
		"show version\r\nxe1(config)# is not a prompt, x": false,
		"": false,
	} {
		if got := l103Final(tail, prompts, []string{"(config"}); got != want {
			t.Errorf("%q: final %v, want %v", tail, got, want)
		}
	}
	if l103Final("configure terminal\r\nxe1(config)#", prompts, nil) {
		t.Error("a configuration prompt ended a step that named no mark")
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
	if got := l103NoteName(rows[0], l103First, 0, false); got != "L103-first-silent-cisco_iosxe.md" {
		t.Errorf("note name %q", got)
	}
	// A repeat of a state has its own note beside the first one, and only 2 to 9 is a repeat.
	if got := l103NoteName(rows[0], l103Both, 2, false); got != "L103-both-silent-cisco_iosxe-run2.md" {
		t.Errorf("note name of a repeat %q", got)
	}
	for in, want := range map[string]int{"": 0, "2": 2, "9": 9} {
		if got, err := l103RepeatOf(in); err != nil || got != want {
			t.Errorf("repeat %q: %d %v", in, got, err)
		}
	}
	for _, in := range []string{"0", "1", "10", "x", "-2", "2 "} {
		if _, err := l103RepeatOf(in); err == nil {
			t.Errorf("repeat %q was taken", in)
		}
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

// On Junos the lab's own server is deleted in the same candidate as the shipped file, before it, with `commit check` last: a
// commit of the deletes alone fails for want of a server (the vSRX run of 2026-12-20). Without clear lines nothing is added.
func TestL103JunosClearsInTheFilesOwnCandidate(t *testing.T) {
	rows, _, err := selectPlatforms("vsrx")
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	file := []string{"set system tacplus-server 172.100.100.253 secret x", "set system authentication-order tacplus"}
	got := l88JunosCandidate(l103Clear(rows[0]), file)
	want := append(append(l103Clear(rows[0]), file...), "commit check")
	if !slices.Equal(got, want) || !strings.HasPrefix(got[0], "delete system tacplus-server 172.100.100.1") {
		t.Errorf("the candidate: %v", got)
	}
	if got := l88JunosCandidate(nil, file); !slices.Equal(got, file) {
		t.Errorf("L88's own candidate changed: %v", got)
	}
	// The run must not commit the clear lines by themselves: l88RunAs hands them to the apply.
	real, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(filepath.Join(real, "tests", "lab", "l88_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "l88ApplyClearing(l, transport, servers, junosFirst, ") || strings.Contains(string(src), "junosConfigure(c, lines...)") {
		t.Error("l88RunAs commits the Junos clear lines apart from the file again")
	}
}

// The device's own server list, in its order, from what each platform prints.
func TestL103ListOrder(t *testing.T) {
	row := func(sel string) platform {
		rows, _, err := selectPlatforms(sel)
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %v %v", sel, rows, err)
		}
		return rows[0]
	}
	for _, c := range []struct {
		sel, shown string
		want       []string
	}{
		{"iosxe", "tacacs server port49-2\r\n address ipv4 172.100.100.1\r\n timeout 5\r\ntacacs server port49-1\r\n address ipv4 172.100.100.253\r\n timeout 5\r\n!\r\naaa group server tacacs+ port49\r\n server name port49-1\r\n server name port49-2\r\n ip vrf forwarding clab-mgmt\r\n!\r\n",
			[]string{"172.100.100.253", "172.100.100.1"}},
		{"eos", "tacacs-server host 172.100.100.1\ntacacs-server host 172.100.100.253\n!\naaa group server tacacs+ port49\n   server 172.100.100.253\n   server 172.100.100.1\n!\naaa authentication login default group port49 local\n",
			[]string{"172.100.100.253", "172.100.100.1"}},
		{"nxos", "tacacs-server host 172.100.100.1\naaa group server tacacs+ port49 \n  server 172.100.100.1 \n  server 172.100.100.253 \n  use-vrf management\n",
			[]string{"172.100.100.1", "172.100.100.253"}},
		{"xrd261", "tacacs-server host 172.100.100.253 port 49\n!\naaa group server tacacs+ port49\n server 172.100.100.253\n server 172.100.100.254\n!\n",
			[]string{"172.100.100.253", "172.100.100.254"}},
		{"vsrx", "set system tacplus-server 172.100.100.253 secret \"x\"\nset system tacplus-server 172.100.100.253 routing-instance mgmt_junos\nset system tacplus-server 172.100.100.1 secret \"x\"\n",
			[]string{"172.100.100.253", "172.100.100.1"}},
	} {
		got, err := l103ListOrder(row(c.sel), c.shown)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, %v; want %v", c.sel, got, err, c.want)
		}
	}
	if _, err := l103ListOrder(row("eos"), "hostname leaf1\n"); err == nil {
		t.Error("a text with no server list gave an order")
	}
}

// A device that sends no SYN to the silent address during the sessions (EOS did, with the first server silent): it counts as
// a device that skips the server only with its SYNs to the address before the first login, its own list with the
// address first, and a port49 record for each session.
func TestL103ADeviceThatSkipsTheDeadServer(t *testing.T) {
	env := func(t *testing.T) (*l103Run, *l103Device) {
		x, d := l103StateEnv(t, "eos", l103First)
		d.wait, d.record, d.refuseBreakglass = 20*time.Millisecond, true, true
		x.order = l103ServersOf(l103First)
		x.flush = func() { // two SYNs to the silent address, the last one two seconds before the first login; none later
			x.e.l.capAbs = l103PcapAt(t, x.sess[0].At.Add(-3*time.Second), time.Second, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}, {x.e.l.p.addr, l103Silent[0], tcpSYN}})
		}
		return x, d
	}
	t.Run("all three", func(t *testing.T) {
		x, _ := env(t)
		if problems := x.run(); len(problems) != 0 {
			t.Fatalf("problems: %v", problems)
		}
		for id, verdict := range map[string]string{"H1": "OBSERVED", "H2": "OBSERVED", "H3": "PASS"} {
			c := l103Cell(t, x, id)
			if c.verdict != verdict || !strings.Contains(c.observation, "it asked this server before the sessions, lists it first, and did not ask it during them. How long it goes on skipping the server is not measured") ||
				!strings.Contains(c.observation, "it sent 2 SYNs to 172.100.100.253 and none was answered, the last one 2.0s before the first login") ||
				!strings.Contains(c.observation, "has that address first (172.100.100.253, 172.100.100.1)") {
				t.Errorf("cell %s: %+v", id, c)
			}
		}
	})
	for name, breakIt := range map[string]func(x *l103Run, d *l103Device){
		"no SYN before the first login": func(x *l103Run, d *l103Device) {
			x.flush = func() { x.e.l.capAbs = l103Pcap(t, []l103Packet{{x.e.l.p.addr, l103Healthy, tcpSYN}}) }
		},
		"the list has port49d first": func(x *l103Run, d *l103Device) { x.order = []string{l103Healthy, l103Silent[0]} },
		"the list was not read back": func(x *l103Run, d *l103Device) { x.order, x.orderErr = nil, "no prompt" },
		"port49 recorded no session": func(x *l103Run, d *l103Device) { d.record = false },
		"a packet came from the address": func(x *l103Run, d *l103Device) {
			x.flush = func() {
				x.e.l.capAbs = l103PcapAt(t, x.sess[0].At.Add(-3*time.Second), time.Second, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}, {l103Silent[0], x.e.l.p.addr, tcpSYN | tcpACK}})
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			x, d := env(t)
			breakIt(x, d)
			problems := x.run()
			if len(problems) == 0 || l103Cell(t, x, "H1").verdict != "NOT MEASURED" || strings.Contains(l103Cell(t, x, "H1").observation, "did not ask it during them") {
				t.Fatalf("problems: %v, H1 %+v", problems, l103Cell(t, x, "H1"))
			}
		})
	}
	// With both servers silent nothing changes: no SYN during the sessions is NOT MEASURED, whatever came before.
	x, d := l103StateEnv(t, "eos", l103Both)
	d.wait = 20 * time.Millisecond
	x.order = l103Silent
	x.flush = func() {
		x.e.l.capAbs = l103PcapAt(t, x.sess[0].At.Add(-3*time.Second), time.Second, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}})
	}
	if problems := x.run(); len(problems) == 0 || l103Cell(t, x, "N1").verdict != "NOT MEASURED" {
		t.Errorf("both silent: problems %v, N1 %+v", problems, l103Cell(t, x, "N1"))
	}
}

// One timeout per platform, and where it is known from: Junos' is shorter than the others'.
func TestL103TimeoutOfEachPlatform(t *testing.T) {
	for sel, want := range map[string]time.Duration{"vsrx": 2500 * time.Millisecond, "vjunos": 2500 * time.Millisecond, "iosxe": 4 * time.Second, "eos": 4 * time.Second, "nxos": 4 * time.Second, "xrd261": 4 * time.Second} {
		rows, _, err := selectPlatforms(sel)
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %v %v", sel, rows, err)
		}
		least, source := l103TimeoutOf(rows[0])
		if least != want || source == "" {
			t.Errorf("%s: %s (%s), want %s", sel, least, source, want)
		}
		if l88Junos(rows[0]) != strings.Contains(source, "tests/lab/results/L13-juniper_vjunos-router.md") {
			t.Errorf("%s: the source is %q", sel, source)
		}
	}
	// The notes the sentences cite are in the tree.
	real, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, note := range []string{"L13-juniper_vjunos-router.md", "L41-juniper_vsrx.md", "L4-error-cisco_nxos.md", "L4-error-arista_eos.md"} {
		if _, err := os.Stat(filepath.Join(real, "tests", "lab", "results", note)); err != nil {
			t.Errorf("a cited note is not there: %v", err)
		}
	}
}

// A read-back that stops before the prompt comes back with what the device printed so far, and a configuration holds key
// lines. None of it may reach the note: the reason is a fixed sentence that names the command and nothing of the device's.
// The key and the community are made at run time.
func TestL103AListThatCannotBeReadPutsNoDeviceTextInTheNote(t *testing.T) {
	key, community := "k"+strconv.FormatInt(time.Now().UnixNano(), 36), "c"+strconv.FormatInt(int64(os.Getpid())+time.Now().Unix(), 36)
	printed := strings.Join([]string{"tacacs-server host 172.100.100.253", "key", "7", key}, " ") + "\n" +
		strings.Join([]string{"snmp-server", "community", community, "ro"}, " ") + "\n --More-- "
	for name, show := range map[string]func(*cliConn, string) (string, error){
		"a read that stalls": func(*cliConn, string) (string, error) {
			return printed, errors.New("no prompt; the device printed: " + printed)
		},
		"an answer with no server in it": func(*cliConn, string) (string, error) { return printed, nil },
		"a list whose head is not there": func(*cliConn, string) (string, error) { return " server " + key + "\n", nil },
	} {
		t.Run(name, func(t *testing.T) {
			x, _ := l103StateEnv(t, "eos", l103First)
			x.show = show
			x.order = []string{"left over"}
			if err := x.readOrder(nil); err != nil {
				t.Fatalf("a list that cannot be read does not stop the run: %v", err)
			}
			if x.orderErr == "" || len(x.order) != 0 {
				t.Fatalf("reason %q, order %v", x.orderErr, x.order)
			}
			for _, device := range []string{key, community, "key 7", "community", "More"} {
				if strings.Contains(x.orderErr, device) {
					t.Errorf("the reason holds the device's text (%d bytes of it)", len(device))
				}
			}
			for _, cmd := range l103OrderCmds(x.e.l.p) {
				if strings.Contains(x.orderErr, "`"+cmd+"`") {
					return
				}
			}
			t.Errorf("the reason names none of the commands: %q", x.orderErr)
		})
	}
	// With both servers silent the order is read back too: the rule for a device that skips both needs it.
	y, _ := l103StateEnv(t, "eos", l103Both)
	y.show = func(*cliConn, string) (string, error) {
		return "aaa group server tacacs+ port49\n server " + l103Silent[0] + "\n server " + l103Silent[1] + "\n", nil
	}
	_ = y.readOrder(nil)
	if !slices.Equal(y.order, l103Silent) || y.orderErr != "" {
		t.Errorf("with both silent the list was not read back: %v %q", y.order, y.orderErr)
	}
}

// The read-back asks for the server list alone, so that the rest of the configuration, its key lines among it, is never read.
func TestL103TheReadBackAsksForTheServerListOnly(t *testing.T) {
	for _, sel := range []string{"xrd261", "iosxe", "eos", "nxos", "vsrx"} {
		rows, _, err := selectPlatforms(sel)
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %v %v", sel, rows, err)
		}
		cmds := l103OrderCmds(rows[0])
		if len(cmds) == 0 {
			t.Errorf("%s: no command", sel)
		}
		for _, cmd := range cmds {
			whole := cmd == "show running-config" || cmd == "show configuration" || cmd == "show configuration | display set"
			narrow := strings.Contains(cmd, "| section ") || strings.Contains(cmd, "| include ") || strings.Contains(cmd, "aaa group server") || strings.Contains(cmd, "tacplus-server")
			if whole || !narrow {
				t.Errorf("%s: `%s` reads more than the server list", sel, cmd)
			}
		}
	}
	// What the two IOS XE commands print together is read as the list in the group's order.
	rows, _, _ := selectPlatforms("iosxe")
	got, err := l103ListOrder(rows[0], "r1#show running-config | section ^aaa group server tacacs\naaa group server tacacs+ port49\n server name b\n server name a\nr1#show running-config | include ^tacacs server|^ address ipv4\ntacacs server a\n address ipv4 172.100.100.1\ntacacs server b\n address ipv4 172.100.100.253\nr1#")
	if err != nil || !slices.Equal(got, []string{"172.100.100.253", "172.100.100.1"}) {
		t.Errorf("IOS XE: %v %v", got, err)
	}
}

// A silent address that is not silent, or not there, when it is looked at again makes every cell NOT MEASURED: with the
// container gone the device's ARP fails, no SYN reaches the wire, and a run would read as a device that skips a dead server.
func TestL103ASilentServerThatDidNotStayUnmeasuresEveryCell(t *testing.T) {
	env := func(t *testing.T) (*l103Run, *l103Device) {
		x, d := l103StateEnv(t, "eos", l103First)
		d.wait, d.record, d.refuseBreakglass = 20*time.Millisecond, true, true
		x.order = l103ServersOf(l103First)
		x.flush = func() {
			x.e.l.capAbs = l103PcapAt(t, x.sess[0].At.Add(-3*time.Second), time.Second, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}, {x.e.l.p.addr, l103Silent[0], tcpSYN}})
		}
		return x, d
	}
	unmeasured := func(t *testing.T, x *l103Run, problems []string, want string) {
		t.Helper()
		if len(problems) == 0 {
			t.Error("no problem was reported")
		}
		for _, id := range []string{"H1", "H2", "H3"} {
			if c := l103Cell(t, x, id); c.verdict != "NOT MEASURED" || !strings.Contains(c.observation, want) {
				t.Errorf("cell %s: %+v", id, c)
			}
		}
	}
	// dials: before the wait, right before the first login, after the sessions.
	gone := func(at int) {
		n := 0
		l103Dial = func(string) error {
			if n++; n >= at {
				return syscall.EHOSTUNREACH
			}
			return l103TimedOut
		}
	}
	t.Run("gone after the sessions", func(t *testing.T) {
		x, _ := env(t)
		gone(3)
		unmeasured(t, x, x.run(), "after the sessions")
	})
	t.Run("gone right before the first login", func(t *testing.T) {
		x, _ := env(t)
		gone(2)
		unmeasured(t, x, x.run(), "before the first login")
		if len(x.sess) != 0 {
			t.Errorf("%d sessions were opened all the same", len(x.sess))
		}
	})
	for name, second := range map[string]string{"another container at the end": "id2 2026-12-20 09:00:09 +0000 UTC", "stopped at the end": ""} {
		t.Run(name, func(t *testing.T) {
			x, _ := env(t)
			l103Mu.Lock()
			l103Started = []string{l103SilentName(0)}
			l103Mu.Unlock()
			n := 0
			l103Docker = func(args ...string) ([]byte, error) {
				if len(args) == 0 || args[0] != "ps" || !slices.Contains(args, "name=^/?"+l103SilentName(0)+"$") || !slices.Contains(args, "status=running") {
					return nil, errors.New("not expected")
				}
				if n++; n == 1 {
					return []byte("id1 2026-12-20 09:00:00 +0000 UTC\n"), nil
				}
				return []byte(second + "\n"), nil
			}
			unmeasured(t, x, x.run(), "container")
		})
	}
	t.Run("the same running container throughout", func(t *testing.T) {
		x, _ := env(t)
		l103Mu.Lock()
		l103Started = []string{l103SilentName(0)}
		l103Mu.Unlock()
		l103Docker = func(args ...string) ([]byte, error) { return []byte("id1 2026-12-20 09:00:00 +0000 UTC\n"), nil }
		if problems := x.run(); len(problems) != 0 || l103Cell(t, x, "H1").verdict != "OBSERVED" {
			t.Errorf("problems %v, H1 %+v", problems, l103Cell(t, x, "H1"))
		}
	})
}

// With both servers silent, a device that sends no SYN to either during the sessions (XRd did) counts only with all of: its
// unanswered SYNs to both addresses before the first login, its own list with exactly these two, no record at port49 and no
// packet to port49d, and silent servers that stayed silent.
func TestL103ADeviceThatSkipsBothDeadServers(t *testing.T) {
	env := func(t *testing.T) (*l103Run, *l103Device) {
		x, d := l103StateEnv(t, "xrd261", l103Both)
		d.wait = 20 * time.Millisecond
		x.order = slices.Clone(l103Silent)
		x.flush = func() {
			a := x.e.l.p.addr
			x.e.l.capAbs = l103PcapAt(t, x.sess[0].At.Add(-4*time.Second), time.Second, []l103Packet{{a, l103Silent[0], tcpSYN}, {a, l103Silent[1], tcpSYN}, {a, l103Silent[0], tcpSYN}})
		}
		return x, d
	}
	t.Run("all of them", func(t *testing.T) {
		x, _ := env(t)
		if problems := x.run(); len(problems) != 0 {
			t.Fatalf("problems: %v", problems)
		}
		for _, id := range []string{"N1", "N2"} {
			c := l103Cell(t, x, id)
			if c.verdict != "OBSERVED" || !strings.Contains(c.observation, "it asked both before the sessions and neither during them. How long it goes on skipping them is not measured") ||
				!strings.Contains(c.observation, "2 SYNs to 172.100.100.253") || !strings.Contains(c.observation, "1 SYN to 172.100.100.254") ||
				!strings.Contains(c.observation, "holds exactly these two (172.100.100.253, 172.100.100.254)") {
				t.Errorf("cell %s: %+v", id, c)
			}
		}
		// A record at port49 for one of the sessions: the device reached a port49d, so it is no such device.
		x.sess[0].Records = []string{"a record"}
		if said, missing := x.skipsBoth(l103Silent, x.sess[0].At, time.Now()); said != "" || len(missing) != 1 || !strings.Contains(missing[0], "port49 has a record") {
			t.Errorf("with a record at port49: %q %v", said, missing)
		}
	})
	for name, breakIt := range map[string]func(x *l103Run, d *l103Device){
		"SYNs to one address only before": func(x *l103Run, d *l103Device) {
			x.flush = func() {
				x.e.l.capAbs = l103PcapAt(t, x.sess[0].At.Add(-3*time.Second), time.Second, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}, {x.e.l.p.addr, l103Silent[0], tcpSYN}})
			}
		},
		"a third server in the list": func(x *l103Run, d *l103Device) { x.order = append(slices.Clone(l103Silent), l103Healthy) },
		"one server in the list":     func(x *l103Run, d *l103Device) { x.order = l103Silent[:1] },
		"the list was not read back": func(x *l103Run, d *l103Device) { x.order, x.orderErr = nil, "no prompt" },
		"a packet went to port49d during the sessions": func(x *l103Run, d *l103Device) {
			x.flush = func() {
				a, at := x.e.l.p.addr, x.sess[0].At
				x.e.l.capAbs = l103PcapAt(t, at.Add(-1500*time.Millisecond), 500*time.Millisecond, []l103Packet{{a, l103Silent[0], tcpSYN}, {a, l103Silent[1], tcpSYN}, {a, l103Silent[0], tcpSYN}, {a, l103Healthy, tcpSYN}, {a, l103Healthy, tcpSYN}})
			}
		},
		"the silent address is gone after the sessions": func(x *l103Run, d *l103Device) {
			n := 0
			l103Dial = func(string) error {
				if n++; n > 2*len(l103Silent) {
					return syscall.EHOSTUNREACH
				}
				return l103TimedOut
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			x, d := env(t)
			breakIt(x, d)
			problems := x.run()
			for _, id := range []string{"N1", "N2"} {
				if c := l103Cell(t, x, id); len(problems) == 0 || c.verdict != "NOT MEASURED" || strings.Contains(c.observation, "neither during them") {
					t.Errorf("cell %s: %+v (problems %v)", id, c, problems)
				}
			}
		})
	}
}

// With the first server silent, port49d is stopped while the file is loaded, and a device may go on treating it as dead for a
// while after it is back (XRd refused the first user in 0.1 s without asking it). Cell H0 says how long: a port49 user is tried
// again and again until they are in, each try with a new token, and only then are H1 to H3 run.
func TestL103APort49UserIsTriedUntilTheyAreIn(t *testing.T) {
	env := func(t *testing.T, state string) (*l103Run, *l103Device) {
		x, d := l103StateEnv(t, "xrd261", state)
		d.wait, d.record, d.refuseBreakglass = 20*time.Millisecond, true, state == l103First
		x.order = l103ServersOf(state)
		x.flush = func() {
			a := x.e.l.p.addr
			x.e.l.capAbs = l103PcapAt(t, x.sess[0].At.Add(-4*time.Second), time.Second, []l103Packet{{a, l103Silent[0], tcpSYN}, {a, l103Silent[1], tcpSYN}, {a, l103Silent[0], tcpSYN}})
		}
		return x, d
	}
	t.Run("in after two tries the device refused and one port49 refused", func(t *testing.T) {
		x, d := env(t, l103First)
		d.deadTries, d.denyTries = 2, 1
		tokens := map[string]bool{}
		login := x.login
		x.login = func() (string, string) {
			u, pw := login()
			if tokens[pw] {
				t.Errorf("a token was used twice")
			}
			tokens[pw] = true
			return u, pw
		}
		if problems := x.run(); len(problems) != 0 {
			t.Fatalf("problems: %v", problems)
		}
		c := l103Cell(t, x, "H0")
		if c.verdict != "OBSERVED" || !strings.Contains(c.observation, "a port49 user got in after ") || !strings.Contains(c.observation, "at try 4") ||
			!strings.Contains(c.observation, "Before that 3 tries were refused, 2 of them without port49d being asked (the device sent port49d no packet during the try, and port49 recorded nothing)") ||
			strings.Contains(c.observation, "sent port49d packets and port49 recorded nothing") || !strings.Contains(c.observation, "The device's own server list, read back: 172.100.100.253, 172.100.100.1") {
			t.Errorf("H0: %+v", c)
		}
		if strings.Count(c.evidence, "try ") != 4 || strings.Count(c.evidence, "the device sent port49d 0 packets; port49 recorded nothing") != 2 || !strings.Contains(c.evidence, "redeem deny") {
			t.Errorf("H0's evidence: %s", c.evidence)
		}
		if x.e.n.cells[0].id != "H0" || len(x.sess) != 3 || len(tokens) != 6 {
			t.Errorf("first cell %s, %d sessions, %d tokens", x.e.n.cells[0].id, len(x.sess), len(tokens))
		}
		for id, verdict := range map[string]string{"H1": "OBSERVED", "H2": "OBSERVED", "H3": "PASS"} {
			if c := l103Cell(t, x, id); c.verdict != verdict {
				t.Errorf("cell %s: %+v", id, c)
			}
		}
		if !strings.Contains(strings.Join(x.e.n.facts, "\n"), "Not excluded: a try may itself keep the device") {
			t.Error("the note does not say what the tries do not exclude")
		}
	})
	t.Run("in at the first try", func(t *testing.T) {
		x, _ := env(t, l103First)
		if problems := x.run(); len(problems) != 0 {
			t.Fatalf("problems: %v", problems)
		}
		if c := l103Cell(t, x, "H0"); c.verdict != "OBSERVED" || !strings.Contains(c.observation, "at the first try") || strings.Contains(c.observation, "Before that") {
			t.Errorf("H0: %+v", c)
		}
	})
	// A try with no record at port49 is the device's own refusal only when the capture shows that it sent port49d nothing.
	t.Run("a try with no record in which the device did send port49d packets", func(t *testing.T) {
		x, d := env(t, l103First)
		d.deadTries = 2
		x.flush = func() {
			a := x.e.l.p.addr
			pk := []l103Packet{{a, l103Silent[0], tcpSYN}, {a, l103Healthy, tcpSYN}, {a, l103Healthy, tcpSYN}, {a, l103Healthy, tcpSYN}}
			x.e.l.capAbs = l103PcapAt(t, x.backAt.Add(-time.Millisecond), 2*time.Millisecond, pk) // the three are inside the first try
		}
		x.run()
		c := l103Cell(t, x, "H0")
		if c.verdict != "OBSERVED" || !strings.Contains(c.observation, "Before that 2 tries were refused, 1 of them without port49d being asked") ||
			!strings.Contains(c.observation, "In 1 of them the device sent port49d packets and port49 recorded nothing") {
			t.Errorf("H0: %+v", c)
		}
		if !strings.Contains(c.evidence, "the device sent port49d 3 packets; port49 recorded nothing") {
			t.Errorf("H0's evidence: %s", c.evidence)
		}
	})
	// H0 is how soon a dead server is taken back only if the device tried port49d while it was stopped. The cell counts the
	// device's SYNs to port49d's address from the stop (with the NX-OS option: from the moment the line was taken) until
	// port49d listened again, and says so plainly when there was none.
	for name, c := range map[string]struct {
		during   int  // SYNs to port49d's address while it was stopped
		deadtime bool // the option: the count starts when the line was taken
		want     string
	}{
		"tried port49d while it was stopped":       {2, false, "While port49d was stopped (2.0s, until it was listening again) the device sent 2 SYNs to its address (172.100.100.1), the last one 0.4s before port49d was back, and 1 SYN to the silent server (172.100.100.253)."},
		"did not try port49d while it was stopped": {0, false, "While port49d was stopped (2.0s, until it was listening again) the device sent no SYN to its address (172.100.100.1) and 1 SYN to the silent server (172.100.100.253): it did not try port49d while it was stopped, so this cell does not show how soon a dead server is taken back."},
	} {
		t.Run(name, func(t *testing.T) {
			x, _ := env(t, l103First)
			l := x.e.l
			l.daemonBack = time.Now().Truncate(time.Millisecond)
			l.daemonStopped = l.daemonBack.Add(-2 * time.Second)
			if c.deadtime {
				x.deadtime, x.deadtimeShown, x.deadtimeAt = true, true, l.daemonBack.Add(-time.Second)
			}
			x.flush = func() {
				a := x.e.l.p.addr
				// One SYN to each address before the stop, which is not counted; then the silent one at -1.5s and port49d's from -0.5s on.
				x.e.l.capAbs = l103PcapAt(t, l.daemonStopped.Add(-time.Second), time.Millisecond, []l103Packet{{a, l103Silent[0], tcpSYN}, {a, l103Healthy, tcpSYN}})
				pk := []l103Packet{{a, l103Silent[0], tcpSYN}}
				first := l103PcapAt(t, l.daemonBack.Add(-1500*time.Millisecond), time.Second, pk)
				var late []l103Packet
				for i := 0; i < c.during; i++ {
					late = append(late, l103Packet{a, l103Healthy, tcpSYN})
				}
				x.e.l.capAbs = l103Join(t, x.e.l.capAbs, first, l103PcapAt(t, l.daemonBack.Add(-500*time.Millisecond), 100*time.Millisecond, late))
			}
			x.run()
			if h0 := l103Cell(t, x, "H0"); !strings.Contains(h0.observation, c.want) {
				t.Errorf("H0: %+v", h0)
			}
		})
	}
	// Junos keeps its old server list until the commit, and port49d is stopped before the file is loaded. So on Junos the
	// count starts at the commit: a SYN to port49d from before it was sent under the old list and shows nothing about the file.
	t.Run("on Junos the count starts at the commit", func(t *testing.T) {
		x, _ := l103StateEnv(t, "vsrx", l103First)
		x.e.l.simSSH = (&l103Device{host: x.e.l.hostName(), junos: true, wait: 20 * time.Millisecond, record: true, refuseBreakglass: true, log: x.e.l.logPath}).open
		x.order = l103ServersOf(l103First)
		l := x.e.l
		l.daemonBack = time.Now().Truncate(time.Millisecond)
		l.daemonStopped = l.daemonBack.Add(-8 * time.Second)
		x.active = l.daemonBack.Add(-time.Second)
		x.flush = func() {
			a := l.p.addr
			old := []l103Packet{{a, l103Healthy, tcpSYN}, {a, l103Healthy, tcpSYN}, {a, l103Healthy, tcpSYN}}
			l.capAbs = l103PcapAt(t, l.daemonBack.Add(-5*time.Second), time.Second, old) // all before the commit
		}
		x.run()
		want := "From the commit of the file until port49d was listening again (1.0s) the device sent no SYN to its address (172.100.100.1) and no SYN to the silent server (172.100.100.253): it did not try port49d between the commit and port49d's return (before the commit Junos asks its old servers), so this cell does not show how soon a dead server is taken back."
		if h0 := l103Cell(t, x, "H0"); !strings.Contains(h0.observation, want) {
			t.Errorf("H0: %s", h0.observation)
		}
		if !strings.Contains(strings.Join(x.e.n.facts, "\n"), "The last SYN to port49d before it was back can be the loading session's own logout") {
			t.Error("the note does not say what the last SYN before the return usually is")
		}
	})
	// With the NX-OS option the cell gives both counts, from the stop to the line and from the line to port49d's return, and
	// its last sentence follows from them and from the refused tries. As measured on NX-OS 10.4: the line taken 0.5 s before
	// port49d was back, no SYN to port49d after it, four to the silent server, and eight tries refused without a packet to
	// port49d before the ninth got in.
	for name, c := range map[string]struct {
		before, dead int // SYNs to port49d between the stop and the line; tries the device refused by itself
		want         string
	}{
		"tried before the line, then eight refusals": {3, 8, "at try 9. Before that 8 tries were refused, 8 of them without port49d being asked|" +
			"While port49d was stopped (2.0s, until it was listening again) the device sent 3 SYNs to its address (172.100.100.1): 3 before `deadtime 1` was taken and none in the 0.5s after it, the last one 1.4s before port49d was back. It sent 4 SYNs to the silent server (172.100.100.253) in that time. " +
			"So the device had tried port49d and was refused (port49d was stopped); all of those SYNs were sent before the line was taken, none after it. After port49d was back, 8 tries were refused without a packet to port49d: in those tries the device did not ask it. That reads as the dead time at work, and it is a reading. The comparison is the note of the same state without the line: this note's name without `-deadtime1`."},
		"no try in the capture, and eight refusals": {0, 8, "While port49d was stopped (2.0s, until it was listening again) the device sent no SYN to its address (172.100.100.1), before or after `deadtime 1` was taken (0.5s before port49d was back). It sent 4 SYNs to the silent server (172.100.100.253) in that time. " +
			"So the capture does not show the device trying port49d while it was stopped. The 8 tries refused without a packet to port49d still show that it was not asking port49d then; what made it stop asking is not shown."},
		"no try in the capture, in at the first try": {0, 0, "before or after `deadtime 1` was taken (0.5s before port49d was back). It sent 4 SYNs to the silent server (172.100.100.253) in that time. " +
			"So the device did not try port49d while it was stopped, and this cell does not show how soon a dead server is taken back."},
		// How long the first try took is this machine's own time, so it is not compared.
		"tried before the line, in at the first try": {3, 0, "So the device had tried port49d and was refused (port49d was stopped); all of those SYNs were sent before the line was taken, none after it. It let the first try in after |s, and no try was refused without a packet to port49d. That says nothing about the dead time if the last SYN to port49d was sent longer before the return than the dead time, one minute; here it was 1.4s."},
		// A try that port49 refused, with its record, is no try "refused without a packet": the user got in at try 2, so the
		// cell must not say the first try was let in.
		"tried before the line, port49 refused the first try": {3, -1, "So the device had tried port49d and was refused (port49d was stopped); all of those SYNs were sent before the line was taken, none after it. No try was refused without a packet to port49d, so nothing here shows the device keeping away from port49d after its return."},
	} {
		t.Run("the option: "+name, func(t *testing.T) {
			x, d := env(t, l103First)
			if d.deadTries = c.dead; c.dead < 0 {
				d.deadTries, d.denyTries = 0, 1
			}
			l := x.e.l
			l.daemonBack = time.Now().Truncate(time.Millisecond)
			l.daemonStopped = l.daemonBack.Add(-2 * time.Second)
			x.deadtime, x.deadtimeShown, x.deadtimeAt = true, true, l.daemonBack.Add(-500*time.Millisecond)
			x.flush = func() {
				a := x.e.l.p.addr
				var own []l103Packet
				for i := 0; i < c.before; i++ {
					own = append(own, l103Packet{a, l103Healthy, tcpSYN})
				}
				silent := []l103Packet{{a, l103Silent[0], tcpSYN}, {a, l103Silent[0], tcpSYN}, {a, l103Silent[0], tcpSYN}, {a, l103Silent[0], tcpSYN}}
				x.e.l.capAbs = l103Join(t, l103PcapAt(t, l.daemonBack.Add(-400*time.Millisecond), 50*time.Millisecond, silent),
					l103PcapAt(t, l.daemonBack.Add(-1600*time.Millisecond), 100*time.Millisecond, own))
			}
			x.run()
			h0 := l103Cell(t, x, "H0")
			for _, part := range strings.Split(c.want, "|") {
				if !strings.Contains(h0.observation, part) {
					t.Errorf("H0 lacks %q:\n%s", part, h0.observation)
				}
			}
		})
	}
	// Only "unable to authenticate" is the device's answer to a login. A reset, an EOF or a timeout has no record at port49
	// either, and says nothing about port49d: it is counted apart and named.
	t.Run("two tries reset and one refused", func(t *testing.T) {
		x, d := env(t, l103First)
		d.resetTries, d.deadTries = 2, 1
		if problems := x.run(); len(problems) != 0 {
			t.Fatalf("problems: %v", problems)
		}
		c := l103Cell(t, x, "H0")
		if c.verdict != "OBSERVED" || !strings.Contains(c.observation, "at try 4. Before that 1 try was refused, 1 of them without port49d being asked") ||
			!strings.Contains(c.observation, "2 tries ended another way (reset: 2)") || !strings.Contains(c.observation, "not the device's answer to the login") {
			t.Errorf("H0: %+v", c)
		}
		if strings.Count(c.evidence, "ended with no answer to the login after") != 2 || strings.Count(c.evidence, "refused after") != 1 {
			t.Errorf("H0's evidence: %s", c.evidence)
		}
		if !strings.Contains(strings.Join(x.e.n.facts, "\n"), "H1 to H3 ran after H0's tries: the first of them was dialled ") {
			t.Error("the note does not say when H1 to H3 ran")
		}
	})
	// The first try is made before anything else that takes time, so that its time is from port49d's return.
	t.Run("the first try comes before the check of the silent addresses", func(t *testing.T) {
		x, d := env(t, l103First)
		dialsBeforeTry := -1
		dials := 0
		l103Dial = func(string) error { dials++; return l103TimedOut }
		login := x.login
		x.login = func() (string, string) {
			if dialsBeforeTry < 0 {
				dialsBeforeTry = dials
			}
			return login()
		}
		_ = d
		x.run()
		if dialsBeforeTry != 0 {
			t.Errorf("%d checks of a silent address were made before the first try", dialsBeforeTry)
		}
	})
	// Nobody in is a result only if the silent server was one throughout: the same checks as after the sessions.
	for name, breakIt := range map[string]func(x *l103Run){
		"nobody gets in and the silent address is gone": func(x *l103Run) {
			n := 0
			l103Dial = func(string) error {
				if n++; n >= 1 {
					return syscall.EHOSTUNREACH
				}
				return l103TimedOut
			}
		},
		"nobody gets in and a packet came from the silent address": func(x *l103Run) {
			x.flush = func() {
				x.e.l.capAbs = l103Pcap(t, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}, {l103Silent[0], x.e.l.p.addr, tcpSYN | tcpACK}})
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			x, d := env(t, l103First)
			d.deadTries = 1000
			x.flush = func() { x.e.l.capAbs = l103Pcap(t, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}}) }
			breakIt(x)
			if problems := x.run(); len(problems) == 0 || l103Cell(t, x, "H0").verdict != "NOT MEASURED" {
				t.Errorf("problems %v, H0 %+v", problems, l103Cell(t, x, "H0"))
			}
		})
	}
	t.Run("nobody gets in", func(t *testing.T) {
		x, d := env(t, l103First)
		d.deadTries = 1000
		x.flush = func() { x.e.l.capAbs = l103Pcap(t, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}}) }
		problems := x.run()
		if len(problems) == 0 || len(x.sess) != 0 {
			t.Errorf("problems %v, %d sessions", problems, len(x.sess))
		}
		if c := l103Cell(t, x, "H0"); c.verdict != "OBSERVED" || !strings.Contains(c.observation, "no port49 user got in") || !strings.Contains(c.observation, "without port49d being asked") {
			t.Errorf("H0: %+v", c)
		}
		for _, id := range []string{"H1", "H2", "H3"} {
			if c := l103Cell(t, x, id); c.verdict != "NOT MEASURED" || !strings.Contains(c.observation, "no port49 user got in") {
				t.Errorf("cell %s: %+v", id, c)
			}
		}
	})
	t.Run("a silent server that did not stay unmeasures it too", func(t *testing.T) {
		x, _ := env(t, l103First)
		n := 0
		l103Dial = func(string) error {
			if n++; n >= 3 {
				return syscall.EHOSTUNREACH
			}
			return l103TimedOut
		}
		if problems := x.run(); len(problems) == 0 || l103Cell(t, x, "H0").verdict != "NOT MEASURED" {
			t.Errorf("problems %v, H0 %+v", problems, l103Cell(t, x, "H0"))
		}
	})
	t.Run("not with both silent", func(t *testing.T) {
		x, d := env(t, l103Both)
		d.record = false
		if problems := x.run(); len(problems) != 0 {
			t.Fatalf("problems: %v", problems)
		}
		for _, c := range x.e.n.cells {
			if c.id == "H0" {
				t.Error("a cell H0 with both servers silent")
			}
		}
		if d.tries != 0 || len(x.e.n.cells) != 2 {
			t.Errorf("%d logins of a port49 user, %d cells", d.tries, len(x.e.n.cells))
		}
	})
}

// The wait for a quiet device looks at the capture some seconds before the first login is dialled. What the note says about
// the 15 s before the first login is counted once, from the finished capture: a device that sent SYNs in that time is not
// said to have gone quiet.
func TestL103TheNoteSaysOneThingAboutTheTimeBeforeTheFirstLogin(t *testing.T) {
	x, d := l103StateEnv(t, "iosxe", l103Both)
	d.wait = 300 * time.Millisecond
	x.quietly = func(from, to time.Time) (int, error) { return 0, nil } // the look of the wait sees none
	x.flush = func() {
		a := x.e.l.p.addr
		x.e.l.capAbs = l103PcapAt(t, x.sess[0].At.Add(-100*time.Millisecond), 10*time.Millisecond, []l103Packet{{a, l103Silent[0], tcpSYN}, {a, l103Silent[1], tcpSYN}, {a, l103Silent[0], tcpSYN}})
	}
	x.run()
	facts := strings.Join(x.e.n.facts, "\n")
	if strings.Contains(facts, "until the capture had held no SYN") {
		t.Error("the note says the device went quiet")
	}
	if !strings.Contains(facts, "the finished capture holds 3 SYNs") || !strings.Contains(facts, "the device sent 3 SYNs") {
		t.Errorf("the note does not say what the finished capture holds:\n%s", facts)
	}
	if c := l103Cell(t, x, "N1"); !strings.Contains(c.observation, "the device never went quiet") {
		t.Errorf("N1 is not judged as on a busy device: %+v", c)
	}
}

// A lab option for NX-OS only: the shipped file plus `deadtime 1` in the group, in its own note. The shipped file has no such
// line, and the note says so first. The line counts as set only when the device prints it back in the group.
func TestL103TheNXOSDeadtimeOption(t *testing.T) {
	rows, _, _ := selectPlatforms("nxos")
	nx := rows[0]
	if got := l103NoteName(nx, l103First, 0, true); got != "L103-first-silent-cisco_nxos-deadtime1.md" {
		t.Errorf("note name %q", got)
	}
	if got := l103NoteName(nx, l103Both, 2, true); got != "L103-both-silent-cisco_nxos-deadtime1-run2.md" {
		t.Errorf("note name of a repeat %q", got)
	}
	for in, want := range map[string]bool{"": false, "1": true} {
		if got, err := l103DeadtimeOf(in, nx); err != nil || got != want {
			t.Errorf("%q on NX-OS: %v %v", in, got, err)
		}
	}
	if _, err := l103DeadtimeOf("2", nx); err == nil {
		t.Error("a dead time other than 1 was taken")
	}
	eos, _, _ := selectPlatforms("eos")
	if _, err := l103DeadtimeOf("1", eos[0]); err == nil {
		t.Error("the option was taken on EOS")
	}
	group := func(extra string) string {
		return "aaa group server tacacs+ port49 \n  server " + l103Silent[0] + " \n  server " + l103Healthy + " \n" + extra + "  use-vrf management\n"
	}
	env := func(t *testing.T, shown string) (*l103Run, *[]string) {
		x, d := l103StateEnv(t, "nxos", l103First)
		d.wait, d.record, d.refuseBreakglass = 20*time.Millisecond, true, true
		x.deadtime = true
		var typed []string
		x.config = func(_ *cliConn, lines []string) error { typed = append(typed, lines...); return nil }
		x.show = func(*cliConn, string) (string, error) { return shown, nil }
		x.flush = func() {
			x.e.l.capAbs = l103PcapAt(t, x.sess[0].At.Add(-3*time.Second), time.Second, []l103Packet{{x.e.l.p.addr, l103Silent[0], tcpSYN}, {x.e.l.p.addr, l103Silent[0], tcpSYN}})
		}
		return x, &typed
	}
	t.Run("set and printed back", func(t *testing.T) {
		x, typed := env(t, group("  deadtime 1 \n"))
		if err := x.afterLoad(nil); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(*typed, []string{"aaa group server tacacs+ port49", "deadtime 1", "exit"}) {
			t.Errorf("typed %q", *typed)
		}
		if problems := x.run(); len(problems) != 0 {
			t.Fatalf("problems: %v", problems)
		}
		first := x.e.n.facts[0]
		if !strings.Contains(first, "not the file as shipped") || !strings.Contains(first, "`deadtime 1`") || strings.Contains(first, "no dead time was set") {
			t.Errorf("the note's first sentence: %s", first)
		}
		if c := l103Cell(t, x, "H1"); c.verdict != "OBSERVED" {
			t.Errorf("H1: %+v", c)
		}
	})
	for name, shown := range map[string]string{"not printed back": group(""), "another value printed back": group("  deadtime 10 \n")} {
		t.Run(name, func(t *testing.T) {
			x, _ := env(t, shown)
			_ = x.afterLoad(nil)
			problems := x.run()
			if len(problems) == 0 || len(x.sess) != 0 {
				t.Errorf("problems %v, %d sessions", problems, len(x.sess))
			}
			for _, id := range []string{"H0", "H1", "H2", "H3"} {
				if c := l103Cell(t, x, id); c.verdict != "NOT MEASURED" || !strings.Contains(c.observation, "`deadtime 1`") {
					t.Errorf("cell %s: %+v", id, c)
				}
			}
			// What the device did print for the group is in the note, the group alone, for the lab owner to read.
			if facts := strings.Join(x.e.n.facts, "\n"); !strings.Contains(facts, "The group as the device printed it back: aaa group server tacacs+ port49 / server 172.100.100.253 / server 172.100.100.1 /") || !strings.Contains(facts, "use-vrf management") {
				t.Errorf("the note does not show the group:\n%s", facts)
			}
		})
	}
	t.Run("the device refuses the line", func(t *testing.T) {
		x, _ := env(t, group(""))
		x.config = func(*cliConn, []string) error { return errors.New("% Invalid command: the device's own words") }
		_ = x.afterLoad(nil)
		if problems := x.run(); len(problems) == 0 || strings.Contains(l103Cell(t, x, "H1").observation, "own words") {
			t.Errorf("problems %v, H1 %+v", problems, l103Cell(t, x, "H1"))
		}
	})
	t.Run("without the option nothing is typed", func(t *testing.T) {
		x, typed := env(t, group(""))
		x.deadtime = false
		_ = x.afterLoad(nil)
		if len(*typed) != 0 || !strings.Contains(func() string { x.run(); return x.e.n.facts[0] }(), "no dead time was set") {
			t.Errorf("typed %q", *typed)
		}
	})
}

// The group printed back goes into a note only line by line from a short list of harmless kinds. Any other line is not shown,
// so that no key can reach the note whatever the device prints.
func TestL103TheGroupInTheNoteIsAnAllowlist(t *testing.T) {
	word := "w" + strconv.FormatInt(time.Now().UnixNano(), 36)
	shown := "nx1# show running-config | section \"aaa group server\"\naaa group server tacacs+ port49 \n  server 172.100.100.253 \n  deadtime 10 \n  " +
		strings.Join([]string{"password", "7", word}, " ") + " \n  use-vrf management\n  source-interface mgmt0\n  something " + word + "\naaa group server radius other\n  server 10.0.0.1\nnx1# "
	got := l103GroupOf(shown)
	want := "aaa group server tacacs+ port49 / server 172.100.100.253 / deadtime 10 / (one more line, not shown) / use-vrf management / source-interface mgmt0 / (one more line, not shown)"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if strings.Contains(got, word) || strings.Contains(got, "radius") {
		t.Error("a line outside the list, or another group, is in it")
	}
	if l103GroupOf("nx1# \n") != "" {
		t.Error("a group where none was printed")
	}
}
