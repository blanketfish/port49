//go:build lab

package lab

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The waits of the login after an inventory change. A test of the harness shortens them; a real run never does.
var (
	l98LoginStep   = 15 * time.Second // each step of one try: the TCP connection, the handshake, each request that opens the session, the prompt
	l98LoginEvery  = 10 * time.Second // between two tries
	l98LoginWindow = 3 * time.Minute  // from the first try
	l98StatGap     = time.Second      // between the two readings of the processes' CPU time
)

// countConn counts the bytes the router sent, so that "no banner" can be told from a handshake that began.
type countConn struct {
	net.Conn
	read atomic.Int64
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

// l98SSHStaged opens an SSH CLI as user and says which step failed. Every step has its own time limit: lab.sshCLIRows clears
// the deadline after the login, so opening the session, asking for a terminal and starting the shell could wait for ever on a
// router that is busy. node is the prompt looked for.
func l98SSHStaged(hostport, user, pw, node string, per time.Duration) (*cliConn, string, error) {
	nc, err := net.DialTimeout("tcp", hostport, per)
	if err != nil {
		return nil, l98StageTCP, err
	}
	cc := &countConn{Conn: nc}
	_ = cc.SetDeadline(time.Now().Add(per))
	cfg := labSSHConfig(user, pw)
	cfg.Timeout = per
	sc, chans, reqs, err := ssh.NewClientConn(cc, hostport, cfg)
	if err != nil {
		nc.Close()
		switch {
		case cc.read.Load() == 0:
			return nil, l98StageBanner, err
		case strings.Contains(strings.ToLower(err.Error()), "unable to authenticate"):
			return nil, l98StageLogin, err
		}
		return nil, l98StageHandshake, err
	}
	_ = cc.SetDeadline(time.Time{})
	client := ssh.NewClient(sc, chans, reqs)
	limit := func(what string, fn func() error) error {
		res := make(chan error, 1)
		go func() { res <- fn() }()
		select {
		case err := <-res:
			return err
		case <-time.After(per):
			client.Close() // lets the waiting call return
			return fmt.Errorf("%s: no answer within %s", what, per)
		}
	}
	var s *ssh.Session
	if err := limit("opening the session", func() (err error) { s, err = client.NewSession(); return }); err != nil {
		client.Close()
		return nil, l98StageSession, err
	}
	if err := limit("asking for a terminal", func() error {
		return s.RequestPty("vt100", 200, 200, ssh.TerminalModes{ssh.ECHO: 0})
	}); err != nil {
		client.Close()
		return nil, l98StageSession, err
	}
	in, err := s.StdinPipe()
	if err != nil {
		client.Close()
		return nil, l98StageSession, err
	}
	buf := &syncBuf{}
	s.Stdout, s.Stderr = buf, buf
	if err := limit("starting the shell", s.Shell); err != nil {
		client.Close()
		return nil, l98StageSession, err
	}
	done := make(chan struct{})
	go func() { s.Wait(); close(done) }()
	c := &cliConn{name: "SSH CLI as " + user, in: in, out: buf, done: done, prompt: node + "#", close: func() { in.Close(); s.Close(); client.Close() }}
	if _, err := c.expect(per, node+">", node+"#"); err != nil {
		c.Close()
		return nil, l98StagePrompt, err
	}
	return c, "", nil
}

// l98LoginRun is the retry loop of one login: try, write down each failure, wait, try again until the window is over.
type l98LoginRun struct {
	Try           func() (*cliConn, string, error)
	Sleep         func(time.Duration)
	Every, Window time.Duration
	// OnFail runs after each failed try; first is true for the first failure of the run. OnDone runs for the try that worked,
	// only when an earlier one failed.
	OnFail func(t l98LoginTry, first bool)
	OnDone func(t l98LoginTry)
}

// l98LoginLoop makes the tries. A try that works on the first go leaves no trace: nothing is written for it.
func l98LoginLoop(r l98LoginRun) (*cliConn, []l98LoginTry, error) {
	var tries []l98LoginTry
	start := time.Now()
	// The window is the time of the tries and of the waits between them, not of what OnFail does (the console is asked there,
	// and each answer may take a minute): one slow answer must not leave one or two tries.
	var spent time.Duration
	for n := 1; ; n++ {
		t0 := time.Now()
		c, stage, err := r.Try()
		t := l98LoginTry{N: n, At: t0.Sub(start), Took: time.Since(t0), Stage: stage}
		if err != nil {
			t.Err = oneLineWords(err.Error())
		}
		tries = append(tries, t)
		if err == nil {
			if n > 1 && r.OnDone != nil {
				r.OnDone(t)
			}
			return c, tries, nil
		}
		spent += t.Took
		if r.OnFail != nil {
			r.OnFail(t, n == 1)
		}
		if spent >= r.Window {
			return nil, tries, fmt.Errorf("no SSH session in %s of tries and %d tries: the last failed at step %s", r.Window, n, stage)
		}
		r.Sleep(r.Every)
		spent += r.Every
	}
}

// TestL98A2 runs cells A, A1 and A2 on one image, for the comparison that tells why a login after the inventory change did not
// work: it is repeated, and with PORT49_L98_NO_SAVE=1 it leaves A1's save check out. Its note is a partial run's: it goes to
// the temp dir, every cell is OBSERVED, and no row says L98. PORT49_L98_A2_RUN=<tag> names the note, so three runs keep three.
//
//	PORT49_LAB_PLATFORMS=iosxe1718 PORT49_L98_NO_SAVE=1 PORT49_L98_A2_RUN=2 go test -tags lab ./tests/lab -run '^TestL98A2$'
func TestL98A2(t *testing.T) {
	if err := labOccupyForRun(labLockPath, "TestL98A2 pid "+strconv.Itoa(os.Getpid())); err != nil {
		t.Fatal(err)
	}
	if err := labGuardAt(l66StopSentinel, "/", l66DiskFloorMB); err != nil {
		t.Fatalf("%v", err)
	}
	if out, err := exec.Command("docker", "ps", "--filter", "label=containerlab", "--format", "{{.Names}}").Output(); err != nil {
		t.Fatalf("INVALID: docker ps: %v", err)
	} else if s := strings.TrimSpace(string(out)); s != "" {
		t.Fatalf("a containerlab topology is already up (%s): the lab is single-occupant", strings.ReplaceAll(s, "\n", ", "))
	}
	sel, _, err := platformSelection()
	if err != nil {
		t.Fatal(err)
	}
	var chosen []platform
	for _, p := range sel {
		if _, ok := l98Notes[p.sel]; ok {
			chosen = append(chosen, p)
		}
	}
	if len(chosen) != 1 {
		t.Fatalf("INVALID: this runs one image at a time; the selection names %d of eos, iosxe, iosxe1718 (PORT49_LAB_PLATFORMS=<one of them>)", len(chosen))
	}
	if os.Getenv("PORT49_L88_TLS") != "" {
		t.Fatal("INVALID: L98 is plain TCP (unset PORT49_L88_TLS)")
	}
	t.Setenv("PORT49_L88_CELLS", "A,A1,A2") // the note of a filtered run goes to the temp dir, never to results/
	v, e, l := l98Prepare(t, chosen[0])
	p := l.p
	labsMu.Lock()
	labs[p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	tag := "a2"
	v.noSave = os.Getenv("PORT49_L98_NO_SAVE") != ""
	if v.noSave {
		tag += "-nosave"
	}
	if r := os.Getenv("PORT49_L98_A2_RUN"); r != "" {
		tag += "-" + r
	}
	e.n.id, e.noteName = "L98-"+tag, strings.Replace(l98Notes[p.sel], "L98-", "L98-"+tag+"-", 1)
	v.only = map[string]bool{"A": true, "A1": true, "A2": true}
	v.n.facts = nil
	v.n.fact("This is a partial run, not L98's result: it ran cells A, A1 and A2 only, on " + p.sel + ", to find why the login after the inventory change in A2 did not work on 17.18. No row of the register rests on it. " +
		map[bool]string{true: "A1's save check was left out of this run.", false: "A1's save check was run, as in L98."}[v.noSave])
	v.n.fact("Changing the inventory under a running port49d: no reload of a running port49d is measured here. The harness writes the inventory file, stops port49d cleanly and starts it again on the same config, and waits until it listens and its own log names the number of devices the file holds.")
	stopCap := l.capture(t, l98CaptureName(p.sel)+"-"+tag)
	e.n.capture(l.evidencePath)
	defer stopCap()
	v.keepTag = "-" + tag
	v.run()
	v.finishPartial(tag)
	e.finish()
}

// finishPartial writes the rows of a partial run (TestL98A2): one row per cell that ran, graded as the cell is graded (a partial
// run has no control, so no cell waits on one), and a last row named for the run, never L98. No cell is "not measured" for
// want of a cell that was not asked for, and nothing here is the result of L98.
func (v *l98Env) finishPartial(tag string) {
	run := l98Run{Platform: v.sel, Cells: v.cells, Partial: true}
	for _, o := range v.cells {
		c := gradeL98Cell(o, run)
		// Every row of a partial run is OBSERVED, whatever the cell graded to: the sentence says what it was.
		v.n.cell(o.ID+" (partial run)", "OBSERVED", l98Sentence(o, c), l98LineTable(o))
	}
	v.n.cell("L98-"+tag, "OBSERVED", "a partial run of cells A, A1 and A2: it is not the result of L98 and closes nothing", "")
}

// sshHostPort is where the router's SSH is: a test of the harness points it at its own server.
func (v *l98Env) sshAddr() string {
	if v.sshHostPort != "" {
		return v.sshHostPort
	}
	return v.l.p.addr + ":22"
}

// stagedOpen is one SSH login in steps. A test of the harness that plays a router in memory sets v.openStaged; in a real run
// it is nil and the login goes to the router's SSH port.
func (v *l98Env) stagedOpen(user, pw string) (*cliConn, string, error) {
	if v.openStaged != nil {
		return v.openStaged(user, pw)
	}
	return l98SSHStaged(v.sshAddr(), user, pw, v.node, l98LoginStep)
}

// openDiagnosed is open() for the cells that follow an inventory change (B1, A2): break-glass over SSH, tried in steps with a
// time limit each, for up to three minutes. A login that works at once says nothing more than open() did. A try that fails is
// written down with its step, its time, the SSH client's words, and how busy the machine and the router were; on the first
// failure the console, which is still logged in, is asked what the router thinks of SSH.
func (v *l98Env) openDiagnosed(label string) (*cliConn, error) {
	c, _, err := l98LoginLoop(l98LoginRun{
		Try: func() (*cliConn, string, error) {
			return v.stagedOpen(breakglassUser, breakglassPassword)
		},
		Sleep:  time.Sleep,
		Every:  l98LoginEvery,
		Window: l98LoginWindow,
		OnFail: func(t l98LoginTry, first bool) {
			t.Err = v.x.say(t.Err)
			v.n.fact(l98LoginTryFact(label, t, v.loadWords()))
			if first {
				v.diagnoseOnConsole(label, t.Stage)
			}
		},
		OnDone: func(t l98LoginTry) { v.n.fact(l98LoginTryFact(label, t, v.loadWords())) },
	})
	if err != nil {
		return nil, err
	}
	return v.arrive(c)
}

// loadWords is the sentence about the lab machine and the router at this moment: the machine's load, the CPU time of the router's
// qemu process and of the largest other process, by program name only.
func (v *l98Env) loadWords() string {
	var l1, l5 string
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		l1, l5, _ = l98ParseLoadavg(string(raw))
	}
	root := 0
	if names, err := exec.Command("docker", "ps", "-a", "--filter", "name="+v.node, "--format", "{{.Names}}").Output(); err == nil {
		for _, n := range strings.Fields(string(names)) {
			if out, err := exec.Command("docker", "inspect", "-f", "{{.State.Pid}}", n).Output(); err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil && pid > 1 {
					root = pid
					break
				}
			}
		}
	}
	before := readProcs()
	time.Sleep(l98StatGap)
	after := readProcs()
	return l98LoadWords(l1, l5, l98CPUWords(before, after, l98StatGap, root))
}

func readProcs() map[int]l98Proc {
	out := map[int]l98Proc{}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		raw, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		if pid, p, ok := l98ParseProcStat(string(raw)); ok {
			out[pid] = p
		}
	}
	return out
}

// l98TypedConsole is the held console as a session whose lines end the way the console needs (IOS XE wants "\r"), sharing its
// transcript, so a command, its answer and the prompt are read as on SSH.
func l98TypedConsole(con *l96Console) *cliConn {
	cc := *con.cliConn
	cc.in = l98NLWriter{w: con.cliConn.in, nl: con.nl}
	return &cc
}

// l98NLWriter turns each newline the session types into the console's line ending.
type l98NLWriter struct {
	w  io.Writer
	nl string
}

func (n l98NLWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(n.w, strings.ReplaceAll(string(p), "\n", n.nl)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// diagnoseOnConsole asks the console that is still logged in what the router makes of SSH (IOS XE), then logs out and logs
// in there as break-glass and says what came of it; if the SSH login itself was refused, one more login is made with the AAA
// debug on, filtered as every other device debug is. The words go through the note's mask.
func (v *l98Env) diagnoseOnConsole(label, stage string) {
	if !v.xe {
		v.n.fact(label + ": the console was not asked about SSH (this check is for IOS XE).")
		return
	}
	if v.held == nil {
		v.n.fact(label + ": the console was not held, so it was not asked about SSH.")
		return
	}
	con := l98TypedConsole(v.held)
	v.x.curID = label
	ask := func() {
		for _, cmd := range []string{"terminal length 0", "show users", "show ssh", "show processes cpu sorted | exclude 0.00", "show logging | include SSH|SYS|AAA"} {
			from := len(con.transcript())
			if con.send(cmd) != nil {
				break
			}
			_, tail := l96WaitEnd(v.held, v.node, from, 60*time.Second)
			if cmd != "terminal length 0" {
				v.x.wordsMax(label+", the console, `"+cmd+"`", tail, 1500)
			}
		}
	}
	kind, _ := l96WaitEnd(v.held, v.node, 0, 5*time.Second)
	var step l98Step
	switch kind {
	case "#", ">":
		ask()
		// consoleStep logs out with `exit` on the console itself: no SSH is used while SSH is failing.
		step = v.consoleStep(label+", break-glass on the console after the SSH failure", breakglassUser, breakglassPassword)
	case "login":
		// The console stands at `Username:` (B1, after the lockout check). Log in there directly: a reset through an SSH
		// session would use the very SSH that is failing, with no limit on opening the session.
		v.n.fact(label + ": the console stood at the login prompt, so break-glass logged in there directly, with no SSH session used, and the console was asked then.")
		v.resetOK, v.resetOKByCaller = true, true
		step = v.consoleStep(label+", break-glass on the console after the SSH failure", breakglassUser, breakglassPassword)
		if step.Result == "in" {
			ask()
		}
	default:
		v.n.fact(label + ": the console was not at a prompt (it showed " + strconv.Quote(kind) + "), so it was not asked about SSH.")
		return
	}
	v.n.fact(fmt.Sprintf("%s: break-glass on the console after the SSH failure: %s. The three minutes of login tries stopped while the console was asked and start again after.", label, l98StepWords(step)))
	if stage != l98StageLogin || step.Result != "in" {
		return
	}
	// The router refused the login itself: what AAA says about one more try.
	filter := deviceDebugFilter{Platform: "iosxe_aaa", Secrets: func() []string { return withRunSecrets(v.n.secrets) }}
	typer := l98TypedConsole(v.held)
	prompt := v.node + "#"
	typer.prompt = prompt
	run := func(cmd string) (string, error) {
		wait, _ := ddArmWait("iosxe", cmd, false, prompt)
		return typer.sendExpect(cmd, 60*time.Second, wait...)
	}
	v.n.fact(label + ": the debug capture runs `clear logging` first, so the router's own log was emptied here, after `show logging` above had read it.")
	kept, err := captureDeviceDebug(filter, run, func() error {
		_, st, err := v.stagedOpen(breakglassUser, breakglassPassword)
		v.n.fact(fmt.Sprintf("%s: one more SSH login with the AAA debug on: step %q.", label, st))
		return err
	})
	v.x.wordsMax(label+", `debug aaa authentication` during one more login, filtered", string(kept), 2500)
	if err != nil {
		v.n.fact(label + ": the debug capture ended with an error: " + v.x.say(err.Error()))
	}
}
