//go:build lab

package lab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

const l106Claim = "How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` " +
	"lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with " +
	"port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's " +
	"survive, and which of a user's two sessions the command closes (spec §15 L106)."

// TestL106 runs L106. Junos rows run under eachPlatform; SR Linux is an opt-in row and runs alone
// (PORT49_LAB_PLATFORMS=srlinux), as TestL76 does.
func TestL106(t *testing.T) {
	sel, _, err := platformSelection()
	if err != nil {
		t.Fatal(err)
	}
	if len(sel) == 1 && sel[0].sel == l76Sel {
		if err := labOccupyForRun(labLockPath, fmt.Sprintf("TestL106 pid %d", os.Getpid())); err != nil {
			t.Fatalf("INVALID: %v", err)
		}
		if err := labGuardAt(l66StopSentinel, "/", l66DiskFloorMB); err != nil {
			t.Fatalf("INVALID: %v", err)
		}
		if out, err := exec.Command("docker", "ps", "--filter", "label=containerlab", "--format", "{{.Names}}").Output(); err != nil {
			t.Fatalf("INVALID: docker ps: %v", err)
		} else if s := strings.TrimSpace(string(out)); s != "" {
			t.Fatalf("INVALID: a containerlab topology is already up (%s): the lab is single-occupant", strings.ReplaceAll(s, "\n", ", "))
		}
		eachOptInPlatform(t, l106Run1)
		return
	}
	eachPlatform(t, func(t *testing.T, l *lab) {
		if !strings.HasPrefix(l.p.name, "juniper_") {
			t.Skip("L106 is measured on the Junos images and SR Linux")
		}
		l106Run1(t, l)
	})
}

// l106Cmd types cmd at sh and returns its output once the device is done. On Junos that is the next
// prompt. SR Linux redraws the prompt with every keystroke, so a prompt in the transcript proves
// nothing; there the output counts as done when it has been quiet for a second.
func l106Cmd(l *lab, sh *labShell, cmd string, per time.Duration) (out string, took time.Duration, ended bool, err error) {
	if strings.HasPrefix(l.p.name, "juniper_") {
		return sh.runOrEnd(cmd, per)
	}
	from := len(sh.c.transcript())
	t0 := time.Now()
	if err := sh.c.send(cmd); err != nil && sh.ended() {
		return "", time.Since(t0), true, nil
	}
	last, lastAt := from, time.Now()
	for {
		s := sh.c.transcript()
		if len(s) != last {
			last, lastAt = len(s), time.Now()
		}
		switch {
		case sh.ended():
			return s[min(from, len(s)):], time.Since(t0), true, nil
		case time.Since(lastAt) >= time.Second:
			return s[min(from, len(s)):], time.Since(t0) - time.Second, false, nil
		case time.Since(t0) >= per:
			return s[min(from, len(s)):], time.Since(t0), false, fmt.Errorf("the output did not settle within %s", per)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// l106Alive says whether sh still runs `show version` and prints its answer, and what it printed.
func l106Alive(l *lab, sh *labShell) (bool, string) {
	out, _, ended, err := l106Cmd(l, sh, "show version", 30*time.Second)
	c := l106Clean(out)
	if ended {
		return false, "the session ended"
	}
	if err != nil {
		return false, "no answer: " + err.Error()
	}
	marker := func(s string) bool { return strings.Contains(s, "Software Version") || strings.Contains(s, "Junos:") }
	ok := marker(out)
	// A slow answer is still an answer: give it 20 s more before calling the session dead.
	for end := time.Now().Add(20 * time.Second); !ok && !sh.ended() && time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		tr := sh.c.transcript()
		if i := strings.LastIndex(tr, "show version"); i >= 0 && marker(tr[i:]) {
			ok, out = true, tr[i:]
			c = l106Clean(out) + " (late)"
		}
	}
	c = strings.Join(strings.Fields(c), " ")
	if len(c) > 500 {
		c = c[:500] + "..."
	}
	return ok, c
}

// l106Watch waits up to d from t0 for sh's channel to end; then it asks the SSH connection with a
// keepalive every 2 s for up to 10 s whether it is still there.
func l106Watch(sh *labShell, t0 time.Time, d time.Duration) l106Closed {
	for time.Now().Before(t0.Add(d)) {
		if sh.ended() {
			c := l106Closed{Ended: true, After: time.Since(t0)}
			for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Second) {
				if sh.c.keepalive == nil || sh.c.keepalive(5*time.Second) != nil {
					c.TransportDown, c.TransportAfter = true, time.Since(t0)
					break
				}
			}
			return c
		}
		time.Sleep(200 * time.Millisecond)
	}
	return l106Closed{}
}

// l106Help types text and a `?` at sh without a newline, reads what the device offers, and clears the line.
func l106Help(sh *labShell, text string) string {
	out, err := sh.c.sendKeysExpect(text+" ?", 3*time.Second, "\x00never")
	_ = err // the wait only lets the screen settle
	sh.c.sendKeysExpect(strings.Repeat("\x7f", len(text)+2), time.Second, "\x00never")
	return l106Clean(out)
}

func l106Run1(t *testing.T, l *lab) {
	l.guardClosed(t, "L106")
	junos := strings.HasPrefix(l.p.name, "juniper_")
	var notes []string
	note := func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) }
	run := l106Run{Platform: l.p.name}

	if junos {
		// The three people share the template user `remote` (p49-readonly), which cannot run `request
		// system logout`. The lab gives the template the super-user class for this entry only.
		l.junosConfigureAdmin(t, []string{"set system login user remote class super-user"})
		defer l.junosConfigureAdmin(t, []string{"set system login user remote class p49-readonly"})
		note("lab scaffolding: `set system login user remote class super-user` for the run (the template is p49-readonly otherwise), put back after")
	}

	pki := filepath.Join(root, slicePKIDir)
	if err := testpki.WriteLabWith(pki, sliceEmail, []string{oncallEmail, peerEmail, similarEmail}, time.Now()); err != nil {
		t.Fatal(err)
	}
	brokerYAML, err := os.ReadFile(filepath.Join(root, "tests", "lab", "slice", "broker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	brokerYAML = []byte(strings.Replace(string(brokerYAML), "tests/lab/slice/policy.yaml", "tests/lab/slice/close-policy.yaml", 1))
	piv, roots := adminTouchRoots(t, filepath.Join(root, "tests", "lab", "logs", "l106-pki"))
	touchYAML, err := withAdminTouch(string(brokerYAML), roots)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := l.derivedConfig("l106", platformSessionAttributes[l.p.name], touchYAML)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.stopDaemon(); err != nil {
		t.Fatal(err)
	}
	if err := l.startDaemonWith(cfg, true); err != nil {
		t.Fatalf("port49d would not start with the broker: %v", err)
	}
	l.cfgOverride = cfg
	defer func() {
		l.cfgOverride = ""
		if err := l.stopDaemon(); err != nil {
			t.Errorf("could not stop the L106 daemon: %v", err)
			return
		}
		std, err := l.configPath()
		if err != nil {
			t.Fatalf("derive this platform's daemon config: %v", err)
		}
		if err := l.startDaemonWith(std, true); err != nil {
			t.Fatalf("could not put port49d back on the lab config: %v", err)
		}
	}()
	if err := l.awaitTACACS(); err != nil {
		t.Fatal(err)
	}
	stop := l.capture(t, "L106")
	defer stop()
	off := l.mark()

	caCert := filepath.Join(pki, testpki.LabCA)
	bobCert, bobKey := testpki.LabClientFiles(oncallEmail)
	carolCert, carolKey := testpki.LabClientFiles(peerEmail)
	bobAdmin := startLabAdmin(t, piv, sliceBrokerURL, caCert, filepath.Join(pki, bobCert), filepath.Join(pki, bobKey))
	bobSock, _, stopBob := personAgent(t, bobCert, bobKey)
	defer stopBob()
	carolSock, _, stopCarol := personAgent(t, carolCert, carolKey)
	defer stopCarol()
	daveCert, daveKey := testpki.LabClientFiles(similarEmail)
	daveSock, _, stopDave := personAgent(t, daveCert, daveKey)
	defer stopDave()
	aliceSock, alicePID, stopAlice := personAgent(t, testpki.LabClientCert, testpki.LabClientKey)
	defer stopAlice()

	login := func(user, sock string) *labShell {
		t.Helper()
		said, tok := l29Mint(sock, l.p.node)
		if tok == "" {
			t.Fatalf("INVALID: no credential for %s: %s", user, l106Clean(said))
		}
		sh, err := l.shell(user, tok)
		if err != nil {
			t.Fatalf("INVALID: SSH login as %s: %s\nrecords:%s", user, l106Err(err), summarize(l.recordsSince(off)))
		}
		t.Cleanup(sh.Close)
		return sh
	}
	listOf := func(sh *labShell) (out string) {
		if junos {
			out, _, _, _ = l106Cmd(l, sh, "show system users", 30*time.Second)
		} else {
			out, _, _, _ = l106Cmd(l, sh, "show system aaa authentication session", 30*time.Second)
		}
		return out
	}

	shB := login("slice02", bobSock)
	shC := login("slice03", carolSock)
	shD := login(l106Similar, daveSock)
	shA := login(sliceUser, aliceSock)
	before := listOf(shB)
	note("sessions before the revocation, as B sees them:\n\n```\n%s\n```", l106Clean(before))

	// (a)
	revText, revCode := bobAdmin.run("--principal", slicePrincipal)
	run.RevokeText = revText
	note("(a) `port49 revoke --principal %s` exit %d:\n\n```\n%s\n```", slicePrincipal, revCode, l106Clean(revText))
	var aSaid string
	run.ARunsAfterRevoke, aSaid = l106Alive(l, shA)
	note("(a) A's open session after the revocation runs `show version`: %v (%s)", run.ARunsAfterRevoke, aSaid)

	// (b)

	if junos {

		note("Junos help, B typed `request system logout ?`:\n\n```\n%s\n```", l106Help(shB, "request system logout"))
	} else {
		for _, h := range []string{"tools system disconnect", "tools system aaa authentication session " + l106First(l106Rows(before, sliceUser, "srlinux-cli")),
			"tools system aaa authentication session " + l106First(l106Rows(before, sliceUser, "sshd"))} {
			note("SR Linux help, B typed `%s ?`:\n\n```\n%s\n```", h, l106Help(shB, h))
		}
	}
	// closeA runs the platform's close commands from closer for user's login number idx in the
	// table listed (counting from 0, or from the end when idx is negative) and watches victim.
	// It returns the commands typed and what the client saw. On Junos the commands are alternatives
	// and the first that ends the session stops the search; on SR Linux they are steps, run one after
	// the other until the session's channel has ended. The SSH connection itself is only observed: OpenSSH's sshd leaves it up after the last channel closes and the ssh client closes it on exit.
	closeA := func(closer, victim *labShell, listed string, idx int, tag string) (cmds []string, c l106Closed) {
		if junos {
			for _, cmd := range l106Candidates(l.p.name, sliceUser, l106First(l106JunosTTYs(listed, sliceUser))) {
				t0 := time.Now()
				out, took, ended, err := l106Cmd(l, closer, cmd, 60*time.Second)
				note("%s: `%s` typed: back after %s (the closing session ended %v, err %v):\n\n```\n%s\n```", tag, cmd, took.Round(10*time.Millisecond), ended, err, l106Clean(out))
				cmds = append(cmds, cmd)
				c = l106Watch(victim, t0, 30*time.Second)
				if c.Ended {
					return cmds, c
				}
				note("%s: the session did not end within 30s of `%s`", tag, cmd)
				note("%s: sessions after:\n\n```\n%s\n```", tag, l106Clean(listOf(shB)))
				log, _, _, _ := l106Cmd(l, closer, "show log messages | last 40 | no-more", 30*time.Second)
				note("%s: `show log messages | last 40`:\n\n```\n%s\n```", tag, l106Clean(log))
			}
			return cmds, c
		}
		for _, st := range l106Steps {
			rows := l106Rows(listed, sliceUser, st.Service)
			i := idx
			if i < 0 {
				i = len(rows) + i
			}
			if i < 0 || i >= len(rows) {
				note("%s: no %s row number %d for the user in the table", tag, st.Service, idx)
				return cmds, c
			}
			cmd := l106StepCmd(st, rows[i])
			t0 := time.Now()
			out, took, ended, err := l106Cmd(l, closer, cmd, 60*time.Second)
			note("%s: `%s` typed: back after %s (the closing session ended %v, err %v):\n\n```\n%s\n```", tag, cmd, took.Round(10*time.Millisecond), ended, err, l106Clean(out))
			cmds = append(cmds, cmd)
			c = l106Watch(victim, t0, 40*time.Second)
			note("%s: after `%s`: the session's channel ended %v after %s; the SSH connection gone %v after %s", tag, cmd, c.Ended, c.After.Round(100*time.Millisecond), c.TransportDown, c.TransportAfter.Round(100*time.Millisecond))
			if c.Ended {
				return cmds, c
			}
			listed = listOf(closer)
		}
		return cmds, c
	}
	bCmds, bClosed := closeA(shB, shA, before, 0, "(b)")
	run.A = bClosed
	if len(bCmds) > 0 && bClosed.Ended {
		run.Cmd = strings.Join(bCmds, "; ")
	}
	nWorked := len(bCmds)
	note("(b) the sessions after:\n\n```\n%s\n```", l106Clean(listOf(shB)))
	var bAlive, cAlive bool
	var bSaid, cSaid string
	bAlive, bSaid = l106Alive(l, shB)
	cAlive, cSaid = l106Alive(l, shC)
	run.BSurvives = bAlive
	run.CStaysB = cAlive
	note("(b) after the close: B's session runs `show version`: %v (%s); C's: %v (%s)", bAlive, bSaid, cAlive, cSaid)

	// (c) A's agent is ended by the revocation; a mint is refused.
	gone := agentEnded(alicePID)
	said, tok := l29Mint(aliceSock, l.p.node)
	run.AReloginRefused = tok == ""
	note("(c) A's agent ended: %v; a mint for A after the close: %s", gone, l106Say(said))
	shA.Close()

	// (d) lift, then A has two sessions and C its one (C's is still open from the start).
	liftText, liftOK := bobAdmin.cli("--undo", "--principal", slicePrincipal)
	note("(d) lift: ok %v: %s", liftOK, l106Say(liftText))
	aliceSock2, _, stopAlice2 := personAgent(t, testpki.LabClientCert, testpki.LabClientKey)
	defer stopAlice2()
	shA1 := login(sliceUser, aliceSock2)
	shA2 := login(sliceUser, aliceSock2)
	mid := listOf(shB)
	note("(d) sessions with A's two and C's one:\n\n```\n%s\n```", l106Clean(mid))
	if run.Cmd != "" {
		if junos {
			note("(d) Junos help, B typed `request system logout user %s ?`:\n\n```\n%s\n```", sliceUser, l106Help(shB, "request system logout user "+sliceUser))
		}
		var dCmds []string
		dCmds, run.DA1 = closeA(shB, shA1, mid, 0, "(d)")
		run.DCmd = l106Last(dCmds)
		run.DA2 = l106Watch(shA2, time.Now(), 5*time.Second)
		if junos && !run.DA2.Ended {
			// What closes the rest of a user's sessions at once, as the help offers it.
			cmd := "request system logout user " + sliceUser + " all"
			t0 := time.Now()
			out, took, _, err := l106Cmd(l, shB, cmd, 60*time.Second)
			note("(d) `%s` typed: back after %s (err %v):\n\n```\n%s\n```", cmd, took.Round(10*time.Millisecond), err, l106Clean(out))
			run.DA2 = l106Watch(shA2, t0, 15*time.Second)
			if run.DA2.Ended {
				run.DRest = cmd
			}
			note("(d) after `%s`: A's other session ended %v after %s; C's still there: %v", cmd, run.DA2.Ended, run.DA2.After.Round(100*time.Millisecond), !shC.ended())
			if !run.DA2.Ended { // clean up for cell (e) by terminal
				if tt := l106JunosTTYs(listOf(shB), sliceUser); len(tt) > 0 {
					l106Cmd(l, shB, "request system logout terminal "+tt[0], 60*time.Second)
					l106Watch(shA2, time.Now(), 15*time.Second)
				}
			}
		}
		run.DC = l106Closed{Ended: shC.ended()}
		run.DCRuns, cSaid = l106Alive(l, shC)
		note("(d) after: A's first session %+v, A's second %+v, C's ended %v and runs `show version` %v (%s)", run.DA1, run.DA2, run.DC.Ended, run.DCRuns, cSaid)
		note("(d) sessions after:\n\n```\n%s\n```", l106Clean(listOf(shB)))
	}
	_ = shA1

	// (f) The connection that outlived the closed session: can A open a new channel on it? Each
	// round logs A in twice (this client, and a real OpenSSH with ControlMaster), revokes, closes
	// every session of A's with the documented command, and then tries new channels.
	fRound := func(tag string, only func(listed, procs string) []string) l106NewChan {
		n := l106NewChan{Tried: true}
		bobAdmin.cli("--undo", "--principal", slicePrincipal)
		sock, _, stopSock := personAgent(t, testpki.LabClientCert, testpki.LabClientKey)
		defer stopSock()
		goSh := login(sliceUser, sock)
		said, tok := l29Mint(sock, l.p.node)
		if tok == "" {
			t.Fatalf("INVALID: no credential for the OpenSSH login: %s", l106Say(said))
		}
		mux, err := l106StartMux(t, l, sliceUser, tok)
		if err != nil {
			t.Fatalf("INVALID: the OpenSSH login: %s", l106Err(err))
		}
		listed := listOf(shB)
		procs, form := "", ""
		if junos {
			// The first `match` that lists only A's login (slice01) and not the similar login (slice012).
			for _, q := range l106MatchForms {
				out, _, _, _ := l106Cmd(l, shB, q, 60*time.Second)
				note("%s: `%s` lists:\n\n```\n%s\n```", tag, q, l106Clean(out))
				if procs == "" || (form == "" && l106ListsOnly(out, sliceUser, l106Similar)) {
					procs = out
				}
				if form == "" && l106ListsOnly(out, sliceUser, l106Similar) {
					form = q
				}
			}
			if form != "" && run.MatchForm == "" {
				run.MatchForm = form
			}
			note("%s: the form that lists only %s's login and not %s's: %q", tag, sliceUser, l106Similar, form)
		}
		note("%s: sessions with A's two new logins (this client and OpenSSH):\n\n```\n%s\n```", tag, l106Clean(listed))
		if junos {
			for _, h := range []string{"request system process", "request system process terminate", "show system processes"} {
				note("%s: Junos help, B typed `%s ?`:\n\n```\n%s\n```", tag, h, l106Help(shB, h))
			}
			note("%s: Junos help, B typed `start shell ?`:\n\n```\n%s\n```", tag, l106Help(shB, "start shell"))
			for _, q := range []string{`start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`, "show system connections | match 172.100.100.1"} {
				ps, _, _, _ := l106Cmd(l, shB, q, 60*time.Second)
				note("%s: `%s`:\n\n```\n%s\n```", tag, q, l106Clean(ps))
			}
		}
		rev, rcode := bobAdmin.run("--principal", slicePrincipal)
		note("%s: B revoked A (exit %d): %s", tag, rcode, l106Say(firstLine(rev)))
		// The documented command, for every session of A's.
		t0 := time.Now()
		var cmds []string
		if junos {
			cmds = []string{"request system logout user " + sliceUser + " all"}
		} else {
			for _, id := range l106Rows(listed, sliceUser, l106Steps[0].Service) {
				cmds = append(cmds, l106StepCmd(l106Steps[0], id))
			}
		}
		if only != nil { // a fix plan replaces the documented command with its own
			cmds = only(listed, procs)
		}
		for _, cmd := range cmds {
			out, took, _, err := l106Cmd(l, shB, cmd, 60*time.Second)
			note("%s: B typed `%s`: back after %s (err %v):\n\n```\n%s\n```", tag, cmd, took.Round(10*time.Millisecond), err, l106Clean(out))
		}
		c := l106Watch(goSh, t0, 40*time.Second)
		muxEnded := false
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if muxEnded = mux.ended(); muxEnded {
				break
			}
		}
		// The same listing again: nothing of A's may be left in it.
		if junos {
			q := form
			if q == "" {
				q = l106ProcsQuery
			}
			after, _, _, _ := l106Cmd(l, shB, q, 60*time.Second)
			n.LeftAfter = len(l106PrivPids(after, sliceUser))
			note("%s: the listing again (`%s`) holds %d lines of %s's:\n\n```\n%s\n```", tag, q, n.LeftAfter, sliceUser, l106Clean(after))
		} else {
			after := listOf(shB)
			n.LeftAfter = len(l106SessionIDs(after, sliceUser))
			note("%s: the session table again holds %d rows of %s's", tag, n.LeftAfter, sliceUser)
		}
		n.ListChecked = true
		masterUp, masterSaid := mux.check()
		note("%s: this client's session ended %v after %s; OpenSSH's session ended %v; this client's connection still answers a keepalive: %v; OpenSSH master: running %v (%s)",
			tag, c.Ended, c.After.Round(100*time.Millisecond), muxEnded, !c.TransportDown, masterUp, masterSaid)
		mark := l.mark()
		l106GoChannels(goSh.c.client, l, &n, func(f string, a ...any) { note("%s: "+f, append([]any{tag}, a...)...) })
		if masterUp {
			mux.channels(l, &n, func(f string, a ...any) { note("%s: "+f, append([]any{tag}, a...)...) })
		}
		time.Sleep(3 * time.Second)
		n.Records = l106RecordLines(l.recordsSince(mark), sliceUser)
		note("%s: port49d recorded for %s while the new channels were tried: %s", tag, sliceUser, strings.Join(n.Records, "; "))
		note("%s: B's view after:\n\n```\n%s\n```", tag, l106Clean(listOf(shB)))
		time.Sleep(60 * time.Second)
		n.UpAfter60 = goSh.c.keepalive != nil && goSh.c.keepalive(5*time.Second) == nil
		n.MuxUpAfter60, masterSaid = mux.check()
		note("%s: 60 s later: this client's connection answers a keepalive: %v; OpenSSH master running: %v (%s)", tag, n.UpAfter60, n.MuxUpAfter60, masterSaid)
		bOK, _ := l106Alive(l, shB)
		cOK, _ := l106Alive(l, shC)
		n.OthersKept = bOK && cOK
		dOK, dSaid := l106Alive(l, shD)
		n.SimilarKept = dOK
		note("%s: the session of %s (a name that starts with A's) runs `show version`: %v (%s)", tag, l106Similar, dOK, firstLine(dSaid))
		note("%s: afterwards B's own session runs `show version`: %v; the unrelated user's: %v", tag, bOK, cOK)
		note("%s: %s", tag, n.Summary())
		return n
	}
	var winner *l106FixPlan
	run.F = fRound("(f)", nil)
	if !junos {
		// The weaker command, for the note: it ends the CLI session and leaves the connection.
		fRound("(f) with disconnect on the srlinux-cli row only", func(listed, _ string) (c []string) {
			for _, id := range l106Rows(listed, sliceUser, "srlinux-cli") {
				c = append(c, l106StepCmd(l106Step{"srlinux-cli", "disconnect"}, id))
			}
			return c
		})
	}
	if run.F.Ran() {
		for _, fp := range l106FixPlans(l.p.name) {
			n := fRound("(f) with "+fp.desc, fp.cmds)
			run.FFix, run.FFixed = fp.desc, n
			if !n.Open() && !n.Ran() {
				fpw := fp
				winner = &fpw
				break
			}
			run.FFix = ""
		}
	}
	// (g) SR Linux: a revoked person who holds the SSH connection with no shell open has no row in the
	// session table, so `stop` has nothing to name. What ends that connection?
	if !junos {
		l106CellG(t, l, l106GEnv{note: note, listOf: listOf, bob: bobAdmin,
			b: func() *labShell { return shB }, c: func() *labShell { return shC }, d: func() *labShell { return shD },
			fresh: func() {
				if shB.ended() {
					shB = login("slice02", bobSock)
				}
				if shC.ended() {
					shC = login("slice03", carolSock)
				}
				if shD.ended() {
					shD = login(l106Similar, daveSock)
				}
			}}, &run)
	}
	bobAdmin.cli("--undo", "--principal", slicePrincipal)

	// (e) A in again, port49d stopped, break-glass closes it.
	aliceSock3, _, stopAlice3 := personAgent(t, testpki.LabClientCert, testpki.LabClientKey)
	defer stopAlice3()
	shE := login(sliceUser, aliceSock3)
	eList := listOf(shB)
	if err := l.stopDaemon(); err != nil {
		t.Fatalf("could not stop port49d for cell (e): %v", err)
	}
	bg, bgErr := l.shell(breakglassUser, breakglassPassword)
	if bgErr != nil {
		note("(e) break-glass login with port49d stopped failed: %s", l106Err(bgErr))
	} else {
		run.EUsed = "break-glass"
		if junos && winner != nil {
			// Only the winner: break-glass must do it with the same command.
			q := run.MatchForm
			if q == "" {
				q = l106ProcsQuery
			}
			procs, _, _, _ := l106Cmd(l, bg, q, 60*time.Second)
			t0 := time.Now()
			for _, cmd := range winner.cmds(eList, procs) {
				out, took, _, err := l106Cmd(l, bg, cmd, 60*time.Second)
				note("(e): break-glass typed `%s`: back after %s (err %v):\n\n```\n%s\n```", cmd, took.Round(10*time.Millisecond), err, l106Clean(out))
			}
			run.E = l106Watch(shE, t0, 30*time.Second)
			run.EFix = winner.desc
			note("(e) after (%s): A's session ended %v, the connection gone %v", winner.desc, run.E.Ended, run.E.TransportDown)
		} else {
			var eCmds []string
			eCmds, run.E = closeA(bg, shE, eList, -1, "(e)")
			run.ECmd = strings.Join(eCmds, "; ")
		}
		bgAlive, bgSaid := l106Alive(l, bg)
		note("(e) A's session: %+v; the break-glass session still runs `show version`: %v (%s)", run.E, bgAlive, bgSaid)
		bg.Close()
	}
	if err := l.startDaemonWith(cfg, true); err != nil {
		t.Fatalf("could not restart port49d after cell (e): %v", err)
	}
	_ = nWorked

	failed := l106Grade(run)
	stop()
	var b strings.Builder
	if len(failed) == 0 {
		b.WriteString("**Measured:** " + l106Answer(run) + ".\n\n")
	} else {
		b.WriteString("**Not as the claim says:**\n\n- " + strings.Join(failed, "\n- ") + "\n\n")
	}
	b.WriteString(strings.Join(notes, "\n\n") + "\n")
	out := b.String()
	if hits := l73SummaryLeaks(out); len(hits) > 0 {
		t.Fatalf("INVALID: the note holds %v; nothing written", hits)
	}
	l.result(t, "L106", l106Claim, out)
	if len(failed) > 0 {
		t.Fatalf("L106 on %s: %s", l.p.name, strings.Join(failed, "; "))
	}
}

func l106First(l []string) string {
	if len(l) > 0 {
		return l[0]
	}
	return ""
}

func l106Last(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[len(l)-1]
}
