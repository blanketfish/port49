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

// l106Alive says whether sh still runs `show version` and prints its answer.
func l106Alive(l *lab, sh *labShell) bool {
	out, _, ended, err := l106Cmd(l, sh, "show version", 30*time.Second)
	return !ended && err == nil && (strings.Contains(out, "Software Version") || strings.Contains(out, "Junos:"))
}

// l106Watch waits up to d from t0 for sh to end and, if it did, asks the SSH connection whether it
// is still there.
func l106Watch(sh *labShell, t0 time.Time, d time.Duration) l106Closed {
	for time.Now().Before(t0.Add(d)) {
		if sh.ended() {
			c := l106Closed{Ended: true, After: time.Since(t0)}
			time.Sleep(time.Second)
			c.TransportDown = sh.c.keepalive != nil && sh.c.keepalive(5*time.Second) != nil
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
	if err := testpki.WriteLabWith(pki, sliceEmail, []string{oncallEmail, peerEmail}, time.Now()); err != nil {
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
	shA := login(sliceUser, aliceSock)
	before := listOf(shB)
	note("sessions before the revocation, as B sees them:\n\n```\n%s\n```", l106Clean(before))

	// (a)
	revText, revCode := bobAdmin.run("--principal", slicePrincipal)
	run.RevokeText = revText
	note("(a) `port49 revoke --principal %s` exit %d:\n\n```\n%s\n```", slicePrincipal, revCode, l106Clean(revText))
	run.ARunsAfterRevoke = l106Alive(l, shA)
	note("(a) A's open session after the revocation runs `show version`: %v", run.ARunsAfterRevoke)

	// (b)
	var ids []string
	if junos {
		ids = l106JunosTTYs(before, sliceUser)
	} else {
		ids = l106SessionIDs(before, sliceUser)
		for _, h := range []string{"tools", "tools system", "tools system aaa", "tools system aaa authentication", "tools system aaa authentication session"} {
			note("SR Linux help, B typed `%s ?`:\n\n```\n%s\n```", h, l106Help(shB, h))
		}
	}
	if junos {
		note("Junos help, B typed `request system logout ?`:\n\n```\n%s\n```", l106Help(shB, "request system logout"))
	} else if len(ids) > 0 {
		note("SR Linux help, B typed `tools system aaa authentication session %s ?`:\n\n```\n%s\n```", ids[0],
			l106Help(shB, "tools system aaa authentication session "+ids[0]))
	}
	// attempts are the commands to try; idx is which of A's ids (SR Linux lists a login twice, the sshd
	// row and the srlinux-cli row) a command names, in table order.
	type attempt struct {
		cmd string
		idx int
	}
	var attempts []attempt
	if junos {
		for _, c := range l106Candidates(l.p.name, sliceUser, l106First(ids)) {
			attempts = append(attempts, attempt{c, 0})
		}
	} else {
		for i, id := range ids {
			for _, c := range l106Candidates(l.p.name, sliceUser, id) {
				attempts = append(attempts, attempt{c, i})
			}
		}
	}
	var worked string
	workedIdx := 0
	for _, at := range attempts {
		cmd := at.cmd
		t0 := time.Now()
		out, took, ended, err := l106Cmd(l, shB, cmd, 60*time.Second)
		note("(b) B typed `%s`: back after %s (B's session ended %v, err %v):\n\n```\n%s\n```", cmd, took.Round(10*time.Millisecond), ended, err, l106Clean(out))
		if ended {
			break
		}
		c := l106Watch(shA, t0, 30*time.Second)
		if c.Ended {
			run.A, worked, workedIdx = c, cmd, at.idx
			break
		}
		note("(b) A's session did not end within 30s of `%s`", cmd)
		note("(b) sessions after the failed `%s`:\n\n```\n%s\n```", cmd, l106Clean(listOf(shB)))
		if junos {
			log, _, _, _ := l106Cmd(l, shB, "show log messages | last 40 | no-more", 30*time.Second)
			note("(b) `show log messages | last 40`:\n\n```\n%s\n```", l106Clean(log))
		}
	}
	run.Cmd = worked
	run.BSurvives = l106Alive(l, shB)
	cStays := l106Alive(l, shC)
	note("(b) after the close: B's session runs `show version`: %v; C's: %v", run.BSurvives, cStays)

	// (c) A's agent is ended by the revocation; a mint is refused.
	gone := agentEnded(alicePID)
	said, tok := l29Mint(aliceSock, l.p.node)
	run.AReloginRefused = tok == ""
	note("(c) A's agent ended: %v; a mint for A after the close: %s", gone, l106Clean(said))
	shA.Close()

	// (d) lift, then A has two sessions and C its one (C's is still open from the start).
	liftText, liftOK := bobAdmin.cli("--lift", "--principal", slicePrincipal)
	note("(d) lift: ok %v: %s", liftOK, l106Clean(liftText))
	aliceSock2, _, stopAlice2 := personAgent(t, testpki.LabClientCert, testpki.LabClientKey)
	defer stopAlice2()
	shA1 := login(sliceUser, aliceSock2)
	shA2 := login(sliceUser, aliceSock2)
	mid := listOf(shB)
	note("(d) sessions with A's two and C's one:\n\n```\n%s\n```", l106Clean(mid))
	if worked != "" {
		cmd := worked
		if !junos {
			ids2 := l106SessionIDs(mid, sliceUser)
			if len(ids2) <= workedIdx {
				t.Fatalf("INVALID: A's two sessions are not in the table:\n%s", l106Clean(mid))
			}
			cmd = l106Fill(worked, ids2[workedIdx])
		}
		t0 := time.Now()
		out, took, _, _ := l106Cmd(l, shB, cmd, 60*time.Second)
		note("(d) B typed `%s`: prompt back in %s:\n\n```\n%s\n```", cmd, took.Round(10*time.Millisecond), l106Clean(out))
		run.DA1 = l106Watch(shA1, t0, 30*time.Second)
		run.DA2 = l106Watch(shA2, t0, 5*time.Second)
		run.DC = l106Closed{}
		if shC.ended() {
			run.DC.Ended = true
		}
		run.DCRuns = !shC.ended() && l106Alive(l, shC)
		note("(d) after: A's first session %+v, A's second %+v, C's ended %v and runs %v", run.DA1, run.DA2, run.DC.Ended, run.DCRuns)
		note("(d) sessions after:\n\n```\n%s\n```", l106Clean(listOf(shB)))
	}

	// (e) A in again, port49d stopped, break-glass closes it.
	shE := login(sliceUser, aliceSock2)
	eList := listOf(shB)
	eID := ""
	if junos {
		if ts := l106JunosTTYs(eList, sliceUser); len(ts) > 0 {
			eID = ts[len(ts)-1]
		}
	} else if ids := l106SessionIDs(eList, sliceUser); len(ids) >= 2 {
		eID = ids[len(ids)-2+workedIdx%2]
	}
	if err := l.stopDaemon(); err != nil {
		t.Fatalf("could not stop port49d for cell (e): %v", err)
	}
	bg, bgErr := l.shell(breakglassUser, breakglassPassword)
	if bgErr != nil {
		note("(e) break-glass login with port49d stopped failed: %s", l106Err(bgErr))
	} else {
		run.EUsed = "break-glass"
		cmd := worked
		if worked == "" {
			cmd = l106Candidates(l.p.name, sliceUser, eID)[0]
		} else if !junos {
			cmd = l106Fill(worked, eID)
		}
		t0 := time.Now()
		out, took, _, _ := l106Cmd(l, bg, cmd, 60*time.Second)
		note("(e) break-glass typed `%s`: prompt back in %s:\n\n```\n%s\n```", cmd, took.Round(10*time.Millisecond), l106Clean(out))
		run.E = l106Watch(shE, t0, 30*time.Second)
		note("(e) A's session: %+v; break-glass session still runs: %v", run.E, l106Alive(l, bg))
		bg.Close()
	}
	if err := l.startDaemonWith(cfg, true); err != nil {
		t.Fatalf("could not restart port49d after cell (e): %v", err)
	}
	_ = shA1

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
