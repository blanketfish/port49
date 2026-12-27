//go:build lab

package lab

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

// l106GEnv is what cell (g) needs from the run that calls it.
type l106GEnv struct {
	note    func(string, ...any)
	listOf  func(*labShell) string
	b, c, d func() *labShell
	fresh   func()
	bob     *labAdmin
}

// l106GAttempt is one way to end a held SSH connection that has no session row. run types its
// commands as B, given the master's local port on this host (the client address the device sees).
type l106GAttempt struct {
	desc string
	run  func(l *lab, b *labShell, port string, say func(string, ...any)) []string
}

// l106CellG sets up A's OpenSSH master with no shell open, revokes A, and tries each attempt (a fresh
// set-up each) until one ends the connection for good. The first round only reads help and state.
func l106CellG(t *testing.T, l *lab, e l106GEnv, run *l106Run) {
	round := func(tag string, at *l106GAttempt) (cmds []string, gone, gone60, others bool) {
		e.fresh()
		e.bob.cli("--lift", "--principal", slicePrincipal)
		sock, _, stopSock := personAgent(t, testpki.LabClientCert, testpki.LabClientKey)
		defer stopSock()
		said, tok := l29Mint(sock, l.p.node)
		if tok == "" {
			t.Fatalf("INVALID: no credential for the OpenSSH login: %s", l106Say(said))
		}
		m, err := l106StartMux(t, l, sliceUser, tok)
		if err != nil {
			t.Fatalf("INVALID: the OpenSSH login: %s", l106Err(err))
		}
		fmt.Fprint(m.in, "quit\n") // closes the CLI and the shell; ControlPersist keeps the master
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end) && !m.ended(); time.Sleep(300 * time.Millisecond) {
		}
		up, said2 := m.check()
		e.note("%s: A closed the shell (ssh exited %v); the master connection is running: %v (%s)", tag, m.ended(), up, said2)
		table0 := e.listOf(e.b())
		rows0 := len(l106SessionIDs(table0, sliceUser))
		e.note("%s: the session table after A closed the shell:\n\n```\n%s\n```", tag, l106Head(l106Clean(table0), 2500))
		e.note("%s: before the revoke, rows of A's in the session table: %d", tag, rows0)
		if !up {
			t.Fatalf("INVALID: cell g set-up: A's shell is still open (%d rows) or the master is not running (%v)", rows0, up)
		}
		rev, code := e.bob.run("--principal", slicePrincipal)
		e.note("%s: B revoked A (exit %d): %s", tag, code, l106Say(firstLine(rev)))
		listed := e.listOf(e.b())
		e.note("%s: rows of A's in the session table: %d", tag, len(l106SessionIDs(listed, sliceUser)))
		var n l106NewChan
		m.channels(l, &n, func(f string, a ...any) { e.note("%s: "+f, append([]any{tag}, a...)...) })
		e.note("%s: a new shell on the held connection: opened %v, ran show version %v", tag, n.MuxOpened, n.MuxRan)
		port := l106MasterPort(said2)
		e.note("%s: the master's local port on this host, which is the client port the device sees: %s", tag, port)
		if at != nil {
			cmds = at.run(l, e.b(), port, func(f string, a ...any) { e.note("%s: "+f, append([]any{tag}, a...)...) })
		}
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if up, _ := m.check(); !up {
				break
			}
		}
		up, _ = m.check()
		gone = !up
		if up {
			var after l106NewChan
			m.channels(l, &after, func(f string, a ...any) { e.note("%s: after the attempt: "+f, append([]any{tag}, a...)...) })
			e.note("%s: after the attempt a new shell on the held connection: opened %v, ran show version %v", tag, after.MuxOpened, after.MuxRan)
		}
		time.Sleep(60 * time.Second)
		up60, _ := m.check()
		gone60 = !up60
		bOK, _ := l106Alive(l, e.b())
		cOK, _ := l106Alive(l, e.c())
		dOK, _ := l106Alive(l, e.d())
		others = bOK && cOK && dOK
		e.note("%s: the master is gone: %v; still gone after 60 s: %v; B, C and the similar login still run: %v %v %v", tag, gone, gone60, bOK, cOK, dOK)
		return cmds, gone, gone60, others
	}

	// Each attempt, least disruptive first, on a fresh set-up; the first that ends the connection for good,
	// with B, C and the similar login still in, is the answer.
	type step struct {
		desc string
		run  func(l *lab, b *labShell, port string, say func(string, ...any)) []string
	}
	typed := func(l *lab, b *labShell, say func(string, ...any), cmds ...string) []string {
		for _, c := range cmds {
			out, took, ended, err := l106Cmd(l, b, c, 60*time.Second)
			say("B typed `%s`: back after %s (B's session ended %v, err %v):\n\n```\n%s\n```", c, took.Round(10*time.Millisecond), ended, err, l106Head(l106Clean(out), 2500))
		}
		return cmds
	}
	steps := []step{
		{"tools system disconnect user <name>", func(l *lab, b *labShell, port string, say func(string, ...any)) []string {
			for _, h := range []string{"tools system ssh-server mgmt", "info from running system ssh-server"} {
				out, _, _, _ := l106Cmd(l, b, h, 30*time.Second)
				say("B typed `%s`:\n\n```\n%s\n```", h, l106Head(l106Clean(out), 2000))
			}
			return typed(l, b, say, "tools system disconnect user "+sliceUser)
		}},
		{"kill A's sshd from bash", func(l *lab, b *labShell, port string, say func(string, ...any)) []string {
			defer l106Cmd(l, b, "exit", 20*time.Second)
			cmds := typed(l, b, say, "bash", "sudo -n -l", "ps -eo pid,ppid,user,args | grep 'sshd-session: "+sliceUser+" '")
			out, _, _, _ := l106Cmd(l, b, "ps -eo pid,ppid,user,args | grep 'sshd-session: "+sliceUser+" .priv'", 30*time.Second)
			m := regexp.MustCompile(`(?m)^\s*(\d+)\s+\d+\s+root\s+sshd-session: ` + sliceUser + ` \[priv\]`).FindStringSubmatch(out)
			if m == nil {
				say("no [priv] process of A's found")
				return cmds
			}
			cmds = append(cmds, typed(l, b, say, "kill "+m[1])...)
			return append(cmds, typed(l, b, say, "sudo -n kill "+m[1], "ps -eo pid,ppid,user,args | grep 'sshd-session: "+sliceUser+" '")...)
		}},
		{"kill A's sshd from bash as the break-glass admin", func(l *lab, b *labShell, port string, say func(string, ...any)) []string {
			bgsh, err := l.shell(breakglassUser, breakglassPassword)
			if err != nil {
				say("break-glass login failed: %s", l106Err(err))
				return nil
			}
			defer bgsh.Close()
			b = bgsh
			defer l106Cmd(l, b, "exit", 20*time.Second)
			typed(l, b, say, "bash", "id")
			cmds := typed(l, b, say, "sudo -n -l", "ps -eo pid,ppid,user,args | grep 'sshd-session: "+sliceUser+" '")
			out, _, _, _ := l106Cmd(l, b, "ps -eo pid,ppid,user,args | grep 'sshd-session: "+sliceUser+" .priv'", 30*time.Second)
			m := regexp.MustCompile(`(?m)^\s*(\d+)\s+\d+\s+root\s+sshd-session: ` + sliceUser + ` \[priv\]`).FindStringSubmatch(out)
			if m == nil {
				say("no [priv] process of A's found")
				return cmds
			}
			cmds = append(cmds, typed(l, b, say, "kill "+m[1])...)
			return append(cmds, typed(l, b, say, "sudo -n kill "+m[1], "ps -eo pid,ppid,user,args | grep 'sshd-session: "+sliceUser+" '")...)
		}},
		{"disable and enable the mgmt ssh server", func(l *lab, b *labShell, port string, say func(string, ...any)) []string {
			defer exec.Command("docker", "exec", l76Container, "sr_cli", "-d", "--candidate-mode", "--commit-at-end", "--", "set / system ssh-server mgmt admin-state enable").Run()
			return typed(l, b, say, "enter candidate", "set / system ssh-server mgmt admin-state disable", "commit now", "enter candidate", "set / system ssh-server mgmt admin-state enable", "commit now")
		}},
		{"restart the mgmt ssh server app", func(l *lab, b *labShell, port string, say func(string, ...any)) []string {
			say("B typed `tools system app-management application ?`:\n\n```\n%s\n```", l106Head(l106Clean(l106Help(b, "tools system app-management application")), 2500))
			out, _, _, _ := l106Cmd(l, b, "info from state system app-management application * | grep -i ssh", 30*time.Second)
			say("the ssh applications:\n\n```\n%s\n```", l106Head(l106Clean(out), 2500))
			m := regexp.MustCompile(`(sshd[A-Za-z0-9_-]*)`).FindStringSubmatch(out)
			if m == nil {
				say("no ssh application name found")
				return nil
			}
			return typed(l, b, say, "tools system app-management application "+m[1]+" restart")
		}},
	}
	for _, st := range steps {
		cmds, gone, gone60, others := round("(g) "+st.desc, &l106GAttempt{desc: st.desc, run: st.run})
		if gone && gone60 && others {
			e.note("(g) %s ended the held connection for good: %s", st.desc, strings.Join(cmds, "; "))
			break
		}
	}
}

func l106Head(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
