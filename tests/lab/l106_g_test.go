//go:build lab

package lab

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

// l106GEnv is what cell (g) needs from the run that calls it.
type l106GEnv struct {
	note          func(string, ...any)
	listOf        func(*labShell) string
	shB, shC, shD *labShell
	bob           *labAdmin
	login         func(user, sock string) *labShell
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
		fmt.Fprint(m.in, "exit\n") // closes the shell; ControlPersist keeps the master
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end) && !m.ended(); time.Sleep(300 * time.Millisecond) {
		}
		up, said2 := m.check()
		e.note("%s: A closed the shell (ssh exited %v); the master connection is running: %v (%s)", tag, m.ended(), up, said2)
		rev, code := e.bob.run("--principal", slicePrincipal)
		e.note("%s: B revoked A (exit %d): %s", tag, code, l106Say(firstLine(rev)))
		listed := e.listOf(e.shB)
		e.note("%s: rows of A's in the session table: %d", tag, len(l106SessionIDs(listed, sliceUser)))
		var n l106NewChan
		m.channels(l, &n, func(f string, a ...any) { e.note("%s: "+f, append([]any{tag}, a...)...) })
		e.note("%s: a new shell on the held connection: opened %v, ran show version %v", tag, n.MuxOpened, n.MuxRan)
		port := l106MasterPort(said2)
		e.note("%s: the master's local port on this host, which is the client port the device sees: %s", tag, port)
		if at != nil {
			cmds = at.run(l, e.shB, port, func(f string, a ...any) { e.note("%s: "+f, append([]any{tag}, a...)...) })
		}
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if up, _ := m.check(); !up {
				break
			}
		}
		up, _ = m.check()
		gone = !up
		time.Sleep(60 * time.Second)
		up60, _ := m.check()
		gone60 = !up60
		bOK, _ := l106Alive(l, e.shB)
		cOK, _ := l106Alive(l, e.shC)
		dOK, _ := l106Alive(l, e.shD)
		others = bOK && cOK && dOK
		e.note("%s: the master is gone: %v; still gone after 60 s: %v; B, C and the similar login still run: %v %v %v", tag, gone, gone60, bOK, cOK, dOK)
		return cmds, gone, gone60, others
	}

	// Round 0: read what the device offers; end nothing.
	round("(g) discovery", &l106GAttempt{desc: "help and state", run: func(l *lab, b *labShell, port string, say func(string, ...any)) []string {
		for _, h := range []string{"tools system ssh-server", "tools system disconnect", "info from state system ssh-server"} {
			say("SR Linux help, B typed `%s ?`:\n\n```\n%s\n```", h, l106Help(b, h))
		}
		out, _, _, _ := l106Cmd(l, b, "info from state system ssh-server", 60*time.Second)
		say("`info from state system ssh-server`:\n\n```\n%s\n```", l106Head(l106Clean(out), 3000))
		// A linux shell, if the CLI offers one to this role.
		var sb strings.Builder
		for _, c := range []string{"bash", "id", "ps -eo pid,ppid,user,args | grep [s]shd", "ss -tnp | grep ':22 '", "exit"} {
			out, _, ended, err := l106Cmd(l, b, c, 30*time.Second)
			fmt.Fprintf(&sb, "$ %s (ended %v, err %v)\n%s\n", c, ended, err, l106Head(l106Clean(out), 2500))
		}
		say("B in `bash`, the port is %s:\n\n```\n%s\n```", port, sb.String())
		return nil
	}})
}

func l106Head(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
