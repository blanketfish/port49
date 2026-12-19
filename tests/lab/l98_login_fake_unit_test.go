//go:build lab

package lab

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeSSHD is a router's SSH port that misbehaves in the ways a busy router does: mode i is how it treats the i-th connection
// (the last mode goes on for the ones after).
//
//	"nobanner"  the TCP connection is taken and no SSH banner ever comes
//	"refuse"    the login is refused
//	"nosession" the login is taken, and the session channel is never answered
//	"noprompt"  the session opens, a terminal and a shell are granted, and nothing is ever shown
//	"good"      the session opens and shows the prompt
type fakeSSHD struct {
	ln    net.Listener
	node  string
	mu    sync.Mutex
	modes []string
	n     int
}

func newFakeSSHD(t *testing.T, node string, modes ...string) *fakeSSHD {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeSSHD{ln: ln, node: node, modes: modes}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.mu.Lock()
			mode := d.modes[min(d.n, len(d.modes)-1)]
			d.n++
			d.mu.Unlock()
			go d.serve(c, mode)
		}
	}()
	return d
}

func (d *fakeSSHD) addr() string { return d.ln.Addr().String() }

func (d *fakeSSHD) serve(c net.Conn, mode string) {
	defer c.Close()
	if mode == "nobanner" {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			if mode == "refuse" {
				return nil, errors.New("denied")
			}
			return nil, nil
		},
	}
	cfg.AddHostKey(signer)
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for ch := range chans {
		if mode == "nosession" {
			continue // never answered
		}
		channel, creqs, err := ch.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range creqs {
				_ = r.Reply(r.Type == "pty-req" || r.Type == "shell", nil)
				if r.Type == "shell" && mode == "good" {
					_, _ = channel.Write([]byte("\r\nlast login\r\n" + d.node + "#"))
				}
			}
		}()
	}
}

// Each way a login can fail ends at a different step, and the note's sentence for each is different. A refused TCP connection
// is the first step, a router that sends nothing the second, a refused password the fourth, a session that never opens the
// fifth, a shell with no prompt the last.
func TestL98SSHStagedTellsTheStepsApart(t *testing.T) {
	per := 300 * time.Millisecond
	facts := map[string]string{}
	for _, tc := range []struct{ mode, stage string }{
		{"nobanner", l98StageBanner}, {"refuse", l98StageLogin}, {"nosession", l98StageSession}, {"noprompt", l98StagePrompt}, {"good", ""},
	} {
		d := newFakeSSHD(t, "xe1", tc.mode)
		c, stage, err := l98SSHStaged(d.addr(), "breakglass", "not-a-real-password-for-the-fake", "xe1", per)
		if c != nil {
			c.Close()
		}
		if stage != tc.stage || (err == nil) != (tc.stage == "") {
			t.Errorf("%s: step %q, error %v, want step %q", tc.mode, stage, err, tc.stage)
		}
		f := l98LoginTryFact("A2", l98LoginTry{N: 1, Took: per, Stage: stage}, "")
		if prev, ok := facts[f]; ok {
			t.Errorf("%s and %s give the same sentence: %q", tc.mode, prev, f)
		}
		facts[f] = tc.mode
	}
	// A port nobody listens on: the first step.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	if _, stage, err := l98SSHStaged(dead, "breakglass", "x", "xe1", per); stage != l98StageTCP || err == nil {
		t.Errorf("a closed port: step %q, %v", stage, err)
	}
}

// Every step has its own time limit: a router that never answers the session request is given up on within the limit, not
// after the whole window.
func TestL98SSHStagedGivesUpOnAStepAtItsLimit(t *testing.T) {
	d := newFakeSSHD(t, "xe1", "nosession")
	start := time.Now()
	_, stage, _ := l98SSHStaged(d.addr(), "breakglass", "x", "xe1", 200*time.Millisecond)
	if took := time.Since(start); stage != l98StageSession || took > 2*time.Second {
		t.Errorf("step %q after %s", stage, took)
	}
}

// The retry loop writes down every failed try, once each, and the try that works after them; a login that works at once
// writes nothing.
func TestL98LoginLoopRetriesAndWritesDownEveryFailedTry(t *testing.T) {
	d := newFakeSSHD(t, "xe1", "nobanner", "refuse", "good")
	var failed []l98LoginTry
	var firsts []bool
	var done []l98LoginTry
	c, tries, err := l98LoginLoop(l98LoginRun{
		Try: func() (*cliConn, string, error) {
			return l98SSHStaged(d.addr(), "breakglass", "x", "xe1", 200*time.Millisecond)
		},
		Sleep:  time.Sleep,
		Every:  10 * time.Millisecond,
		Window: 5 * time.Second,
		OnFail: func(tr l98LoginTry, first bool) { failed = append(failed, tr); firsts = append(firsts, first) },
		OnDone: func(tr l98LoginTry) { done = append(done, tr) },
	})
	if err != nil || c == nil {
		t.Fatalf("no session: %v", err)
	}
	c.Close()
	if len(tries) != 3 || tries[0].Stage != l98StageBanner || tries[1].Stage != l98StageLogin || tries[2].Stage != "" {
		t.Errorf("tries: %+v", tries)
	}
	if len(failed) != 2 || !firsts[0] || firsts[1] {
		t.Errorf("failed tries %d, first flags %v", len(failed), firsts)
	}
	if len(done) != 1 || done[0].N != 3 {
		t.Errorf("done: %+v", done)
	}
	if tries[1].At <= tries[0].At {
		t.Error("the times do not grow")
	}

	// A login that works at once leaves nothing to write.
	d2 := newFakeSSHD(t, "xe1", "good")
	var calls int
	c, _, err = l98LoginLoop(l98LoginRun{
		Try: func() (*cliConn, string, error) {
			return l98SSHStaged(d2.addr(), "breakglass", "x", "xe1", 200*time.Millisecond)
		},
		Sleep:  time.Sleep,
		Every:  10 * time.Millisecond,
		Window: time.Second,
		OnFail: func(l98LoginTry, bool) { calls++ },
		OnDone: func(l98LoginTry) { calls++ },
	})
	if err != nil || c == nil || calls != 0 {
		t.Errorf("a login that worked at once: %v, %d facts", err, calls)
	}
	if c != nil {
		c.Close()
	}
}

// A router that never answers is tried until the window is over, and the error says which step the last try stopped at.
func TestL98LoginLoopGivesUpAfterTheWindow(t *testing.T) {
	d := newFakeSSHD(t, "xe1", "nobanner")
	_, tries, err := l98LoginLoop(l98LoginRun{
		Try: func() (*cliConn, string, error) {
			return l98SSHStaged(d.addr(), "breakglass", "x", "xe1", 100*time.Millisecond)
		},
		Sleep:  time.Sleep,
		Every:  10 * time.Millisecond,
		Window: 400 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), l98StageBanner) || len(tries) < 2 {
		t.Errorf("%d tries, error %v", len(tries), err)
	}
}

// What OnFail does (the console is asked there, each answer may take a minute) is not part of the window: a slow diagnosis leaves
// the same number of tries as no diagnosis. The loop runs on a clock of the test's own, so the count is exact: every try takes 50 ms
// of it, every pause 10 ms, and the diagnosis whatever the test says.
func TestL98LoginLoopWindowDoesNotRunWhileTheConsoleIsAsked(t *testing.T) {
	count := func(slow time.Duration) int {
		clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		advance := func(d time.Duration) { clock = clock.Add(d) }
		_, tries, _ := l98LoginLoop(l98LoginRun{
			Try: func() (*cliConn, string, error) {
				advance(50 * time.Millisecond)
				return nil, "banner", errors.New("no banner")
			},
			Sleep:  advance,
			Now:    func() time.Time { return clock },
			Every:  10 * time.Millisecond,
			Window: 300 * time.Millisecond,
			OnFail: func(l98LoginTry, bool) { advance(slow) },
		})
		return len(tries)
	}
	fast, slow := count(0), count(400*time.Millisecond)
	if slow != fast {
		t.Errorf("a slow diagnosis left %d tries, a fast one %d", slow, fast)
	}
	if fast != 6 {
		t.Errorf("%d tries in the window; 50 ms tries and 10 ms pauses in 300 ms make 6", fast)
	}
}
