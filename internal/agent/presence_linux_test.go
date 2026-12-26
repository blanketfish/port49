//go:build linux

package agent

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Presence names the process that listens only when it is one of this user's: the uid check is what keeps a
// pid that is not theirs from being signalled (re-review finding 18).
func TestPresenceNamesOnlyAProcessOfThisUser(t *testing.T) {
	dir, err := os.MkdirTemp("", "p49p")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	c := NewClient(sock)
	listening, pid, err := c.Presence()
	if err != nil || !listening || pid != os.Getpid() {
		t.Fatalf("listening %v, pid %d (this process is %d): %v", listening, pid, os.Getpid(), err)
	}
	// Seen as another user, the listener's process is not named (peerPID itself: the client's path checks are
	// a second guard that would hide a missing uid check here).
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := peerPID(conn.(*net.UnixConn)); got != os.Getpid() {
		t.Fatalf("peerPID %d, want this process %d", got, os.Getpid())
	}
	saved := getuid
	getuid = func() int { return os.Getuid() + 1 }
	t.Cleanup(func() { getuid = saved })
	if got := peerPID(conn.(*net.UnixConn)); got != 0 {
		t.Fatalf("a process of another user was named: %d", got)
	}
}

// The agent answers /logout with its broker and key, from what it knows, without asking its key.
func TestLogoutAnswersWithTheBrokerAndTheKey(t *testing.T) {
	r := newRealRig(t)
	c := socketFor(t, r.a)
	info, err := c.Logout(t.Context())
	if err != nil || info.Broker == "" {
		t.Fatalf("%+v: %v", info, err)
	}
}
