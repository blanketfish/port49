//go:build linux

package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Review findings 1 to 3 of c4c5cde4f: logout says "signed out" or "nobody was signed in" only
// when that is known to be true.

// An agent that takes the connection and never answers (stopped, or stuck in its key's library),
// here in this very process, which logout must never signal.
func TestALogoutWithASilentAgentIsNotNobodySignedIn(t *testing.T) {
	logoutHome(t, "method: directory\nissued_key_store: file\n")
	sock := privateSocket(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	saved := agentAnswerWait
	agentAnswerWait = 300 * time.Millisecond
	t.Cleanup(func() { agentAnswerWait = saved })
	start := time.Now()
	var out, errb bytes.Buffer
	code := run([]string{"logout"}, &out, &errb)
	if code == 0 || strings.Contains(out.String(), "signed out") || strings.Contains(out.String(), "nobody") ||
		!strings.Contains(errb.String(), "does not answer") || time.Since(start) > 3*time.Second {
		t.Fatalf("after %v: code %d stdout %q stderr %q", time.Since(start), code, out.String(), errb.String())
	}
	if _, err := os.Lstat(sock); err != nil {
		t.Fatal("logout removed the socket of an agent it did not stop")
	}
}

// The helper process: a silent agent of its own, in another process.
func TestHelperSilentAgent(t *testing.T) {
	sock := os.Getenv("PORT49_HELPER_SILENT_SOCK")
	if sock == "" {
		t.Skip("a helper")
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	time.Sleep(time.Minute)
}

// A silent agent that is provably this user's own process (the socket's peer credentials) is ended.
func TestALogoutEndsASilentAgentItCanProveIsTheirs(t *testing.T) {
	f := logoutHome(t, "method: directory\nissued_key_store: file\n")
	keep(t, f.cert, f.key)
	sock := privateSocket(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSilentAgent$")
	cmd.Env = append(os.Environ(), "PORT49_HELPER_SILENT_SOCK="+sock)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reaped := make(chan struct{})
	go func() { _ = cmd.Wait(); close(reaped) }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	for i := 0; i < 100; i++ {
		if _, err := os.Lstat(sock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	saved := agentAnswerWait
	agentAnswerWait = 300 * time.Millisecond
	t.Cleanup(func() { agentAnswerWait = saved })
	var out, errb bytes.Buffer
	code := run([]string{"logout"}, &out, &errb)
	select {
	case <-reaped:
	case <-time.After(time.Second):
		t.Fatalf("the silent agent is still running: code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	if code != 0 || out.String() != "port49: signed out\n" || exists(f.cert) {
		t.Fatalf("code %d stdout %q stderr %q; certificate left: %v", code, out.String(), errb.String(), exists(f.cert))
	}
}

// An exiting agent removes the socket only while it is still its own.
func TestAnExitingAgentLeavesAnotherAgentsSocket(t *testing.T) {
	sock := privateSocket(t)
	own, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mine, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	own.Close()
	os.Remove(sock)
	other, err := net.Listen("unix", sock) // a new agent's socket at the same path
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	removeSocketIfOwn(sock, mine)
	if _, err := os.Lstat(sock); err != nil {
		t.Fatal("the exiting agent removed the new agent's socket")
	}
	now, _ := os.Lstat(sock)
	removeSocketIfOwn(sock, now)
	if _, err := os.Lstat(sock); err == nil {
		t.Fatal("an agent left its own socket behind")
	}
}

// Logout, then login at once, while the old agent still waits for a call in progress (review finding 2).
func TestALoginRightAfterLogoutKeepsItsSocket(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	login := func() {
		t.Helper()
		if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 {
			t.Fatalf("login: %d %q", code, errb.String())
		}
	}
	login()
	old := peerPid(t, sock)
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "POST /token HTTP/1.1\r\nHost: agent\r\nContent-Length: 50\r\n\r\n{") // a call whose body never comes
	time.Sleep(200 * time.Millisecond)
	out.Reset()
	if code := run([]string{"logout"}, &out, &errb); code != 0 {
		t.Fatalf("logout: %d %q %q", code, out.String(), errb.String())
	}
	if alive(old) {
		t.Fatal("logout returned with the old agent still running")
	}
	login()
	now := peerPid(t, sock)
	t.Cleanup(func() {
		if p, err := os.FindProcess(now); err == nil && now != os.Getpid() {
			_ = p.Kill()
		}
	})
	time.Sleep(7 * time.Second) // longer than the old agent's wait for calls in progress
	if _, err := os.Lstat(sock); err != nil || !alive(now) {
		t.Fatalf("the new agent's socket: %v, alive %v", err, alive(now))
	}
	out.Reset()
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: signed out\n" || alive(now) {
		t.Fatalf("a second logout: %d %q; the new agent alive: %v", code, out.String(), alive(now))
	}
}

func alive(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	return err == nil && !strings.Contains(string(b), ") Z ")
}

// A config that names a certificate of the person's own, and a login typed with --oidc: the certificate the
// login issued is deleted all the same, and the person's own files stay (review finding 3).
func TestLogoutAfterAnOIDCLoginOverAnX509ConfigDeletesTheIssuedCertificate(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	dir := privateDir(t)
	cert, key := filepath.Join(dir, "me.pem"), filepath.Join(dir, "me-key.pem")
	keep(t, cert, key)
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("broker: "+o.url+"\ncert: "+cert+"\nkey: "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PORT49_CONFIG", cfg)
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 {
		t.Fatalf("login: %d %q", code, errb.String())
	}
	issued, issuedKey := o.issuedPaths(t)
	if !exists(issued) {
		t.Skip("this login kept no certificate in a file")
	}
	out.Reset()
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: signed out\n" {
		t.Fatalf("logout: %d %q %q", code, out.String(), errb.String())
	}
	if exists(issued) || exists(issuedKey) {
		t.Errorf("signed out, and the issued certificate (%v) or its key (%v) is still there", exists(issued), exists(issuedKey))
	}
	if !exists(cert) || !exists(key) {
		t.Error("the person's own certificate or key was deleted")
	}
}

var _ = syscall.SIGTERM
