//go:build linux

package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/userconfig"
)

// Review findings 1 to 3 of c4c5cde4f: logout says "signed out" or "nobody was signed in" only
// when that is known to be true.

// An agent that takes the connection and never answers (stopped, or stuck in its key's library),
// here in this very process, which logout must never signal.
func TestALogoutWithASilentAgentIsNotNobodySignedIn(t *testing.T) {
	logoutHome(t, "method: directory_password\nsign_in_key_store: file\n")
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

// startSilent starts a process that holds sock and never answers. As an agent its command line is
// `<binary> agent`; otherwise it is a test helper that merely listens (a program that forwards the socket, say).
func startSilent(t *testing.T, sock string, asAgent bool) (reaped chan struct{}, pid int) {
	t.Helper()
	var cmd *exec.Cmd
	if asAgent {
		cmd = exec.Command(os.Args[0], "agent")
	} else {
		cmd = exec.Command(os.Args[0], "-test.run=^TestHelperSilentAgent$")
	}
	cmd.Env = append(os.Environ(), "PORT49_HELPER_SILENT_SOCK="+sock)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reaped = make(chan struct{})
	go func() { _ = cmd.Wait(); close(reaped) }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	for i := 0; i < 100 && !exists(sock); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	return reaped, cmd.Process.Pid
}

func quickAnswerWait(t *testing.T) {
	saved := agentAnswerWait
	agentAnswerWait = 300 * time.Millisecond
	t.Cleanup(func() { agentAnswerWait = saved })
}

// A silent agent that is provably this user's own port49 agent is ended.
func TestALogoutEndsASilentAgentItCanProveIsTheirs(t *testing.T) {
	f := logoutHome(t, "method: directory_password\nsign_in_key_store: file\n")
	keep(t, f.cert, f.key)
	sock := privateSocket(t)
	reaped, _ := startSilent(t, sock, true)
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	quickAnswerWait(t)
	var out, errb bytes.Buffer
	// The agent never named its broker, so the config's is the one cleaned, and the person is told of the rest.
	code := run([]string{"logout", "--broker", logoutBroker}, &out, &errb)
	select {
	case <-reaped:
	case <-time.After(time.Second):
		t.Fatalf("the silent agent is still running: code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	if code != 0 || out.String() != "port49: signed out\n" || exists(f.cert) {
		t.Fatalf("code %d stdout %q stderr %q; certificate left: %v", code, out.String(), errb.String(), exists(f.cert))
	}
}

// A process at the socket that is not a port49 agent (an ssh -L or a socat that forwards it) gets no signal.
func TestALogoutSignalsNothingThatIsNotAnAgent(t *testing.T) {
	logoutHome(t, "method: directory_password\nsign_in_key_store: file\n")
	sock := privateSocket(t)
	reaped, _ := startSilent(t, sock, false)
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	quickAnswerWait(t)
	var out, errb bytes.Buffer
	code := run([]string{"logout"}, &out, &errb)
	select {
	case <-reaped:
		t.Fatal("a process that is not an agent was signalled")
	case <-time.After(500 * time.Millisecond):
	}
	if code != 1 || strings.Contains(out.String(), "signed out") || !strings.Contains(errb.String(), "not shown to be a port49 agent") {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}

// If the socket no longer names the same process just before the signal, nothing is signalled (pid reuse).
func TestALogoutSignalsNothingWhenTheSocketNamesAnotherProcessNow(t *testing.T) {
	logoutHome(t, "method: directory_password\nsign_in_key_store: file\n")
	sock := privateSocket(t)
	reaped, pid := startSilent(t, sock, true)
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	quickAnswerWait(t)
	saved := presenceAgain
	presenceAgain = func(c *agent.Client) (bool, int, error) { return true, pid + 1, nil }
	t.Cleanup(func() { presenceAgain = saved })
	var out, errb bytes.Buffer
	code := run([]string{"logout"}, &out, &errb)
	select {
	case <-reaped:
		t.Fatal("the process was signalled although the socket named another one")
	case <-time.After(500 * time.Millisecond):
	}
	if code != 1 || strings.Contains(out.String(), "signed out") {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}

// An agent that ended with its broker unknown (a login by flags, no config file) may leave its certificate: said, and
// exit 1, with the way to delete it.
func TestAnEndedSilentAgentWithNoKnownBrokerSaysACertificateMayBeLeft(t *testing.T) {
	home := privateDir(t)
	t.Setenv("HOME", home)
	t.Setenv(userconfig.EnvConfig, "")
	cert, key, err := userconfig.IssuedPaths(logoutBroker)
	if err != nil {
		t.Fatal(err)
	}
	keep(t, cert, key)
	sock := privateSocket(t)
	reaped, _ := startSilent(t, sock, true)
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	quickAnswerWait(t)
	var out, errb bytes.Buffer
	code := run([]string{"logout"}, &out, &errb)
	<-reaped
	if code != 1 || strings.Contains(out.String(), "signed out") || !strings.Contains(errb.String(), "port49 logout --broker URL") {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	// The way it names works.
	out.Reset()
	if code := run([]string{"logout", "--broker", logoutBroker}, &out, &errb); code != 0 || exists(cert) {
		t.Fatalf("with --broker: code %d %q; certificate left: %v", code, out.String(), exists(cert))
	}
}

// An agent whose key is held for a touch in another window answers /logout at once, with its broker: it never
// looks silent, and its certificate is found (review finding 16).
func TestAnAgentHoldingItsKeyForATouchStillAnswersLogout(t *testing.T) {
	f := logoutHome(t, "method: oidc\nsign_in_key_store: file\n")
	keep(t, f.cert, f.key)
	sock, _ := leavingAgentSlowStatus(t, logoutBroker, 3*time.Second)
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	quickAnswerWait(t)
	var out, errb bytes.Buffer
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: signed out\n" || exists(f.cert) {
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

// The login used another config, whose store is not the one this config names (review finding 3).
func TestANamedStoreDoesNotHideTheOtherLoginsCertificate(t *testing.T) {
	for name, c := range map[string]struct {
		config, ref string
		kept        func(f logoutFiles) string
	}{
		"config says file, the agent holds a token key": {"sign_in_key_store: file\n", "pkcs11:token=YubiKey;id=%01",
			func(f logoutFiles) string { return f.tokenCert }},
		"config says pkcs11, the agent holds a file key": {"sign_in_key_store: pkcs11\nsign_in_key: \"pkcs11:token=YubiKey;id=%01\"\n", "",
			func(f logoutFiles) string { return f.cert }},
		"config says tpm, the agent holds a file key": {"sign_in_key_store: tpm\n", "", func(f logoutFiles) string { return f.cert }},
	} {
		t.Run(name, func(t *testing.T) {
			f := logoutHome(t, "method: oidc\n"+c.config)
			keep(t, c.kept(f))
			sock, _ := leavingAgentKey(t, logoutBroker, c.ref)
			t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
			var out, errb bytes.Buffer
			code := run([]string{"logout"}, &out, &errb)
			if code != 0 || exists(c.kept(f)) {
				t.Errorf("code %d %q: the certificate that login kept is %v", code, out.String(), exists(c.kept(f)))
			}
		})
	}
}

// An agent that answers /logout and names no broker: the agent is stopped, but the certificate may be left, and
// logout says so (re-review finding 22).
func TestAnAgentThatNamesNoBrokerLeavesTheWordsAndExit1(t *testing.T) {
	f := logoutHome(t, "method: oidc\nsign_in_key_store: file\n")
	keep(t, f.cert, f.key)
	sock, _ := leavingAgent(t, "") // answers /logout with no broker
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	var out, errb bytes.Buffer
	code := run([]string{"logout"}, &out, &errb)
	if code != 1 || strings.Contains(out.String(), "signed out") || !strings.Contains(errb.String(), "port49 logout --broker URL") {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}

// The advice after an agent that never named its broker covers a login made with another config file (re-review
// finding 21): it says so, and following it deletes the certificate that config's token key made.
func TestTheAdviceAfterASilentAgentNamesTheConfigFile(t *testing.T) {
	f := logoutHome(t, "")
	keep(t, f.tokenCert)
	sock := privateSocket(t)
	reaped, _ := startSilent(t, sock, true)
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	quickAnswerWait(t)
	var out, errb bytes.Buffer
	run([]string{"logout"}, &out, &errb)
	<-reaped
	if !strings.Contains(errb.String(), "`--config FILE`") {
		t.Fatalf("the advice does not name --config: %q", errb.String())
	}
	other := filepath.Join(filepath.Dir(f.config), "other.yaml")
	if err := os.WriteFile(other, []byte("broker: "+logoutBroker+"\nsign_in_key_store: pkcs11\nsign_in_key: \"pkcs11:token=YubiKey;id=%01\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"logout", "--broker", logoutBroker, "--config", other}, &out, &errb); code != 0 || exists(f.tokenCert) {
		t.Fatalf("following the advice: code %d %q %q; token certificate left: %v", code, out.String(), errb.String(), exists(f.tokenCert))
	}
}

// Only a command line that is a port49 agent's is signalled: not an `agent` of another program (finding 22).
func TestOnlyAPort49AgentCommandLineIsAnAgent(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"/usr/local/bin/port49", "agent", "--broker", "b"}, true},
		{[]string{"port49", "agent"}, true},
		{[]string{"/usr/bin/socat", "agent"}, false},
		{[]string{"/usr/local/bin/port49", "login"}, false},
		{[]string{"/usr/local/bin/port49"}, false},
		{nil, false},
	} {
		if got := isAgentCommand(c.args); got != c.want {
			t.Errorf("%q: %v, want %v", c.args, got, c.want)
		}
	}
}

// Every store is looked in, the Secure Enclave's too: only a Mac can make its certificate, so the list itself is
// what a test can hold on another system (finding 22).
func TestLogoutLooksInEveryStore(t *testing.T) {
	got := issuedStoresToClean("")
	for _, want := range []string{storeFile, storeTPM, storeEncl} {
		if !slices.Contains(got, want) {
			t.Errorf("the stores %v lack %s", got, want)
		}
	}
	if slices.Contains(got, storePKCS) {
		t.Error("the token's store is looked in with no key reference")
	}
	if !slices.Contains(issuedStoresToClean("pkcs11:token=lab;id=%01"), storePKCS) {
		t.Error("the token's store is not looked in with a key reference")
	}
}
