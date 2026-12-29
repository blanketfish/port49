//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/issuer"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/oidc/oidctest"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/termstyle"
	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/internal/userconfig"
)

// oidcLab is a real OIDC-only broker (newLabBrokerWith), issuing when
// newOIDCLab is told to, trusting an issuer whose authorization server
// signs alice in.
type oidcLab struct {
	*labBroker
	iss   *oidctest.Issuer
	as    *oidctest.AuthServer
	idpCA string
}

func newOIDCLab(t *testing.T, issue bool) *oidcLab { return newOIDCLabPIV(t, issue, nil) }

// newOIDCLabPIV is newOIDCLab for a broker holding piv's root as its
// attestation anchors, which a broker that asks for a touch needs.
func newOIDCLabPIV(t *testing.T, issue bool, piv *testpki.PIV) *oidcLab {
	t.Helper()
	iss := oidctest.NewIssuer(t)
	l := newLabBrokerOpts(t, labOpts{maxAge: 12 * time.Hour, iss: iss, issue: issue, piv: piv})
	o := &oidcLab{labBroker: l, iss: iss,
		as: iss.AuthServer(t, "port49-cli", "sub-alice", map[string]any{"preferred_username": "alice@example.com"})}
	o.as.Now = l.now
	o.idpCA = filepath.Join(privateDir(t), "idp-ca.pem")
	if err := os.WriteFile(o.idpCA, iss.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	return o
}

func (o *oidcLab) flags(t *testing.T, socket string, extra ...string) []string {
	t.Helper()
	t.Setenv("PORT49_TEST_AGENT_SOCKET", socket)
	return append([]string{"--oidc", "--broker", o.url, "--broker-ca", filepath.Join(o.dir, testpki.LabCA),
		"--oidc-ca", o.idpCA, "--oidc-redirect-port", "0"}, extra...)
}

// issuedPaths is where the login keeps this broker's certificate and key.
func (o *oidcLab) issuedPaths(t *testing.T) (string, string) {
	t.Helper()
	c, k, err := userconfig.IssuedPaths(o.url)
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

// holdCertificate writes a certificate the broker issued at at, for
// lifetime, and its key, where the login keeps them, as a login at that
// time would have.
func (o *oidcLab) holdCertificate(t *testing.T, at time.Time, lifetime time.Duration) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := o.b.Issuer.Issue(key.Public(), issuer.SignIn{Principal: "user:alice@example.com", Issuer: o.iss.URL,
		Subject: "sub-alice", Sid: "s-sub-alice", AuthTime: at, IssuedAt: at}, at, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := o.issuedPaths(t)
	if err := userconfig.WritePrivate(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"test key"); err != nil {
		t.Fatal(err)
	}
	if err := userconfig.WritePrivate(certPath, o.b.Issuer.PEM(c), "test certificate"); err != nil {
		t.Fatal(err)
	}
}

// driveBrowser makes the sign-in's browser the issuer's: it follows the
// provider's redirect to the loopback listener, as a person's does.
func driveBrowser(t *testing.T, iss *oidctest.Issuer) {
	t.Helper()
	saved, savedTerm := openBrowser, stdinIsTerminal
	openBrowser = func(u string) error {
		go func() { _ = iss.Browser()(u) }()
		return nil
	}
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { openBrowser, stdinIsTerminal = saved, savedTerm })
}

// agentLog is the log of the agent listening on sock.
func agentLog(sock string) string {
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(sock), "agent.log"))
	return string(b)
}

// credentialsNowhere fails if any text holds a value the provider issued,
// a PKCE verifier the login sent it, or the first line of the issued key's
// PEM.
func (o *oidcLab) credentialsNowhere(t *testing.T, texts ...string) {
	t.Helper()
	secrets := o.as.Issued()
	for _, g := range o.as.Grants() {
		if v := g.Get("code_verifier"); v != "" {
			secrets = append(secrets, v)
		}
	}
	_, keyPath := o.issuedPaths(t)
	if raw, err := os.ReadFile(keyPath); err == nil {
		if blk, _ := pem.Decode(raw); blk != nil {
			secrets = append(secrets, base64.StdEncoding.EncodeToString(blk.Bytes)[:40])
		}
	}
	for _, text := range texts {
		for _, v := range secrets {
			if strings.Contains(text, v) {
				t.Fatal("a code, a token, a verifier or the key reached the terminal or the agent's log")
			}
		}
	}
}

// peerPid is the pid of the process listening on sock.
func peerPid(t *testing.T, sock string) int {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var cred *syscall.Ucred
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	if cred == nil {
		t.Fatal("no peer credentials")
	}
	return int(cred.Pid)
}

// The real path: login signs in with the key's hash as the nonce, the broker
// issues, the key and certificate are kept 0600, the agent starts on them
// and refreshes once (D1: a key signature, no second sign-in), and `port49
// token` mints; the agent is non-dumpable; nothing the provider issued, nor
// the key, reaches the terminal or the log.
func TestLoginOIDCIssuesACertificateAndMints(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "port49: signed in at "+o.iss.URL+" as user:alice@example.com; your "+
			"certificate from "+o.url+" is valid until ") ||
		!strings.Contains(out.String(), "port49: logged in to "+o.url) ||
		!strings.Contains(out.String(), "\nrefreshed at ") || !strings.Contains(out.String(), "  leaf1 (alice)  extended to ") {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	certPath, keyPath := o.issuedPaths(t)
	held, s, err := heldCertificate(certPath, keyPath)
	if err != nil || s.Principal != "user:alice@example.com" || s.Sid != "s-sub-alice" {
		t.Fatalf("the held certificate: %+v %v", s, err)
	}
	want, _ := api.IssuanceNonce(held.PrivateKey.(crypto.Signer).Public())
	if q := o.as.Authorizations(); len(q) != 1 || q[0].Get("prompt") != "login" || q[0].Get("nonce") != want {
		t.Fatalf("%d sign-ins, the nonce the key's hash: %v", len(q), len(q) == 1 && q[0].Get("nonce") == want)
	}
	for _, p := range []string{certPath, keyPath} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", p, fi, err)
		}
	}
	// port49 marks the directory out of backups itself (no step for the user).
	if raw, err := os.ReadFile(filepath.Join(filepath.Dir(certPath), "CACHEDIR.TAG")); err != nil ||
		!strings.HasPrefix(string(raw), "Signature: 8a477f597d28d172789f06886806bc55") {
		t.Fatalf("the issued directory is not marked: %q %v", raw, err)
	}
	var tok, terr bytes.Buffer
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	if code := run([]string{"token", "leaf1"}, &tok, &terr); code != 0 || strings.TrimSpace(tok.String()) == "" {
		t.Fatalf("token: code %d stderr %q", code, terr.String())
	}
	if os.Getuid() != 0 {
		// A non-dumpable process's /proc/<pid> files are root's (proc(5)),
		// which a user namespace with root unmapped shows as the overflow
		// uid: either way, not this user's.
		fi, err := os.Stat(fmt.Sprintf("/proc/%d/environ", peerPid(t, sock)))
		if err != nil {
			t.Fatal(err)
		}
		if uid := fi.Sys().(*syscall.Stat_t).Uid; uid == uint32(os.Getuid()) {
			t.Fatalf("the agent is dumpable: its /proc/<pid>/environ is this user's (uid %d)", uid)
		}
		// And it makes no core file whatever the shell's ulimit says.
		if lim, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", peerPid(t, sock))); err == nil {
			for _, line := range strings.Split(string(lim), "\n") {
				if f := strings.Fields(line); strings.HasPrefix(line, "Max core file size") &&
					(len(f) < 6 || f[4] != "0" || f[5] != "0") {
					t.Fatalf("the agent's core limit: %q", line)
				}
			}
		}
	}
	o.credentialsNowhere(t, out.String(), errb.String(), terr.String(), agentLog(sock))
}

// A new user with nothing but the install's /etc/port49/config.yaml runs
// `port49 login` and signs in, and that is all: no file of their own, no
// flag (the socket is the test's), and ~/.port49 and its issued directory
// made 0700 (decision 43 ruling 24).
func TestTheSystemFileAloneIsAFirstLogin(t *testing.T) {
	o := newOIDCLab(t, true)
	sys := filepath.Join(privateDir(t), "config.yaml")
	// The CA lies beside the config, named by a relative path, both 0644, as docs/site/install/your-client.md says.
	ca, err := os.ReadFile(filepath.Join(o.dir, testpki.LabCA))
	if err == nil {
		err = os.WriteFile(filepath.Join(filepath.Dir(sys), "broker-ca.pem"), ca, 0o644)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sys, []byte("broker: "+o.url+"\nbroker_ca: broker-ca.pem"+
		"\nmethod: oidc\noidc_ca: "+o.idpCA+"\noidc_redirect_port: 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	systemConfig(t, sys)
	home := privateDir(t)
	t.Setenv("HOME", home)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	if code := run([]string{"login"}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "port49: signed in at "+o.iss.URL+" as user:alice@example.com") ||
		!strings.Contains(out.String(), "port49: logged in to "+o.url) {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	certPath, _ := o.issuedPaths(t)
	for _, d := range []string{filepath.Join(home, ".port49"), filepath.Dir(certPath)} {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 || !strings.HasPrefix(certPath, d) {
			t.Fatalf("%s: %v %v", d, fi, err)
		}
	}
}

// After the sign-in, no browser: a login with the agent running refreshes by
// the key; a new agent over the held certificate (a reboot) signs in no more
// and extends the device sessions an earlier login left (D1); `port49
// refresh` is a key signature; --sign-in with the agent running is refused.
func TestALoginOverAHeldCertificateSignsInNoMore(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 {
		t.Fatalf("login: %d %q", code, errb.String())
	}
	o.step(11 * time.Second) // past the connection's refresh pacing
	out.Reset()
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.HasPrefix(out.String(), "port49: already logged in to "+o.url+" as user:alice@example.com; refreshing\n") ||
		!strings.Contains(out.String(), "extended to") {
		t.Fatalf("with the agent running: code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	stopAgentAt(sock)
	out.Reset()
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.HasPrefix(out.String(), "port49: using your certificate for user:alice@example.com (signed in at "+o.iss.URL) ||
		!strings.Contains(out.String(), "  leaf1 (alice)  extended to ") {
		t.Fatalf("a new agent: code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	o.step(11 * time.Second)
	out.Reset()
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	if code := run([]string{"refresh"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "extended to") {
		t.Fatalf("refresh: code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	errb.Reset()
	if code := run(append([]string{"login"}, o.flags(t, sock, "--sign-in")...), &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "run `port49 logout` first") {
		t.Fatalf("--sign-in with the agent running: code %d stderr %q", code, errb.String())
	}
	if n := len(o.as.Authorizations()); n != 1 {
		t.Fatalf("%d sign-ins; one was due", n)
	}
	o.credentialsNowhere(t, out.String(), errb.String(), agentLog(sock))
}

// `port49 logout` stops the real agent and deletes the certificate it issued, so
// the next login signs in again instead of using the held one with no password.
func TestLogoutThenLoginSignsInAgain(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 {
		t.Fatalf("login: %d %q", code, errb.String())
	}
	certPath, keyPath := o.issuedPaths(t)
	if !exists(certPath) || !exists(keyPath) {
		t.Fatal("the login kept no pair")
	}
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	out.Reset()
	errb.Reset()
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: signed out\n" {
		t.Fatalf("logout: code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	if exists(certPath) || exists(keyPath) {
		t.Fatal("logout left the issued pair, so the next login would need no password")
	}
	if _, err := os.Lstat(sock); err == nil {
		t.Fatal("the agent's socket is still there")
	}
	out.Reset()
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: nobody was signed in\n" {
		t.Fatalf("a second logout: code %d stdout %q", code, out.String())
	}
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "port49: signed in at ") || len(o.as.Authorizations()) != 2 {
		t.Fatalf("login after logout: code %d stdout %q stderr %q, %d sign-ins", code, out.String(), errb.String(),
			len(o.as.Authorizations()))
	}
}

// A held certificate with under a quarter of its life left is replaced by a
// sign-in (ruling 12).
func TestALateCertificateSignsInAgain(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.holdCertificate(t, time.Now().Add(-11*time.Hour), 12*time.Hour)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "port49: signed in at ") || len(o.as.Authorizations()) != 1 {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}

// The provider down at 3am, a late certificate still valid: the login says
// the provider did not answer, uses the certificate, and the agent mints
// (rulings 12 and 17).
func TestAProviderOutageUsesAHeldCertificate(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.holdCertificate(t, time.Now().Add(-11*time.Hour), 12*time.Hour)
	o.iss.Close()
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(errb.String(), "did not answer") || !strings.Contains(errb.String(), "needs no identity provider") ||
		!strings.Contains(errb.String(), "until your identity provider answers") ||
		!strings.Contains(out.String(), "port49: logged in to "+o.url) {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	var tok, terr bytes.Buffer
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	if code := run([]string{"token", "leaf1"}, &tok, &terr); code != 0 {
		t.Fatalf("token: code %d stderr %q", code, terr.String())
	}
}

// The provider down, nothing held: said at once, exit 1, no agent started.
func TestAProviderOutageWithNoCertificateSaysSo(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.iss.Close()
	sock := privateSocket(t)
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "did not answer") || !strings.Contains(errb.String(), "cannot sign you in until it answers") {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
	if _, err := os.Stat(sock); err == nil {
		t.Fatal("an agent started")
	}
}

// A held certificate whose sign-in a logout ended: the new agent's refresh
// is refused in the broker's words, the login removes the certificate and
// its key, and says the next login signs in (ruling 12; R6).
func TestARevokedHeldCertificateIsRemoved(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 {
		t.Fatalf("login: %d %q", code, errb.String())
	}
	stopAgentAt(sock)
	if _, err := o.b.Logout(context.Background(), oidc.LogoutToken{Issuer: o.iss.URL, Sid: "s-sub-alice",
		IssuedAt: o.now(), Domains: []string{"example.com"}}, "backchannel_logout "+o.iss.URL); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "the broker refused your certificate") ||
		!strings.Contains(errb.String(), "back-channel logout") || !strings.Contains(errb.String(), "it is removed") {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
	certPath, keyPath := o.issuedPaths(t)
	for _, p := range []string{certPath, keyPath} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s is still there: %v", p, err)
		}
	}
}

// M4: an operator revokes one certificate by serial, and the agent's bind is
// refused credential_revoked: the same as a refused refresh (R6), the pair is
// removed and the broker's words said, not kept to fail on each later login.
func TestAHeldCertificateRevokedBySerialIsRemovedAtBind(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.holdCertificate(t, time.Now(), 12*time.Hour)
	certPath, keyPath := o.issuedPaths(t)
	held, _, err := heldCertificate(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	mark := store.Revocation{Kind: store.RevocationCert,
		Key: store.CertKey(held.Leaf.Issuer.String(), held.Leaf.SerialNumber.Text(16)), At: o.now(), Origin: "test"}
	if err := o.st.PutRevocation(context.Background(), mark); err != nil {
		t.Fatal(err)
	}
	o.bl.Revoked(mark, true) // as port49d's watch hands the listener its marks
	code, out, errb := o.login(t)
	if code != 1 || !strings.Contains(errb, "the broker refused your certificate: this certificate was revoked at ") ||
		!strings.Contains(errb, "it is removed") || strings.Contains(errb, "--sign-in") {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
	for _, p := range []string{certPath, keyPath} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s is still there: %v", p, err)
		}
	}
}

// A held certificate the broker refuses at the handshake (its clock past the
// certificate's end, this host's not): the login says to sign in again.
func TestABrokerThatRefusesAHeldCertificateSaysToSignIn(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 {
		t.Fatalf("login: %d %q", code, errb.String())
	}
	stopAgentAt(sock)
	o.step(13 * time.Hour)
	errb.Reset()
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "`port49 login --sign-in` signs you in again") || len(o.as.Authorizations()) != 1 {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
}

// With no browser, the address is printed and a pasted one completes the
// sign-in (ruling 5).
func TestLoginOIDCWithAPastedAddress(t *testing.T) {
	o := newOIDCLab(t, true)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	urls := make(chan string, 1)
	saved := [3]any{openBrowser, stdinIsTerminal, readPaste}
	openBrowser = func(u string) error { urls <- u; return fmt.Errorf("no display") }
	stdinIsTerminal = func() bool { return true }
	readPaste = func(context.Context) (string, error) { return o.iss.Redirected(<-urls) }
	t.Cleanup(func() {
		openBrowser = saved[0].(func(string) error)
		stdinIsTerminal = saved[1].(func() bool)
		readPaste = saved[2].(func(context.Context) (string, error))
	})
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(errb.String(), "open this address in a browser") ||
		!strings.Contains(errb.String(), "paste it here (it is not shown)") {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	o.credentialsNowhere(t, out.String(), errb.String())
}

// No browser and no terminal, with an ephemeral port: said at once, naming
// the two ways that work (ruling 5).
func TestLoginOIDCWithNoWayBackSaysSoAtOnce(t *testing.T) {
	o := newOIDCLab(t, true)
	saved, savedTerm := openBrowser, stdinIsTerminal
	openBrowser = func(string) error { return fmt.Errorf("no display") }
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { openBrowser, stdinIsTerminal = saved, savedTerm })
	var out, errb bytes.Buffer
	start := time.Now()
	if code := run(append([]string{"login"}, o.flags(t, privateSocket(t))...), &out, &errb); code != 1 ||
		time.Since(start) > 10*time.Second || !strings.Contains(errb.String(), "ssh -t") ||
		!strings.Contains(errb.String(), "--oidc-redirect-port") || strings.Contains(errb.String(), "https://") {
		t.Fatalf("code %d after %s, stderr %q", code, time.Since(start), errb.String())
	}
}

// A provider that answers and is refused is not an outage: waiting changes
// nothing, so the login does not say to wait for it.
func TestADiscoveryRefusalIsNotAnOutage(t *testing.T) {
	o := newOIDCLab(t, true)
	o.iss.Discovery(func(d map[string]any) { d["code_challenge_methods_supported"] = []string{"plain"} })
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, privateSocket(t))...), &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "S256") || strings.Contains(errb.String(), "until it answers") {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
}

// A broker that issues nothing is said, before any sign-in.
func TestABrokerThatIssuesNothingIsSaid(t *testing.T) {
	o := newOIDCLab(t, false)
	driveBrowser(t, o.iss)
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, privateSocket(t))...), &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "issues no certificates") || len(o.as.Authorizations()) != 0 {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
}

// loginWithALateCertificate runs a login over a held certificate with an
// hour left of twelve, so it signs in, and returns what it said. The agent
// is stopped at the test's end.
func (o *oidcLab) loginWithALateCertificate(t *testing.T) (code int, out, errb string) {
	t.Helper()
	o.holdCertificate(t, time.Now().Add(-11*time.Hour), 12*time.Hour)
	return o.login(t)
}

// login is `port49 login` over whatever certificate is held.
func (o *oidcLab) login(t *testing.T) (code int, out, errb string) {
	t.Helper()
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var so, se bytes.Buffer
	code = run(append([]string{"login"}, o.flags(t, sock)...), &so, &se)
	return code, so.String(), se.String()
}

// Ruling 17: a held certificate outlives any failure of the sign-in, not
// only a provider that does not answer. Discovery up, the login refused.
func TestAFailedSignInUsesAHeldCertificate(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.as.Deny("access_denied")
	code, out, errb := o.loginWithALateCertificate(t)
	if code != 0 || !strings.Contains(errb, "using your certificate for user:alice@example.com until ") ||
		!strings.Contains(out, "port49: logged in to "+o.url) {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
}

// K2: a broker that does not answer is not a sign-in problem. With a held
// certificate the login says so and when the certificate ends, starts no
// agent that cannot connect, and never suggests --sign-in, which would cost a
// password and MFA to fail at the same broker.
func TestABrokerThatDoesNotAnswerSaysToTryAgain(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.holdCertificate(t, time.Now().Add(-11*time.Hour), 12*time.Hour)
	o.stop()
	code, out, errb := o.login(t)
	if code != 1 || out != "" || strings.Contains(errb, "--sign-in") ||
		!strings.Contains(errb, "the broker at "+o.url+" did not answer; your certificate is valid until ") ||
		!strings.Contains(errb, "; try again when it answers") || len(o.as.Authorizations()) != 0 {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
}

// N1: a fresh held certificate starts the agent without asking the broker
// first; when the broker is down the agent cannot connect, and the login says
// what K2 says instead of hinting at a sign-in that would fail the same way.
func TestAFreshHeldCertificateWithTheBrokerDownSaysToTryAgain(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.holdCertificate(t, time.Now(), 12*time.Hour)
	o.stop()
	code, out, errb := o.login(t)
	if code != 1 || strings.Contains(errb, "--sign-in") ||
		!strings.Contains(errb, "the broker at "+o.url+" did not answer; your certificate is valid until ") ||
		!strings.Contains(errb, "; try again when it answers") || len(o.as.Authorizations()) != 0 {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
}

// With nothing held the same broker is said without the certificate clause.
func TestABrokerThatDoesNotAnswerWithNothingHeld(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.stop()
	code, out, errb := o.login(t)
	if code != 1 || out != "" || strings.Contains(errb, "--sign-in") || strings.Contains(errb, "your certificate is valid") ||
		!strings.Contains(errb, "the broker at "+o.url+" did not answer; try again when it answers") {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
}

// K1: a write of the new pair that fails (a full disk at 3am) leaves the held
// key and certificate byte for byte as they were, and the fallback runs on
// them, naming the certificate on disk.
func TestAFailedWriteOfTheNewPairLeavesTheHeldPairWorking(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.holdCertificate(t, time.Now().Add(-11*time.Hour), 12*time.Hour)
	certPath, keyPath := o.issuedPaths(t)
	heldCert, _ := os.ReadFile(certPath)
	heldKey, _ := os.ReadFile(keyPath)
	saved := writeIssuedPair
	writeIssuedPair = func(...userconfig.PrivateFile) error { return errors.New("no space left on device") }
	t.Cleanup(func() { writeIssuedPair = saved })
	code, out, errb := o.login(t)
	if code != 0 || !strings.Contains(errb, "no space left on device") ||
		!strings.Contains(errb, "using your certificate for user:alice@example.com until ") ||
		!strings.Contains(out, "port49: logged in to "+o.url) {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
	if c, _ := os.ReadFile(certPath); !bytes.Equal(c, heldCert) {
		t.Fatal("the held certificate changed")
	}
	if k, _ := os.ReadFile(keyPath); !bytes.Equal(k, heldKey) {
		t.Fatal("the held key changed")
	}
}

// No browser and no terminal on a restart: the way back is missing, and the
// held certificate carries on.
func TestNoWayBackUsesAHeldCertificate(t *testing.T) {
	o := newOIDCLab(t, true)
	saved, savedTerm := openBrowser, stdinIsTerminal
	openBrowser = func(string) error { return fmt.Errorf("no display") }
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { openBrowser, stdinIsTerminal = saved, savedTerm })
	code, out, errb := o.loginWithALateCertificate(t)
	if code != 0 || !strings.Contains(errb, "ssh -t") || !strings.Contains(errb, "using your certificate for ") ||
		!strings.Contains(out, "port49: logged in to "+o.url) {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
}

// M1: the config says the broker's CA is unusable, so no one signs in for a
// certain 503: nothing held is said at once (exit 1, no sign-in begun).
func TestAnIssuanceOutageIsSaidBeforeAnySignIn(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.b.Issuer.Unavailable = errors.New("ca expired")
	code, out, errb := o.login(t)
	if code != 1 || out != "" || len(o.as.Authorizations()) != 0 ||
		!strings.Contains(errb, "the broker cannot issue certificates now (its issuing CA is unavailable); tell its operator") {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
}

// The broker's CA unusable (said in /v1/config, so before any sign-in): the
// held certificate carries on.
func TestAnIssuanceOutageUsesAHeldCertificate(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.holdCertificate(t, time.Now().Add(-11*time.Hour), 12*time.Hour)
	o.b.Issuer.Unavailable = errors.New("ca expired")
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(errb.String(), "tell its operator") || len(o.as.Authorizations()) != 0 ||
		!strings.Contains(errb.String(), "using your certificate for ") ||
		!strings.Contains(out.String(), "port49: logged in to "+o.url) {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}

// A 401 for a stale sign-in says nothing against the held certificate, which
// the broker still judges on every use: it carries on.
func TestAStaleSignInUsesAHeldCertificate(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.as.SetAuthTime(o.now().Add(-time.Hour)) // a provider that did not honour prompt=login
	o.holdCertificate(t, time.Now().Add(-11*time.Hour), 12*time.Hour)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(errb.String(), "sign_in_not_fresh") ||
		!strings.Contains(errb.String(), "using your certificate for ") ||
		!strings.Contains(out.String(), "port49: logged in to "+o.url) {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}

// credential_revoked at the sign-in is the broker saying this person is
// revoked: the held certificate is not the way round it, and no agent starts.
func TestARevokedSignInDoesNotFallBackToAHeldCertificate(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.holdCertificate(t, time.Now().Add(-11*time.Hour), 12*time.Hour)
	if err := o.st.PutRevocation(context.Background(), store.Revocation{Kind: store.RevocationPrincipal,
		Key: "user:alice@example.com", At: o.now(), Origin: "test"}); err != nil {
		t.Fatal(err)
	}
	sock := privateSocket(t)
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "credential_revoked") || strings.Contains(errb.String(), "using your certificate") {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	if _, err := os.Stat(sock); err == nil {
		t.Fatal("an agent started")
	}
}

// A certificate with another key's file beside it is not used: the login
// signs in instead.
func TestAHeldCertificateWithAnotherKeyIsNotUsed(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.holdCertificate(t, time.Now(), 12*time.Hour)
	certPath, keyPath := o.issuedPaths(t)
	other, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	o.holdCertificate(t, time.Now(), 12*time.Hour) // a new certificate and key
	if err := userconfig.WritePrivate(keyPath, other, "test key"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := heldCertificate(certPath, keyPath); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a certificate with another key: %v", err)
	}
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(errb.String(), "your held certificate is not used") || len(o.as.Authorizations()) != 1 {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}

// An agent running on a late certificate ends with it: the login says when,
// and how to renew before then.
func TestALateCertificateUnderARunningAgentSaysWhenItEnds(t *testing.T) {
	o := newOIDCLab(t, true)
	o.holdCertificate(t, time.Now().Add(-11*time.Hour), 12*time.Hour)
	o.iss.Close() // the sign-in is down, so the late certificate is what starts the agent
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 {
		t.Fatalf("first login: %d %q", code, errb.String())
	}
	o.step(11 * time.Second)
	out.Reset()
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "port49: your certificate ends at ") ||
		!strings.Contains(out.String(), "run `port49 logout`, then `port49 login`") {
		t.Fatalf("second login: code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}

// At a terminal a login says one thing at its end, and not the broker's address, the certificate's end in
// UTC, the agent's pid or its log; a pipe gets the lines scripts read.
func TestALoginAtATerminalEndsWithOneLine(t *testing.T) {
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	t.Setenv(runCLIEnv, "1")
	saved := styleOf
	t.Cleanup(func() { styleOf = saved })
	styleOf = func(io.Writer) termstyle.Style { return plainTerminal }
	var out, errb bytes.Buffer
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 {
		t.Fatalf("login: %d %q", code, errb.String())
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "Signed in as user:alice@example.com until ") || !strings.HasSuffix(last, "h)") && !strings.HasSuffix(last, "m)") {
		t.Fatalf("the last line: %q\n%s", last, out.String())
	}
	for _, old := range []string{"logged in to", "agent pid", "signed in at", "refreshed at", "no live device session"} {
		if strings.Contains(out.String(), old) {
			t.Errorf("a terminal is told %q:\n%s", old, out.String())
		}
	}
	if len(lines) > 2 {
		t.Errorf("%d lines, want the device sessions it extended and the closing line:\n%s", len(lines), out.String())
	}
	// A second login, to the agent already running: the same line.
	out.Reset()
	o.step(11 * time.Second)
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "Signed in as user:alice@example.com until ") || strings.Contains(out.String(), "already logged in") {
		t.Fatalf("a second login: %d %q %q", code, out.String(), errb.String())
	}
	// Not a terminal: the lines scripts read, unchanged.
	styleOf = func(io.Writer) termstyle.Style { return termstyle.Style{} }
	out.Reset()
	stopAgentAt(sock)
	if code := run(append([]string{"login"}, o.flags(t, sock)...), &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "port49: logged in to "+o.url) || !strings.Contains(out.String(), "agent pid ") {
		t.Fatalf("a pipe: %d %q %q", code, out.String(), errb.String())
	}
}
