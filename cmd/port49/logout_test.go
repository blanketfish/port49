package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/userconfig"
)

// `port49 logout` stops the person's agent, which holds the session, and deletes
// the certificate port49 issued (and a key kept in a file), so the next login asks
// again. It never deletes a key on a token or in a TPM, or a person's own files.

const logoutBroker = "https://broker.example:8443"

// leavingAgent is an agent on a socket that answers /status, and exits after
// /logout as the real one does: its socket server is shut and its socket gone.
// signedOut counts the logouts it was asked.
func leavingAgent(t *testing.T, broker string) (sock string, signedOut *atomic.Int32) {
	t.Helper()
	return leavingAgentKey(t, broker, "")
}

// leavingAgentKey is leavingAgent whose sign-in key is keyRef.
func leavingAgentKey(t *testing.T, broker, keyRef string) (sock string, signedOut *atomic.Int32) {
	t.Helper()
	return leavingAgentSlowStatus(t, broker, 0, keyRef)
}

// leavingAgentSlowStatus is an agent whose /status waits for statusTakes, as it does while its key is held for a
// touch; its /logout answers at once, with the broker and the key it holds.
func leavingAgentSlowStatus(t *testing.T, broker string, statusTakes time.Duration, keyRef ...string) (sock string, signedOut *atomic.Int32) {
	t.Helper()
	ref := ""
	if len(keyRef) > 0 {
		ref = keyRef[0]
	}
	d, err := os.MkdirTemp("", "p49c")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	sock = filepath.Join(d, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	signedOut = new(atomic.Int32)
	var srv *http.Server
	srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /status":
			time.Sleep(statusTakes)
			_ = json.NewEncoder(w).Encode(agent.Status{Broker: broker, KeyRef: ref})
		case "POST /logout":
			signedOut.Add(1)
			_ = json.NewEncoder(w).Encode(agent.LogoutInfo{Broker: broker, KeyRef: ref})
			go func() { time.Sleep(150 * time.Millisecond); _ = srv.Close(); _ = os.Remove(sock) }()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock, signedOut
}

// logoutHome is a home with a config file, and the files a login of the given
// store kept for logoutBroker. It returns the config's path and each file's path.
type logoutFiles struct{ config, cert, key, tpmCert, tpmKey, tokenCert string }

func logoutHome(t *testing.T, config string) logoutFiles {
	t.Helper()
	home := privateDir(t)
	t.Setenv("HOME", home)
	t.Setenv(userconfig.EnvConfig, "")
	machineIs(t, "aaaaaaaa")
	dir := filepath.Join(home, ".port49")
	if err := os.MkdirAll(filepath.Join(dir, "issued"), 0o700); err != nil {
		t.Fatal(err)
	}
	var f logoutFiles
	f.config = filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(f.config, []byte("broker: "+logoutBroker+"\n"+config), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.cert, f.key, err = userconfig.IssuedPaths(logoutBroker); err != nil {
		t.Fatal(err)
	}
	if f.tpmCert, f.tpmKey, err = userconfig.IssuedTPMPaths(logoutBroker); err != nil {
		t.Fatal(err)
	}
	if f.tokenCert, err = userconfig.IssuedTokenPaths(logoutBroker, "pkcs11:token=YubiKey;id=%01"); err != nil {
		t.Fatal(err)
	}
	return f
}

func keep(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestLogoutStopsTheAgentAndDeletesWhatLoginKept(t *testing.T) {
	for name, c := range map[string]struct {
		config       string
		kept, gone   func(f logoutFiles) []string
		keptSurvives func(f logoutFiles) []string
	}{
		"a file key": {"method: directory_password\nsign_in_key_store: file\n",
			func(f logoutFiles) []string { return []string{f.cert, f.key} },
			func(f logoutFiles) []string { return []string{f.cert, f.key} }, nil},
		"a key on a token": {"method: oidc\nsign_in_key_store: pkcs11\nsign_in_key: \"pkcs11:token=YubiKey;id=%01\"\n",
			func(f logoutFiles) []string { return []string{f.tokenCert} },
			func(f logoutFiles) []string { return []string{f.tokenCert} }, nil},
		"a key in a TPM": {"method: oidc\nsign_in_key_store: tpm\n",
			func(f logoutFiles) []string { return []string{f.tpmCert, f.tpmKey} },
			func(f logoutFiles) []string { return []string{f.tpmCert} },
			func(f logoutFiles) []string { return []string{f.tpmKey} }},
	} {
		t.Run(name, func(t *testing.T) {
			f := logoutHome(t, c.config)
			keep(t, c.kept(f)...)
			sock, signedOut := leavingAgent(t, logoutBroker)
			t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
			var out, errb bytes.Buffer
			code := run([]string{"logout"}, &out, &errb)
			if code != 0 || out.String() != "port49: signed out\n" || errb.Len() != 0 {
				t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
			}
			if signedOut.Load() != 1 {
				t.Fatalf("the agent was asked to sign out %d times", signedOut.Load())
			}
			for _, p := range c.gone(f) {
				if exists(p) {
					t.Errorf("%s is still there", p)
				}
			}
			if c.keptSurvives != nil {
				for _, p := range c.keptSurvives(f) {
					if !exists(p) {
						t.Errorf("%s was deleted: a key in a TPM is never deleted", p)
					}
				}
			}
			// The socket is gone when logout returns: a login that follows at once
			// finds no agent still listening.
			if _, err := os.Lstat(sock); err == nil {
				t.Error("logout returned while the agent still listened")
			}
		})
	}
}

// With no agent, a held certificate is still deleted, since a later login would
// use it with no sign-in; with neither, nobody was signed in, and that is no error.
func TestLogoutWithNoAgent(t *testing.T) {
	f := logoutHome(t, "method: directory_password\nsign_in_key_store: file\n")
	t.Setenv("PORT49_TEST_AGENT_SOCKET", filepath.Join(privateDir(t), "none.sock"))
	var out, errb bytes.Buffer
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: nobody was signed in\n" {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	keep(t, f.cert, f.key)
	out.Reset()
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: signed out\n" {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	if exists(f.cert) || exists(f.key) {
		t.Fatal("the held pair was left, so the next login would need no password")
	}
}

// A person's own certificate and key are never deleted; what port49 issued is, whatever the config names.
func TestLogoutNeverDeletesAPersonsOwnCertificate(t *testing.T) {
	own := privateDir(t)
	cert, key := filepath.Join(own, "me.pem"), filepath.Join(own, "me-key.pem")
	keep(t, cert, key)
	f := logoutHome(t, "method: certificate\ncert: "+cert+"\nkey: "+key+"\n")
	keep(t, f.cert, f.key) // what port49 issued is deleted all the same, whatever the config names
	sock, signedOut := leavingAgent(t, logoutBroker)
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	var out, errb bytes.Buffer
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: signed out\n" || signedOut.Load() != 1 {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	for _, p := range []string{cert, key} {
		if !exists(p) {
			t.Errorf("%s was deleted", p)
		}
	}
	for _, p := range []string{f.cert, f.key} {
		if exists(p) {
			t.Errorf("%s, which port49 issued, was left: the next login would need no password", p)
		}
	}
}

// Logout needs no config file: the agent says which broker it holds, and a login by
// flags is signed out the same.
func TestLogoutNeedsNoConfigFile(t *testing.T) {
	home := privateDir(t)
	t.Setenv("HOME", home)
	t.Setenv(userconfig.EnvConfig, "")
	sock, signedOut := leavingAgent(t, logoutBroker)
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	var out, errb bytes.Buffer
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: signed out\n" || signedOut.Load() != 1 {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}

// --help says what logout does not do, and the messages that used to say "stop that
// agent" name the command.
func TestLogoutHelpSaysWhatItDoesNotDo(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"logout", "--help"}, &out, &errb); code != 2 {
		t.Fatalf("code %d %q", code, errb.String())
	}
	help := out.String() + errb.String()
	for _, want := range []string{"device sessions", "port49 revoke", "another terminal", "does not answer"} {
		if !strings.Contains(help, want) {
			t.Errorf("the help lacks %q: %s", want, help)
		}
	}
}

// A login with another config than the default one: the key the agent holds names the certificate to delete.
func TestLogoutDeletesTheCertificateOfTheKeyTheAgentHolds(t *testing.T) {
	f := logoutHome(t, "method: oidc\n") // this config names no sign_in_key
	keep(t, f.tokenCert)
	sock, _ := leavingAgentKey(t, logoutBroker, "pkcs11:token=YubiKey;id=%01")
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	var out, errb bytes.Buffer
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: signed out\n" {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	if exists(f.tokenCert) {
		t.Fatal("the certificate for the key the agent held was left")
	}
}

// With the store on auto, logout looks in every store a login could have used: the file's pair, the TPM's
// certificate and the token's, whatever this login used (review finding 9).
func TestLogoutUnderAutoDeletesEveryStoresCertificate(t *testing.T) {
	f := logoutHome(t, "method: oidc\nsign_in_key: \"pkcs11:token=YubiKey;id=%01\"\n") // sign_in_key_store unset: auto
	keep(t, f.cert, f.key, f.tpmCert, f.tpmKey, f.tokenCert)
	t.Setenv("PORT49_TEST_AGENT_SOCKET", filepath.Join(privateDir(t), "none.sock"))
	var out, errb bytes.Buffer
	if code := run([]string{"logout"}, &out, &errb); code != 0 || out.String() != "port49: signed out\n" {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
	for name, p := range map[string]string{"file certificate": f.cert, "file key": f.key, "TPM certificate": f.tpmCert, "token certificate": f.tokenCert} {
		if exists(p) {
			t.Errorf("the %s is still there", name)
		}
	}
	if !exists(f.tpmKey) {
		t.Error("the TPM key file was deleted")
	}
}
