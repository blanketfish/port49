//go:build hwkey && linux

package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/blanketfish/port49/internal/hwkey/hwtest"
	"github.com/blanketfish/port49/internal/hwkey/tpm"
	"github.com/blanketfish/port49/internal/issuer"
	"github.com/blanketfish/port49/internal/userconfig"
)

// loginTo runs `port49 login --oidc` against o on sock and returns what it
// said.
func (o *oidcLab) loginOn(t *testing.T, sock string, extra ...string) (code int, out, errb string) {
	t.Helper()
	t.Setenv(runCLIEnv, "1")
	var so, se bytes.Buffer
	code = run(append([]string{"login"}, o.flags(t, sock, extra...)...), &so, &se)
	return code, so.String(), se.String()
}

func readPair(t *testing.T, paths ...string) [][]byte {
	t.Helper()
	var out [][]byte
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// certKey is the public key of the PEM certificate at path.
func leafAt(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		t.Fatalf("%s holds no PEM", path)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// On a TPM: `port49 login --oidc` makes its key there. Its file is
// <host>_<port>.<machine>.tpmkey, 0600, with no .key beside it; the
// certificate's key is the TPM's; the agent it starts, a process of its own
// that dials the same TPM, refreshes with it; and a later login finds the pair
// and signs in no more.
func TestLoginOIDCKeepsItsKeyInTheTPM(t *testing.T) {
	hwtest.SWTPM(t)
	machineIs(t, "aaaaaaaa")
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	code, out, errb := o.loginOn(t, sock)
	if code != 0 || !strings.Contains(errb, "the key is made in this machine's TPM") ||
		!strings.Contains(out, "port49: signed in at "+o.iss.URL) || !strings.Contains(out, "\nrefreshed at ") ||
		!strings.Contains(out, "  leaf1 (alice)  extended to ") {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
	fileCert, fileKey := o.issuedPaths(t)
	tpmCert, tpmKey, err := userconfig.IssuedTPMPaths(o.url)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(tpmKey, ".aaaaaaaa.tpmkey") || !strings.HasSuffix(tpmCert, ".aaaaaaaa.pem") {
		t.Fatalf("the TPM pair is named %s and %s", tpmKey, tpmCert)
	}
	for _, p := range []string{tpmCert, tpmKey} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", p, fi, err)
		}
	}
	for _, p := range []string{fileKey, fileCert, tpmKey + ".new"} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s was written", p)
		}
	}
	s, err := tpm.Open(tpmKey)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if pub := leafAt(t, tpmCert).PublicKey; !s.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(pub) {
		t.Fatal("the certificate's key is not the TPM's")
	}
	// The key never was in a file the agent or the log could show.
	o.credentialsNowhere(t, out, errb, agentLog(sock))
	// A new agent over the held pair: no sign-in, a key signature, the TPM
	// dialed again by the agent process.
	stopAgentAt(sock)
	o.step(11 * time.Second)
	code, out, errb = o.loginOn(t, sock)
	if code != 0 || !strings.HasPrefix(out, "port49: using your certificate for user:alice@example.com (signed in at "+o.iss.URL) ||
		!strings.Contains(out, "  leaf1 (alice)  extended to ") || n(o) != 1 {
		t.Fatalf("a new agent: code %d stdout %q stderr %q (%d sign-ins)", code, out, errb, n(o))
	}
}

func n(o *oidcLab) int { return len(o.as.Authorizations()) }

// A held pair is found by the TPM key file with no .key, and loads through
// the TPM.
func TestAHeldTPMPairLoads(t *testing.T) {
	hwtest.SWTPM(t)
	machineIs(t, "aaaaaaaa")
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	if code, out, errb := o.loginOn(t, sock); code != 0 {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
	pair, c, si, err := findHeld(&sessionFlags{broker: o.url})
	if err != nil || pair.store != "tpm" || si.Principal != "user:alice@example.com" || c.Leaf == nil {
		t.Fatalf("the held pair: %+v %+v %v", pair, si, err)
	}
}

// A shared home (pre-flight I12): another machine's pair is no held pair, so
// this machine signs in, writes its own, and leaves the other's byte for byte.
func TestASecondMachineLeavesTheFirstsTPMPairAlone(t *testing.T) {
	hwtest.SWTPM(t)
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	machineIs(t, "bbbbbbbb")
	if code, out, errb := o.loginOn(t, sock); code != 0 {
		t.Fatalf("machine b: code %d stdout %q stderr %q", code, out, errb)
	}
	bCert, bKey, _ := userconfig.IssuedTPMPaths(o.url)
	before := readPair(t, bCert, bKey)
	stopAgentAt(sock)
	machineIs(t, "aaaaaaaa")
	o.step(11 * time.Second)
	code, out, errb := o.loginOn(t, sock)
	if code != 0 || !strings.Contains(out, "port49: signed in at ") || n(o) != 2 {
		t.Fatalf("machine a: code %d stdout %q stderr %q (%d sign-ins)", code, out, errb, n(o))
	}
	aCert, aKey, _ := userconfig.IssuedTPMPaths(o.url)
	if aCert == bCert || aKey == bKey {
		t.Fatalf("both machines name %s", aKey)
	}
	after := readPair(t, bCert, bKey)
	for i := range before {
		if !bytes.Equal(before[i], after[i]) {
			t.Errorf("machine b's file %d changed", i)
		}
	}
	for _, p := range []string{aCert, aKey} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("machine a wrote no %s: %v", p, err)
		}
	}
}

// A TPM sign-in never removes the unnamed .key: on a shared home it may be
// another machine's, and this machine's own TPM pair is looked for first, so
// an older .key is inert beside it (decision 45 ruling 7).
func TestATPMSignInLeavesTheFileKeyAlone(t *testing.T) {
	hwtest.SWTPM(t)
	machineIs(t, "aaaaaaaa")
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	o.holdCertificate(t, time.Now().Add(-11*time.Hour), 12*time.Hour)
	_, fileKey := o.issuedPaths(t)
	before := readPair(t, fileKey)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	if code, out, errb := o.loginOn(t, sock); code != 0 || n(o) != 1 {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
	if after := readPair(t, fileKey); !bytes.Equal(before[0], after[0]) {
		t.Fatal("the .key changed")
	}
	if pair, _, _, err := findHeld(&sessionFlags{broker: o.url}); err != nil || pair.store != "tpm" {
		t.Fatalf("the held pair: %+v %v", pair, err)
	}
}

// A TPM host and a file host share a home. Each signs in, then each logs in
// again, and neither is made to sign in again: the TPM host uses its TPM key
// and never the file key, and the file host's .key survives the TPM host's
// sign-in (decision 45 ruling 7).
func TestATPMHostAndAFileHostSharingAHomeSignInOnce(t *testing.T) {
	hwtest.SWTPM(t)
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	fileCfg := filepath.Join(privateDir(t), "file.yaml")
	if err := os.WriteFile(fileCfg, []byte("sign_in_key_store: file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const (
		tpmHost  = "aaaaaaaa"
		fileHost = "bbbbbbbb"
	)
	login := func(host string, signIns int, wantStore string) {
		t.Helper()
		machineIs(t, host)
		stopAgentAt(sock)
		o.step(11 * time.Second)
		extra := []string{}
		if host == fileHost {
			extra = []string{"--config", fileCfg}
		}
		code, out, errb := o.loginOn(t, sock, extra...)
		if code != 0 || n(o) != signIns {
			t.Fatalf("%s: code %d stdout %q stderr %q (%d sign-ins, want %d)", host, code, out, errb, n(o), signIns)
		}
		pair, _, _, err := findHeld(&sessionFlags{broker: o.url})
		if err != nil || pair.store != wantStore {
			t.Fatalf("%s: the held pair %+v %v, want the %s pair", host, pair, err, wantStore)
		}
	}
	login(tpmHost, 1, "tpm")
	login(fileHost, 2, "file")
	// Each logs in again with no sign-in, on its own key.
	login(tpmHost, 2, "tpm")
	login(fileHost, 2, "file")
	login(tpmHost, 2, "tpm")
}

// Switching one host from `file` to a named `tpm` makes it sign in once, says
// why, and then logs in without signing in: the file key is never what it runs
// on (decision 45 ruling 7, amended).
func TestSwitchingAHostFromFileToTPMSignsInOnce(t *testing.T) {
	hwtest.SWTPM(t)
	machineIs(t, "aaaaaaaa")
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	conf := func(store string) string {
		cfg := filepath.Join(privateDir(t), store+".yaml")
		if err := os.WriteFile(cfg, []byte("sign_in_key_store: "+store+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	login := func(store string, signIns int) string {
		t.Helper()
		stopAgentAt(sock)
		o.step(11 * time.Second)
		code, out, errb := o.loginOn(t, sock, "--config", conf(store))
		if code != 0 || n(o) != signIns {
			t.Fatalf("%s: code %d stdout %q stderr %q (%d sign-ins, want %d)", store, code, out, errb, n(o), signIns)
		}
		return errb
	}
	login("file", 1)
	_, fk := o.issuedPaths(t)
	fileKey := readPair(t, fk)
	if said := login("tpm", 2); !strings.Contains(said, "no TPM key for this machine yet") {
		t.Fatalf("the switch did not say why it signed in: %q", said)
	}
	login("tpm", 2)
	if now := readPair(t, fk); !bytes.Equal(now[0], fileKey[0]) {
		t.Fatal("the file key was changed by the TPM host")
	}
}

// Under `auto`, a lone sign_in_key without touch_key is ignored, and the line
// that says which store the key went to says so.
func TestAutoSaysALoneIssuedKeyIsIgnored(t *testing.T) {
	hwtest.SWTPM(t)
	machineIs(t, "aaaaaaaa")
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	cfg := filepath.Join(privateDir(t), "config.yaml")
	if err := os.WriteFile(cfg, []byte("sign_in_key: \""+tokenRef+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errb := o.loginOn(t, sock, "--config", cfg)
	if code != 0 || strings.Count(errb, "the key is made in this machine's TPM") != 1 ||
		!strings.Contains(errb, "sign_in_key is used only with touch_key, or with sign_in_key_store: pkcs11") {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
}

// A key file the TPM here cannot load (a cleared TPM, a TPM from another
// machine) is said, and the login signs in for a new key; nothing loops on it.
func TestATPMKeyFromAnotherTPMIsReplacedBySigningIn(t *testing.T) {
	hwtest.SWTPM(t)
	machineIs(t, "aaaaaaaa")
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	if code, out, errb := o.loginOn(t, sock); code != 0 {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
	stopAgentAt(sock)
	hwtest.SWTPMFresh(t)
	o.step(11 * time.Second)
	code, out, errb := o.loginOn(t, sock)
	if code != 0 || !strings.Contains(errb, "another TPM") || !strings.Contains(out, "port49: signed in at ") || n(o) != 2 {
		t.Fatalf("code %d stdout %q stderr %q (%d sign-ins)", code, out, errb, n(o))
	}
	_, tk, _ := userconfig.IssuedTPMPaths(o.url)
	if s, err := tpm.Open(tk); err != nil {
		t.Fatalf("the new key does not load: %v", err)
	} else {
		s.Close()
	}
	if _, err := os.Stat(filepath.Dir(tk)); err != nil {
		t.Fatal(err)
	}
}

// A TPM gone after the sign-in, under `auto`: the held TPM pair is passed over
// as a new sign-in would pass over the TPM, so the login signs in for a file
// key at once and says so, and the next login does not need --sign-in.
func TestAutoWithTheTPMGoneSignsInForAFileKey(t *testing.T) {
	tp := hwtest.SWTPM(t)
	machineIs(t, "aaaaaaaa")
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	if code, out, errb := o.loginOn(t, sock); code != 0 {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errb)
	}
	stopAgentAt(sock)
	tp.Stop()
	code, out, errb := o.loginOn(t, sock)
	if code != 0 || !strings.Contains(errb, "the key is a file (") || n(o) != 2 {
		t.Fatalf("code %d stdout %q stderr %q (%d sign-ins)", code, out, errb, n(o))
	}
	stopAgentAt(sock)
	o.step(1 * time.Second)
	if code, out, errb := o.loginOn(t, sock); code != 0 || !strings.Contains(out, "using your certificate") || n(o) != 2 {
		t.Fatalf("the next login: code %d stdout %q stderr %q (%d sign-ins)", code, out, errb, n(o))
	}
}

// Under `auto`, a TPM that opens but will not make a key (a lockout), with a
// held TPM pair in late renewal: the login signs in once for a file key, and
// the logins after it use that file pair, not the stale TPM pair, so no two
// logins in a row sign in (task 7 A3). Nothing is removed. When the TPM makes
// keys again and the file pair is late too, the next sign-in makes a TPM key,
// and that is the pair used after it.
func TestAutoWithATPMThatWillNotMakeAKeySignsInOnce(t *testing.T) {
	hwtest.SWTPM(t)
	machineIs(t, "aaaaaaaa")
	o := newOIDCLab(t, true)
	driveBrowser(t, o.iss)
	sock := privateSocket(t)
	t.Cleanup(func() { stopAgentAt(sock) })
	login := func(signIns int, said string) string {
		t.Helper()
		stopAgentAt(sock)
		o.step(11 * time.Second)
		code, out, errb := o.loginOn(t, sock)
		if code != 0 || n(o) != signIns || !strings.Contains(out, said) {
			t.Fatalf("code %d stdout %q stderr %q (%d sign-ins, want %d)", code, out, errb, n(o), signIns)
		}
		return errb
	}
	login(1, "port49: signed in at ")
	// The TPM pair goes late: its certificate is reissued for the same TPM key
	// as if the sign-in were 11 hours ago.
	tc, tk, _ := userconfig.IssuedTPMPaths(o.url)
	leaf, err := readLeaf(tc)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-11 * time.Hour)
	late, err := o.b.Issuer.Issue(leaf.PublicKey, issuer.SignIn{Principal: "user:alice@example.com", Issuer: o.iss.URL,
		Subject: "sub-alice", Sid: "s-sub-alice", AuthTime: at, IssuedAt: at}, at, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := userconfig.WritePrivate(tc, o.b.Issuer.PEM(late), "test certificate"); err != nil {
		t.Fatal(err)
	}
	generate := generateTPM
	generateTPM = func(string) (*tpm.Signer, error) { return nil, fmt.Errorf("tpm: create: %w", tpm2.TPMRCLockout) }
	t.Cleanup(func() { generateTPM = generate })
	if said := login(2, "port49: signed in at "); !strings.Contains(said, "the key is a file (") {
		t.Fatalf("the fallback was not said: %q", said)
	}
	login(2, "using your certificate")
	login(2, "using your certificate")
	if _, err := os.Stat(tk); err != nil {
		t.Fatalf("the TPM key file: %v", err)
	}
	// The TPM makes keys again, and the file pair is late too.
	generateTPM = generate
	o.holdCertificate(t, at, 12*time.Hour)
	if said := login(3, "port49: signed in at "); !strings.Contains(said, "the key is made in this machine's TPM") {
		t.Fatalf("the sign-in did not make a TPM key: %q", said)
	}
	login(3, "using your certificate")
	if pair, _, _, err := findHeld(&sessionFlags{broker: o.url}); err != nil || pair.store != "tpm" {
		t.Fatalf("the held pair: %+v %v", pair, err)
	}
}
