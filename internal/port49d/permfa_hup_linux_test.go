//go:build linux

package port49d

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/oidc/oidctest"
	"github.com/blanketfish/port49/internal/testpki"
)

// waitLine waits up to 20s for out to hold want n times.
func waitLine(t *testing.T, out *syncBuffer, want string, n int) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if strings.Count(out.String(), want) >= n {
			return
		}
	}
	t.Fatalf("waited 20s for %q x%d; have:\n%s", want, n, out.String())
}

// A running port49-broker re-reads attestation_roots_file at SIGHUP (spec
// §5.1.6, "add the root or intermediate to attestation_roots_file, then
// reload"): a replaced file is put in force and said so, and one it cannot
// use keeps the roots already in force and says so in one line.
func TestPort49BrokerReReadsItsAttestationRootsAtSIGHUP(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	iss := oidctest.NewIssuer(t)
	f := splitFleet(t)
	brokerWithIdentity(t, f, f.broker, iss, true)
	roots := filepath.Join(filepath.Dir(f.broker), "attestation-roots.pem")
	put := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(roots, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ca := func(cn string) []byte {
		c, err := testpki.NewCA(cn, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return c.PEM()
	}
	put(ca("first root"))
	raw, err := os.ReadFile(f.broker)
	if err != nil {
		t.Fatal(err)
	}
	// brokerWithIdentity wrote a per_login_mfa block with idp_mfa: one block holds both.
	const idpOnly = "    per_login_mfa:\n      idp_mfa: {}\n"
	body := strings.Replace(string(raw), idpOnly,
		idpOnly+"      hardware_key_touch: {attestation_roots_file: "+roots+"}\n", 1)
	if body == string(raw) {
		t.Fatal("the broker config has no per_login_mfa block to add hardware_key_touch to")
	}
	if err := os.WriteFile(f.broker, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	runBrokerUntil(t, f.broker, &out, "port49-broker: listening on ", 1)
	const applied = "port49-broker: broker: SIGHUP: per_login_mfa hardware_key_touch verifies attestations against "
	const kept = "keeping the attestation roots already in force"
	hup := func() {
		t.Helper()
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
	}

	put(ca("second root"))
	hup()
	waitLine(t, &out, applied+roots, 1)

	put([]byte("not a certificate"))
	hup()
	waitLine(t, &out, kept, 1)
	if n := strings.Count(out.String(), kept); n != 1 {
		t.Fatalf("one bad file said %d lines, want one:\n%s", n, out.String())
	}
	if n := strings.Count(out.String(), applied+roots); n != 1 {
		t.Fatalf("a bad file was said to be applied (%d lines):\n%s", n, out.String())
	}

	// A reload does not read the config again. Rewrite the config to name another roots file, which is
	// good, and send SIGHUP: the broker still reads the path it started with (the bad file, so it keeps
	// its roots again) and never the new one. The docs say a changed setting takes a restart; this is
	// what makes that true.
	other := filepath.Join(filepath.Dir(f.broker), "other-roots.pem")
	if err := os.WriteFile(other, ca("third root"), 0o600); err != nil {
		t.Fatal(err)
	}
	edited, err := os.ReadFile(f.broker)
	if err != nil {
		t.Fatal(err)
	}
	moved := strings.Replace(string(edited), "attestation_roots_file: "+roots, "attestation_roots_file: "+other, 1)
	if moved == string(edited) {
		t.Fatal("the config does not name the roots file to move")
	}
	if err := os.WriteFile(f.broker, []byte(moved), 0o600); err != nil {
		t.Fatal(err)
	}
	hup()
	waitLine(t, &out, kept, 2)
	if strings.Contains(out.String(), other) {
		t.Fatalf("a SIGHUP followed the config to another roots path; the docs say that takes a restart:\n%s", out.String())
	}
}
