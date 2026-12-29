package main

import (
	"flag"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/oidc/oidctest"
)

// The sign-in returns to port 18749 unless told otherwise: the flag over the
// file over the default, and an explicit 0 (a free port) is told apart from
// nothing set.
func TestTheRedirectPortDefaultsTo18749(t *testing.T) {
	dir := privateDir(t)
	file := labConfig(t, dir, configBroker)
	add := func(t *testing.T, line string) {
		t.Helper()
		f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(line); err != nil {
			t.Fatal(err)
		}
	}
	port := func(t *testing.T, args ...string) int {
		t.Helper()
		var sf sessionFlags
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sf.register(fs)
		if err := fs.Parse(append([]string{"--config", file, "--oidc"}, args...)); err != nil {
			t.Fatal(err)
		}
		if err := sf.fill(fs); err != nil {
			t.Fatal(err)
		}
		return sf.signInPort()
	}
	if got := port(t); got != 18749 {
		t.Errorf("nothing set: port %d, want 18749", got)
	}
	if got := port(t, "--oidc-redirect-port", "0"); got != 0 {
		t.Errorf("--oidc-redirect-port 0: port %d, want 0", got)
	}
	if got := port(t, "--oidc-redirect-port", "19000"); got != 19000 {
		t.Errorf("--oidc-redirect-port 19000: port %d", got)
	}
	add(t, "oidc_redirect_port: 0\n")
	if got := port(t); got != 0 {
		t.Errorf("oidc_redirect_port: 0 in the file: port %d, want 0", got)
	}
	if got := port(t, "--oidc-redirect-port", "19000"); got != 19000 {
		t.Errorf("a flag over the file's 0: port %d", got)
	}
}

func TestTheRedirectPortInTheFileIsUsed(t *testing.T) {
	dir := privateDir(t)
	file := labConfig(t, dir, configBroker)
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("oidc_redirect_port: 18000\n")
	f.Close()
	var sf sessionFlags
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sf.register(fs)
	if err := fs.Parse([]string{"--config", file, "--oidc"}); err != nil {
		t.Fatal(err)
	}
	if err := sf.fill(fs); err != nil || sf.signInPort() != 18000 {
		t.Errorf("port %d, %v; want 18000", sf.signInPort(), err)
	}
	fs2 := flag.NewFlagSet("t", flag.ContinueOnError)
	fs2.SetOutput(io.Discard)
	var sf2 sessionFlags
	sf2.register(fs2)
	if err := fs2.Parse([]string{"--config", file, "--oidc", "--oidc-redirect-port", "0"}); err != nil {
		t.Fatal(err)
	}
	if err := sf2.fill(fs2); err != nil || sf2.signInPort() != 0 {
		t.Errorf("a flag 0 over the file's 18000: port %d, %v", sf2.signInPort(), err)
	}
}

// The second-factor sign-in takes the same port as login: 18749 with
// nothing set (a provider that registers it refuses another), a free port
// for an explicit 0, and the file's port when it names one.
func TestTheSecondFactorSignInUsesTheRedirectPort(t *testing.T) {
	for _, c := range []struct {
		name, line string
		want       int
	}{
		{"nothing set", "", 18749},
		{"0 in the file", "oidc_redirect_port: 0\n", 0},
		{"another port in the file", "oidc_redirect_port: 18000\n", 18000},
	} {
		t.Run(c.name, func(t *testing.T) {
			iss := oidctest.NewIssuer(t)
			m := newMFALab(t, false, iss, "")
			signInFixture(t, m, iss, c.line)
			code, out, errb := m.token(t, "leaf1")
			if code != 0 || strings.Count(out, "\n") != 1 {
				t.Fatalf("exit %d stderr %q", code, errb)
			}
			if got := *askedPorts; len(got) != 1 || got[0] != c.want {
				t.Fatalf("the sign-in asked for ports %v, want [%d]", got, c.want)
			}
		})
	}
}

// A --oidc-redirect-port flag is not replaced by the file when the session is
// filled again (the second-factor sign-in fills with no flags in hand).
func TestAFlagPortIsNotReplacedByTheFile(t *testing.T) {
	file := labConfig(t, privateDir(t), configBroker)
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("oidc_redirect_port: 18000\n")
	f.Close()
	var sf sessionFlags
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sf.register(fs)
	if err := fs.Parse([]string{"--config", file, "--oidc", "--oidc-redirect-port", "19000"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := sf.fill(flag.NewFlagSet("t", flag.ContinueOnError)); err != nil || sf.signInPort() != 19000 {
			t.Fatalf("port %d, %v; want the flag's 19000", sf.signInPort(), err)
		}
	}
}

// A session made without flags (proveFlags, hwkey, logout) still resolves.
func TestASessionMadeWithoutFlagsGetsTheDefault(t *testing.T) {
	if got := (&sessionFlags{}).signInPort(); got != 18749 {
		t.Fatalf("port %d, want 18749", got)
	}
}
