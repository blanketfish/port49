package main

import (
	"flag"
	"io"
	"os"
	"testing"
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
		return sf.redirectPort
	}
	if got := port(t); got != 18749 {
		t.Errorf("nothing set: port %d, want 18749", got)
	}
	if got := port(t, "--redirect-port", "0"); got != 0 {
		t.Errorf("--redirect-port 0: port %d, want 0", got)
	}
	if got := port(t, "--redirect-port", "19000"); got != 19000 {
		t.Errorf("--redirect-port 19000: port %d", got)
	}
	add(t, "oidc_redirect_port: 0\n")
	if got := port(t); got != 0 {
		t.Errorf("oidc_redirect_port: 0 in the file: port %d, want 0", got)
	}
	if got := port(t, "--redirect-port", "19000"); got != 19000 {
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
	if err := sf.fill(fs); err != nil || sf.redirectPort != 18000 {
		t.Errorf("port %d, %v; want 18000", sf.redirectPort, err)
	}
	fs2 := flag.NewFlagSet("t", flag.ContinueOnError)
	fs2.SetOutput(io.Discard)
	var sf2 sessionFlags
	sf2.register(fs2)
	if err := fs2.Parse([]string{"--config", file, "--oidc", "--redirect-port", "0"}); err != nil {
		t.Fatal(err)
	}
	if err := sf2.fill(fs2); err != nil || sf2.redirectPort != 0 {
		t.Errorf("a flag 0 over the file's 18000: port %d, %v", sf2.redirectPort, err)
	}
}
