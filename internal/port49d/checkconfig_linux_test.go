//go:build linux

package port49d

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/fence"
)

func asEuid0(t *testing.T) {
	t.Helper()
	real := fence.Geteuid
	t.Cleanup(func() { fence.Geteuid = real })
	fence.Geteuid = func() int { return 0 }
}

// At euid 0 the check refuses, naming the sudo line for its own binary; stdout stays empty.
func TestCheckConfigRefusesRoot(t *testing.T) {
	asEuid0(t)
	for _, c := range []struct {
		bin  string
		role config.Role
	}{{"port49d", config.RoleDaemon}, {"port49-broker", config.RoleBroker}} {
		var out, errw bytes.Buffer
		if code := checkConfigCmd(c.bin, c.role, "/etc/x.yaml", []string{"--config", "/tmp/c.yaml"}, &out, &errw); code != 1 {
			t.Errorf("%s: exit %d", c.bin, code)
		}
		want := "sudo -u " + c.bin + " " + c.bin + " check-config --config /tmp/c.yaml"
		if !strings.Contains(errw.String(), want) || out.Len() != 0 {
			t.Errorf("%s: stderr %q, stdout %q", c.bin, errw.String(), out.String())
		}
	}
}

// --as-root runs the check, which then judges every file as root does: a directory owned by the test's user is
// refused ("owned by uid 1000", not the process's uid 0).
func TestCheckConfigAsRootJudgesAsRoot(t *testing.T) {
	cfgPath, _ := keyFileFleet(t) // built as the test's user
	asEuid0(t)
	var out, errw bytes.Buffer
	if code := checkConfigCmd("port49d", config.RoleDaemon, cfgPath, []string{"--as-root"}, &out, &errw); code != 1 {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errw.String())
	}
	if !strings.Contains(out.String(), "owned by uid") || errw.Len() != 0 {
		t.Fatalf("stdout %q stderr %q", out.String(), errw.String())
	}
}

// The broker's check says what runBroker says of a state directory owned by another user.
func TestBrokerCheckConfigSaysWhatRunBrokerSays(t *testing.T) {
	f := splitFleet(t)
	cfg, _ := loadBroker(t, f.broker)
	ownedAs(t, 4242, filepath.Base(cfg.Broker.StateDir))
	var errOut syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &errOut
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	runErr := runBroker(ctx, f.broker)
	if runErr == nil {
		t.Fatal("the start did not refuse")
	}
	var out bytes.Buffer
	if n := checkConfig(f.broker, config.RoleBroker, &out); n == 0 {
		t.Fatalf("no refusal:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "port49-broker: "+runErr.Error()) {
		t.Fatalf("the start says %q; the check says:\n%s", runErr, out.String())
	}
}
