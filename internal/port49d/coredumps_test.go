package port49d

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// Both processes turn core dumps off before they read their config, and one
// that can't says so and goes on.
func TestCoreDumpsAreTurnedOffBeforeTheConfigIsRead(t *testing.T) {
	saved := hardenProcess
	t.Cleanup(func() { hardenProcess = saved })
	for proc, start := range map[string]func([]string) int{"port49d": Main, "port49-broker": BrokerMain} {
		for _, fails := range []error{nil, errors.New("operation not permitted")} {
			out := captureStderr(t)
			calls, saidBefore := 0, ""
			hardenProcess = func() error { calls++; saidBefore = out.String(); return fails }
			if code := start([]string{"--config", filepath.Join(t.TempDir(), "absent.yaml")}); code != 1 {
				t.Errorf("%s: exit %d, want 1 for the absent config", proc, code)
			}
			if calls != 1 || saidBefore != "" {
				t.Errorf("%s: %d calls, after %q", proc, calls, saidBefore)
			}
			want := proc + ": core dumps can't be turned off (operation not permitted)"
			if got := out.String(); strings.HasPrefix(got, want) != (fails != nil) || !strings.Contains(got, "absent.yaml") {
				t.Errorf("%s, failing with %v: %q", proc, fails, got)
			}
		}
	}
}

// The subcommands read secrets too (key diagnose loads every device secret,
// revoke --offline opens the store with its key), so each turns core dumps off
// before it reads its config. The warning goes to stderr alone.
func TestSubcommandsTurnCoreDumpsOffBeforeTheyReadAnything(t *testing.T) {
	saved := hardenProcess
	t.Cleanup(func() { hardenProcess = saved })
	absent := filepath.Join(t.TempDir(), "absent.yaml")
	for _, c := range []struct {
		proc  string
		start func([]string) int
		args  []string
	}{
		{"port49d", Main, []string{"key", "diagnose", "--config", absent}},
		{"port49d", Main, []string{"revoke", "--offline", "--config", absent}},
		{"port49-broker", BrokerMain, []string{"revoke", "--offline", "--config", absent}},
	} {
		out := captureStderr(t)
		calls, saidBefore := 0, ""
		hardenProcess = func() error { calls++; saidBefore = out.String(); return errors.New("operation not permitted") }
		c.start(c.args)
		if calls != 1 || saidBefore != "" {
			t.Errorf("%s %v: %d calls, after %q", c.proc, c.args, calls, saidBefore)
		}
		if !strings.HasPrefix(out.String(), c.proc+": core dumps can't be turned off") {
			t.Errorf("%s %v: stderr %q", c.proc, c.args, out.String())
		}
	}
}

// --version and --help read nothing, so they do not touch the process.
func TestVersionAndHelpLeaveTheProcessAlone(t *testing.T) {
	saved := hardenProcess
	t.Cleanup(func() { hardenProcess = saved })
	for proc, start := range map[string]func([]string) int{"port49d": Main, "port49-broker": BrokerMain} {
		for _, arg := range []string{"--version", "--help"} {
			out := captureStderr(t)
			calls := 0
			hardenProcess = func() error { calls++; return errors.New("operation not permitted") }
			start([]string{arg})
			if calls != 0 || strings.Contains(out.String(), "core dumps") {
				t.Errorf("%s %s: %d calls, stderr %q", proc, arg, calls, out.String())
			}
		}
	}
}
