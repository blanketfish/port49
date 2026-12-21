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
