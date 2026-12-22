package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The service turns core dumps off before it reads its config, let alone the
// signing key or a source's token, and one that can't says so and goes on.
func TestCoreDumpsAreTurnedOffBeforeTheConfigIsRead(t *testing.T) {
	saved, e := hardenProcess, stderr
	t.Cleanup(func() { hardenProcess, stderr = saved, e })
	for _, fails := range []error{nil, errors.New("operation not permitted")} {
		var out bytes.Buffer
		stderr = &out
		calls, saidBefore := 0, ""
		hardenProcess = func() error { calls++; saidBefore = out.String(); return fails }
		err := run(context.Background(), filepath.Join(t.TempDir(), "absent.yaml"), make(chan os.Signal))
		if err == nil || !strings.Contains(err.Error(), "absent.yaml") {
			t.Errorf("run: %v, want the absent config named", err)
		}
		if calls != 1 || saidBefore != "" {
			t.Errorf("%d calls, after %q", calls, saidBefore)
		}
		want := "port49-inventory: core dumps can't be turned off (operation not permitted)"
		if got := out.String(); strings.HasPrefix(got, want) != (fails != nil) {
			t.Errorf("failing with %v: %q", fails, got)
		}
	}
}
