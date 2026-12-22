//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestHardenedProcess is a real start of the service, run in a child of this
// test binary with hardenProcess left alone (TestMain leaves it in a child
// that has PORT49_TEST_REAL_HARDEN). It stops at the absent config, then
// reports the core limit and the dumpable flag.
func TestHardenedProcess(t *testing.T) {
	if os.Getenv("PORT49_TEST_REAL_HARDEN") == "" {
		t.Skip("run by TestRealProcessTurnsCoreDumpsOff")
	}
	_ = run(context.Background(), os.Getenv("PORT49_TEST_CONFIG"), make(chan os.Signal))
	var l unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &l); err != nil {
		t.Fatal(err)
	}
	d, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("HARDENED cur=%d max=%d dumpable=%d\n", l.Cur, l.Max, d)
}

// A started service is non-dumpable with no core limit. Its subcommands read
// no secret, so a normal start is the case.
func TestRealProcessTurnsCoreDumpsOff(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardenedProcess$")
	cmd.Env = append(os.Environ(), "PORT49_TEST_REAL_HARDEN=1", "PORT49_TEST_CONFIG="+filepath.Join(t.TempDir(), "absent.yaml"))
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "HARDENED cur=0 max=0 dumpable=0\n") {
		t.Errorf("%s", out)
	}
}
