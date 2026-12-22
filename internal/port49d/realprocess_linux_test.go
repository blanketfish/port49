//go:build linux

package port49d

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestHardenedProcess is a real start of port49d or port49-broker, run in a
// child of this test binary with hardenProcess left alone. It stops at the
// absent config, then reports the core limit and the dumpable flag.
func TestHardenedProcess(t *testing.T) {
	proc, args := os.Getenv("PORT49_TEST_PROC"), os.Getenv("PORT49_TEST_ARGS")
	if proc == "" {
		t.Skip("run by TestRealProcessesTurnCoreDumpsOff")
	}
	start := map[string]func([]string) int{"port49d": Main, "port49-broker": BrokerMain}[proc]
	start(strings.Fields(args))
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

// A started process is non-dumpable with no core limit, for a normal start and
// for a subcommand that reads a secret. The tests above swap the hook; this
// one does not, so a call that did nothing would fail here.
func TestRealProcessesTurnCoreDumpsOff(t *testing.T) {
	absent := filepath.Join(t.TempDir(), "absent.yaml")
	for _, c := range []struct{ proc, args string }{
		{"port49d", "--config " + absent},
		{"port49d", "keys-diagnose --config " + absent},
		{"port49-broker", "--config " + absent},
		{"port49-broker", "revoke --offline --config " + absent},
	} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHardenedProcess$")
		cmd.Env = append(os.Environ(), "PORT49_TEST_PROC="+c.proc, "PORT49_TEST_ARGS="+c.args)
		out, _ := cmd.CombinedOutput()
		if !strings.Contains(string(out), "HARDENED cur=0 max=0 dumpable=0\n") {
			t.Errorf("%s %s: %s", c.proc, strings.Fields(c.args)[0], out)
		}
	}
}
