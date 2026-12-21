package harden

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// In a process of its own, since it can't be undone for the core limit.
func TestProcessTurnsCoreDumpsOff(t *testing.T) {
	const child = "PORT49_TEST_HARDEN_CHILD"
	if os.Getenv(child) == "1" {
		if err := Process(); err != nil {
			t.Fatal(err)
		}
		var l unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &l); err != nil {
			t.Fatal(err)
		}
		d, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		// What port49d reads of itself must still open: the fence's ACL check
		// and the process metrics.
		for _, p := range []string{"/proc/self/fd", "/proc/self/stat", "/proc/self/limits"} {
			f, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
		}
		fmt.Printf("core %d %d dumpable %d\n", l.Cur, l.Max, d)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessTurnsCoreDumpsOff$")
	cmd.Env = append(os.Environ(), child+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "core 0 0 dumpable 0") {
		t.Fatalf("%v: %s", err, out)
	}
}
