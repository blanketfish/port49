package port49d

import (
	"fmt"

	"github.com/blanketfish/port49/internal/harden"
)

// hardenProcess is harden.Process, a var for the tests that call Main or
// BrokerMain in the test binary.
var hardenProcess = harden.Process

// noCoreDumps turns core dumps off for proc, before it reads any secret. One
// that cannot runs on: refusing would cost every login for the sake of a file
// that only a crash writes.
func noCoreDumps(proc string) {
	if err := hardenProcess(); err != nil {
		fmt.Fprintf(stderr, "%s: core dumps can't be turned off (%v), so if %s crashes, the system may write a file that holds "+
			"passwords and keys. %s runs on. Allow it the prctl and setrlimit system calls, for example in the "+
			"container's seccomp profile\n", proc, err, proc, proc)
	}
}
