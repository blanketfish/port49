package harden

import (
	"fmt"
	"io"
)

// NoCoreDumps runs process, normally Process, for the server proc before it
// reads any secret. One that cannot runs on: refusing would cost every login
// for the sake of a file that only a crash writes. It says so on w.
func NoCoreDumps(w io.Writer, proc string, process func() error) {
	if err := process(); err != nil {
		fmt.Fprintf(w, "%s: core dumps can't be turned off (%v), so if %s crashes, the system may write a file that holds "+
			"passwords and keys. %s runs on. Allow it the prctl and prlimit64 system calls; only a custom seccomp profile "+
			"can refuse them.\n", proc, err, proc, proc)
	}
}
