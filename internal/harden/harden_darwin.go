//go:build darwin

// Package harden keeps a process's memory out of core files (harden_linux.go).
package harden

import (
	"errors"

	"golang.org/x/sys/unix"
)

// Process denies this process to a debugger: ptrace(PT_DENY_ATTACH),
// harden_linux.go's PR_SET_DUMPABLE on macOS, with no cgo; and RLIMIT_CORE 0,
// so a `ulimit -c unlimited` shell leaves no core holding a secret.
func Process() error {
	return errors.Join(unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}), unix.PtraceDenyAttach())
}
