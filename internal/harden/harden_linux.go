//go:build linux

// Package harden keeps a process's memory out of core files: port49 agent's
// holds the session's key (spec §13 decision 43 ruling 21), port49d's and
// port49-broker's hold passwords, tokens and device keys (spec §12).
package harden

import (
	"errors"

	"golang.org/x/sys/unix"
)

// Process makes this process non-dumpable: no core file or crash report holds
// its memory, and no process of this user can ptrace it. /proc/<pid> becomes
// root's. RLIMIT_CORE 0 beside it, for a core a dumpable flag does not cover.
func Process() error {
	return errors.Join(unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}), unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0))
}
