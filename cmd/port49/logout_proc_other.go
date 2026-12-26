//go:build !linux

package main

import (
	"errors"
	"syscall"

	"github.com/blanketfish/port49/internal/agent"
)

// processRunning is whether pid is a running process.
func processRunning(pid int) bool { return syscall.Kill(pid, 0) == nil }

// endProcessAt signals nothing here: only Linux's pidfd lets logout be sure the signal reaches the process it
// checked, so on another system a silent agent is left, and logout says how to end it.
func endProcessAt(*agent.Client, int) error {
	return errors.New("this system cannot check the process before a signal")
}
