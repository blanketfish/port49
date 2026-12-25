//go:build !linux

package main

import "syscall"

// processRunning is whether pid is a running process.
func processRunning(pid int) bool { return syscall.Kill(pid, 0) == nil }
