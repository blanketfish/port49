package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
)

// processRunning is whether pid is a running process (a zombie is gone).
func processRunning(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	return err != nil || !strings.Contains(string(b), ") Z ")
}
