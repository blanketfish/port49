package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blanketfish/port49/internal/agent"
)

// processRunning is whether pid is a running process (a zombie is gone).
func processRunning(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	return err != nil || !strings.Contains(string(b), ") Z ")
}

// presenceAgain is the second look at the socket, just before a signal: a var so a test makes it name another process.
var presenceAgain = func(c *agent.Client) (bool, int, error) { return c.Presence() }

// isAgentCommand is whether a command line is a port49 agent's: `<port49 binary> agent ...`.
var isAgentCommand = func(args []string) bool {
	return len(args) >= 2 && strings.HasPrefix(filepath.Base(args[0]), "port49") && args[1] == "agent"
}

// endProcessAt sends SIGTERM to the process at the agent's socket, and only to a process shown to be this user's
// port49 agent: a pidfd is opened for pid first, so the signal goes to the process the checks looked at and never to
// a later one that took its number; the socket must still name the same pid; and its command line must be an agent's.
// If any check fails nothing is signalled, and the error says which.
func endProcessAt(c *agent.Client, pid int) error {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("the process cannot be opened: %w", err)
	}
	defer unix.Close(fd)
	listening, again, err := presenceAgain(c)
	switch {
	case err != nil:
		return err
	case !listening || again != pid:
		return errors.New("the socket no longer names the same process")
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return fmt.Errorf("its command line cannot be read: %w", err)
	}
	if args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00"); !isAgentCommand(args) {
		return errors.New("its command line is not `port49 agent`")
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0); err != nil {
		return fmt.Errorf("the signal failed: %w", err)
	}
	return nil
}
