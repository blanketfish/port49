package main

import (
	"errors"
	"time"

	"golang.org/x/sys/unix"
)

// lineReady is whether a read of the terminal fd would return now, waiting at
// most wait: a line was entered, or the terminal is closed. select, not poll:
// macOS's poll does not take a terminal.
func lineReady(fd int, wait time.Duration) (bool, error) {
	var set unix.FdSet
	set.Set(fd)
	tv := unix.NsecToTimeval(wait.Nanoseconds())
	n, err := unix.Select(fd+1, &set, nil, nil, &tv)
	if errors.Is(err, unix.EINTR) {
		return false, nil
	}
	return n > 0, err
}
