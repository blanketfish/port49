package agent

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// Presence says what is at the agent's socket, asking the agent nothing: whether something listens there, and,
// when the system can say it, the process that does. The pid is 0 unless the socket's peer credentials name a
// process of this user, so a caller that ends a process by it ends only one it can prove is the person's own.
// "Nothing listens" is only a socket that is not there, or one that refuses the connection; a socket that takes
// the connection and never answers is listening.
func (c *Client) Presence() (listening bool, pid int, err error) {
	switch err := c.checkDir(); {
	case errors.Is(err, ErrNoAgent):
		return false, 0, nil
	case err != nil:
		return false, 0, err
	}
	conn, err := net.DialTimeout("unix", c.socket, 2*time.Second)
	switch {
	case err == nil:
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ECONNREFUSED):
		return false, 0, nil
	case isTimeout(err):
		return true, 0, nil
	default:
		return false, 0, fmt.Errorf("agent: the socket %s: %w", c.socket, err)
	}
	defer conn.Close()
	if u, ok := conn.(*net.UnixConn); ok {
		pid = peerPID(u)
	}
	return true, pid, nil
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
