//go:build !linux

package agent

import "net"

// peerPID is 0 here: this system's peer credentials are not read, so a silent agent is never ended by a pid.
func peerPID(*net.UnixConn) int { return 0 }
