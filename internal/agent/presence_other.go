//go:build !linux

package agent

import "net"

// peerPID is 0 here: logout reads the listener's pid only from Linux's SO_PEERCRED. A Mac's LOCAL_PEERPID is read
// for the connecting side of the agent's own socket (peer_darwin.go), not for this, so on another system a silent
// agent is never ended by a pid: logout exits 1 and says how to end it.
func peerPID(*net.UnixConn) int { return 0 }
