//go:build linux

package agent

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerPID is the process that listens on the socket conn is connected to, from the kernel's peer credentials,
// and only when that process belongs to this user. 0 when the kernel does not say.
func peerPID(conn *net.UnixConn) int {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0
	}
	var cred *unix.Ucred
	if err := raw.Control(func(fd uintptr) {
		cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || cred == nil || int(cred.Uid) != getuid() {
		return 0
	}
	return int(cred.Pid)
}
