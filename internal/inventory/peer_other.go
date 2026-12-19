//go:build !linux

package inventory

import (
	"errors"
	"net"
)

// peerUser refuses everyone: port49-inventory runs on Linux, and elsewhere only its client is built.
func peerUser(*net.UnixConn) (uint32, error) {
	return 0, errors.New("the local socket works on Linux only")
}
