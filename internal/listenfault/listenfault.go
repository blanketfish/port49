// Package listenfault is a listener that did not open as a server says it at start: the config key, the
// address, the system's error, and what to do about the causes an operator meets.
package listenfault

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

// Refused is the error proc exits with when the listener key names could not be opened on addr.
func Refused(proc, key, addr string, err error) error {
	return fmt.Errorf("%s %s could not be opened, so %s is not starting: %w%s", key, addr, proc, err, fix(key, err))
}

// fix is what to do about err, with its leading "; ", or "" for a cause with no one answer.
func fix(key string, err error) string {
	var ae *net.AddrError
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return "; another process has that port (`ss -ltnp` lists them): stop it, or set " + key + " to a free port"
	case errors.Is(err, syscall.EACCES):
		return "; a port below 1024 needs the CAP_NET_BIND_SERVICE capability, which the packaged port49d systemd unit grants"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "; no interface on this host has that address: correct it, or leave the host part out to listen on all of them"
	case errors.As(err, &ae):
		return "; write " + key + " as host:port, or :port for every address"
	}
	return ""
}
