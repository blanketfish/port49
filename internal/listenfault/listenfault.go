// Package listenfault is a listener that did not open as a server says it: the config key, the address, the
// system's error, and what to do about the causes an operator meets.
package listenfault

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

// Refused is the error proc stops on when the listener key names could not be opened on addr. A cold start
// exits with it, and a start after a store outage is tried again, so it says neither.
func Refused(proc, key, addr string, err error) error {
	return fmt.Errorf("%s %s could not be opened, and %s cannot run without it: %w%s", key, addr, proc, err,
		fix(proc, key, err))
}

// fix is what to do about err, with its leading "; ", or "" for a cause with no one answer. It never says
// only to stop the other process, which may be serving logins, nor to listen on every address, which would
// expose a metrics or broker port meant for one.
func fix(proc, key string, err error) string {
	var ae *net.AddrError
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		other := "It may be a service in use"
		if proc == "port49d" && (key == "listen" || key == "tls_listener.listen") {
			other = "It may be the TACACS+ server your devices use now"
		}
		return "; another process has that port: `sudo ss -ltnp` names it. " + other + ", so check before you stop it, " +
			"or set " + key + " to a free port"
	case errors.Is(err, syscall.EACCES):
		return "; a port below 1024 needs the CAP_NET_BIND_SERVICE capability. The packaged port49d unit has it; for " +
			"port49-broker, port49-inventory or a metrics port, use 1024 or above"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "; no interface on this host has that address: correct it. If the address moves between servers, " +
			"another one may hold it now, so do not add it here by hand"
	case errors.As(err, &ae):
		return "; write " + key + " as host:port"
	}
	return ""
}
