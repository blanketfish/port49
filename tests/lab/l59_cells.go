//go:build lab

package lab

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// L59's pure helpers: where a service on the device is listening and which
// addresses a tunnel through break-glass should try. Junos binds REST and
// xnm-ssh to different addresses by release and by configuration, so the
// harness reads the device's listeners instead of assuming 127.0.0.1.

// l59Listener is one listening socket on the device: its local address ("*"
// for the wildcard) and port.
type l59Listener struct {
	Addr string
	Port int
}

// l59ParseListeners reads `show system connections inet` (BSD netstat): the
// rows whose state is LISTEN. The local column is addr.port, split at the last
// dot (the address can hold dots).
func l59ParseListeners(out string) []l59Listener {
	var ls []l59Listener
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 || f[len(f)-1] != "LISTEN" {
			continue
		}
		local := f[3]
		i := strings.LastIndex(local, ".")
		if i <= 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil {
			continue
		}
		ls = append(ls, l59Listener{Addr: local[:i], Port: port})
	}
	return ls
}

// l59ParseFxp0 is the inet address of fxp0.0 from `show interfaces terse
// fxp0.0`, without its prefix length.
func l59ParseFxp0(out string) (string, error) {
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 || !strings.HasPrefix(f[0], "fxp0.0") {
			continue
		}
		for i, w := range f {
			if w == "inet" && i+1 < len(f) {
				addr, _, _ := strings.Cut(f[i+1], "/")
				if net.ParseIP(addr) != nil {
					return addr, nil
				}
			}
		}
	}
	return "", fmt.Errorf("no inet address for fxp0.0 in the interface listing")
}

// l59TunnelTargets are the host:port targets to dial for a service on port,
// in order: each specific listener's address; for a wildcard listener, fxp0
// then 127.0.0.1. Duplicates are dropped. Nil when nothing listens on port.
func l59TunnelTargets(ls []l59Listener, port int, fxp0 string) []string {
	var out []string
	add := func(host string) {
		if host == "" {
			return
		}
		t := net.JoinHostPort(host, strconv.Itoa(port))
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	for _, l := range ls {
		if l.Port != port {
			continue
		}
		if l.Addr == "*" {
			add(fxp0)
			add("127.0.0.1")
			continue
		}
		add(l.Addr)
	}
	return out
}

// l59RestVariants are the REST service's configurations to try, in order: the
// port alone, then the port with the service bound to fxp0's address.
func l59RestVariants(fxp0 string) [][]string {
	const port = "set system services rest http port 3000"
	return [][]string{
		{port},
		{port, "set system services rest http addresses " + fxp0},
	}
}

var l59MatchRe = regexp.MustCompile(`^[A-Za-z0-9_.:+-]+$`)

// l59MatchWord is whether s is safe inside the CLI's `match "..."`: a plain
// word, with nothing the CLI reads as a command, a pipe, help or a line edit.
func l59MatchWord(s string) bool { return l59MatchRe.MatchString(s) }
