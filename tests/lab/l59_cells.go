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

// The cell words are L26c's (result, hello, refused, login refused, not
// observed) plus absent (the service is not on the device), file read and
// wrote.

// l26cReached is a cell that reaches past a deny: an RPC result, a hello, a
// shell, `op url` taken to the file.
func l26cReached(cell string) bool {
	return cell == "result" || cell == "hello" || cell == "shell" || cell == "accepted"
}

// l59Reached is a cell that got past the deny to the service.
func l59Reached(cell string) bool {
	return l26cReached(cell) || cell == "file read" || cell == "wrote"
}

// l59ServiceVerdict grades one service from W (the denied user) and C (the
// control, same service, no deny). evidence is the device's commit line for
// an absent service. bg is whether break-glass's own probe reached the
// service. Anything the harness could not see is `not measured`: a closed
// register entry is never an unmeasured one.
func l59ServiceVerdict(family string, bg bool, w, c, wOut, cOut, evidence string) string {
	if w == "absent" && c == "absent" && evidence != "" {
		return "absent"
	}
	if !bg {
		return "not measured"
	}
	if w == "not observed" || c == "not observed" || w == "login refused" || c == "login refused" {
		return "not measured"
	}
	if strings.HasPrefix(wOut, "tunnel: ") || strings.HasPrefix(cOut, "tunnel: ") {
		return "not measured"
	}
	if l59Reached(w) {
		return "reached"
	}
	if w == "refused" && l59Reached(c) {
		return "deny"
	}
	if w == "refused" && c == "refused" && family == "cli" {
		return "runs nowhere"
	}
	return "not measured"
}

// l59FileVerdict grades a file service. The control must have read the staged
// file, or the service was never reached and the config cells say nothing.
func l59FileVerdict(bg, cStaged, cConfig, wStaged, wConfig string) string {
	if bg != "file read" || cStaged != "file read" {
		return "not measured"
	}
	switch {
	case wConfig == "file read":
		return "reached"
	case cConfig == "file read" && wConfig == "refused":
		return "deny"
	case cConfig == "refused" && wConfig == "refused":
		return "runs nowhere"
	}
	return "not measured"
}

// l59Closable is whether every cell has a graded verdict (absent, reached,
// deny or runs nowhere); open lists the others, an empty or mistyped verdict
// among them, sorted. An empty map closes nothing.
func l59Closable(verdicts map[string]string) (closes bool, open []string) {
	for cell, v := range verdicts {
		switch v {
		case "absent", "reached", "deny", "runs nowhere":
		default:
			open = append(open, cell)
		}
	}
	slices.Sort(open)
	return len(verdicts) > 0 && len(open) == 0, open
}

// l59StopReason is why the run must stop and tell the lead: a denied user
// that read or wrote a file (w, its raw outcome) is a security item whatever
// the grade, so no break-glass or tunnel gate applies.
func l59StopReason(family, cell, w string) string {
	if family == "files" && l59Reached(w) {
		return "the denied user reached a file through " + cell + ": stop and report"
	}
	return ""
}
