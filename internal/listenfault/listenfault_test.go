package listenfault

import (
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestRefusedNamesTheKeyTheCauseAndTheFix(t *testing.T) {
	// Two real ones: a port already held, and an address with no port.
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	addr := held.Addr().String()
	_, inUse := net.Listen("tcp", addr)
	_, noPort := net.Listen("tcp", "127.0.0.1")
	bind := func(e syscall.Errno) error {
		return &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", e)}
	}
	for _, tc := range []struct {
		name, addr string
		err        error
		fix        string
	}{
		{"in use", addr, inUse, "`sudo ss -ltnp` names it. It may be the TACACS+ server your devices use now, so " +
			"check before you stop it, or set listen to a free port"},
		{"no port", "127.0.0.1", noPort, "write listen as host:port"},
		{"a low port", ":49", bind(syscall.EACCES), "for port49-broker, port49-inventory or a metrics port, use 1024 or above"},
		{"another host's address", "192.0.2.1:49", bind(syscall.EADDRNOTAVAIL), "no interface on this host has that address: " +
			"correct it. If the address moves between servers, another one may hold it now, so do not add it here by hand"},
	} {
		if tc.err == nil {
			t.Fatalf("%s: the listen did not fail", tc.name)
		}
		got := Refused("port49d", "listen", tc.addr, tc.err)
		lead := "listen " + tc.addr + " could not be opened, and port49d cannot run without it: " + tc.err.Error() + "; "
		if !strings.HasPrefix(got.Error(), lead) || !strings.Contains(got.Error(), tc.fix) || !errors.Is(got, tc.err) {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	// Another listener's port is not called a TACACS+ server's, and no advice widens what a port listens on.
	for _, e := range []error{inUse, noPort, bind(syscall.EACCES), bind(syscall.EADDRNOTAVAIL)} {
		got := Refused("port49d", "metrics_listen", addr, e).Error()
		if strings.Contains(got, "TACACS+") || strings.Contains(got, "every address") || strings.Contains(got, "all of them") {
			t.Errorf("metrics_listen: %s", got)
		}
	}
	// A cause with no one answer is said as it is.
	if got := Refused("port49d", "listen", ":49", bind(syscall.EMFILE)).Error(); !strings.HasSuffix(got, "too many open files") {
		t.Errorf("an unforeseen cause: %s", got)
	}
}
