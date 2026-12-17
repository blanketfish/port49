//go:build lab

package lab

import (
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/lab/labcreds"
)

// L59's harness: where the device's services listen, the tunnel targets worth
// trying, and the device-debug capture on a break-glass session. Every read here
// is break-glass's: nothing in it spends a token.

// l59BreakGlassCLI is a break-glass Junos CLI with its prompt set, or a Fatal.
func (l *lab) l59BreakGlassCLI(t *testing.T, what string) *cliConn {
	t.Helper()
	c, err := l.junosCLI(breakglassUser, breakglassPassword)
	if err != nil {
		t.Fatalf("INVALID: no break-glass CLI for %s: %v", what, oneLine(err.Error()))
	}
	if c.prompt == "" {
		c.prompt = junosOpPrompt
	}
	return c
}

// l59Mgmt reads the management address once (fxp0.0's inet address) and returns
// a function that reads the device's listeners afresh each call, since a service
// that was just configured is not in an earlier read.
func (l *lab) l59Mgmt(t *testing.T) (fxp0 string, listeners func() []l59Listener) {
	t.Helper()
	c := l.l59BreakGlassCLI(t, "the management address")
	out, err := junosShow(c, "show interfaces terse fxp0.0")
	c.Close()
	if err != nil {
		t.Fatalf("INVALID: show interfaces terse fxp0.0: %v", oneLine(err.Error()))
	}
	fxp0, err = l59ParseFxp0(out)
	if err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	return fxp0, func() []l59Listener {
		t.Helper()
		c := l.l59BreakGlassCLI(t, "the device's listeners")
		defer c.Close()
		out, err := junosShow(c, "show system connections inet")
		if err != nil {
			t.Fatalf("INVALID: show system connections inet: %v", oneLine(err.Error()))
		}
		return l59ParseListeners(out)
	}
}

// l59AllListeners is l59Mgmt's listener read without `inet`: IPv6 sockets are
// listed too, so a listener that survived on tcp6 alone still counts. Used where a
// listener's absence is the proof (NETCONF off); the diff reads of l59ServiceUp
// stay on inet, where one service is one row.
func (l *lab) l59AllListeners(t *testing.T) func() []l59Listener {
	return func() []l59Listener {
		t.Helper()
		c := l.l59BreakGlassCLI(t, "the device's listeners, all families")
		defer c.Close()
		out, err := junosShow(c, "show system connections")
		if err != nil {
			t.Fatalf("INVALID: show system connections: %v", oneLine(err.Error()))
		}
		return l59ParseListeners(out)
	}
}

// l59Reach tries each dial target for a service on port with probe (the
// caller's own break-glass-tunnelled request) and returns the first that
// answers, or "" when none does. tried is every target attempted, in order.
func (l *lab) l59Reach(t *testing.T, port int, probe func(target string) error) (target string, tried []string) {
	t.Helper()
	fxp0, listeners := l.l59Mgmt(t)
	for _, tg := range l59TunnelTargets(listeners(), port, fxp0) {
		tried = append(tried, tg)
		if probe(tg) == nil {
			return tg, tried
		}
	}
	return "", tried
}

// l59DeviceDebug is l94DeviceDebug's shape for a Junos cell: body runs with the
// authd trace and the p49-auth.log syslog file on, in a break-glass session
// held for the whole of it, debug off on every path (a Fatal in body included),
// and the filtered debug returned. port49d stays up: body drives the sessions.
func (l *lab) l59DeviceDebug(t *testing.T, cell string, secrets func() []string, body func()) (kept string, err error) {
	t.Helper()
	drops := &ddDropCounts{}
	filter := deviceDebugFilter{Platform: "junos", Secrets: secrets, Drops: drops}
	c, cerr := l.junosCLI(breakglassUser, breakglassPassword)
	if cerr != nil {
		t.Fatal(l94NoDebugMessage(cell, cerr))
	}
	defer c.Close()
	if c.prompt == "" {
		c.prompt = junosOpPrompt
	}
	var (
		rawLines              int
		sample, answers, flgs []string
		ran                   bool
	)
	run := ddArmRun(c, filter, secrets, "junos", &rawLines, &sample, &answers, &flgs, nil)
	k, err := captureDeviceDebug(filter, run, func() error {
		ran = true
		finished := false
		defer func() {
			if !finished { // a Fatal in the body: debug must still go off
				disableDeviceDebug(deviceDebugCmds["junos"], run)
			}
		}()
		body()
		finished = true
		return nil
	})
	if !ran {
		t.Fatal(l94NoDebugMessage(cell, err))
	}
	return string(k), err
}

// l59ServiceLog is the last 40 lines of p49-auth.log that match match, read over
// break-glass and passed through the debug filter (the facility rule applies:
// whole is true only for the authd trace file). It is called inside
// l59DeviceDebug's body, so the file exists. The filter's drop counts are
// printed after the kept lines, so a cell whose service lines the facility rule
// dropped says so in numbers.
func (l *lab) l59ServiceLog(t *testing.T, match string, secrets func() []string) string {
	t.Helper()
	if !l59MatchWord(match) {
		t.Fatalf("INVALID: the log match %q is not a plain word", match)
	}
	c := l.l59BreakGlassCLI(t, "the service log")
	defer c.Close()
	cmd := fmt.Sprintf("show log p49-auth.log | match \"%s\" | last 40", match)
	out, err := c.sendExpect(cmd, 90*time.Second, junosOpPrompt)
	if err != nil {
		return "service log: not read (" + ddWrap(cmd, err).Error() + ")"
	}
	drops := &ddDropCounts{}
	filter := deviceDebugFilter{Platform: "junos", Secrets: secrets, Drops: drops}
	kept, kerr := filter.KeepSource(ddWithoutEcho(out, cmd, false), false)
	if kerr != nil {
		t.Errorf("service log withheld: %v", kerr)
		return "service log: withheld (a known value survived the scrub)"
	}
	return fmt.Sprintf("%s\nfilter drops: %s", string(kept), drops.String())
}

// l59Secrets is ddKnownSecrets(poolSecrets()), so the shared lab secret is always
// in the list, plus, for each minted pair, the base64 of user:token (the REST
// basic-auth form), which a log or a header can carry.
func l59Secrets(l *lab) func() []string {
	return func() []string {
		out := ddKnownSecrets(poolSecrets())
		runSeedsMu.Lock()
		seeds := append([]labcreds.SeedToken(nil), runSeeds...)
		runSeedsMu.Unlock()
		for _, s := range seeds {
			for _, tok := range []string{s.Login, s.Enable} {
				if tok != "" {
					out = append(out, base64.StdEncoding.EncodeToString([]byte(s.Username+":"+tok)))
				}
			}
		}
		// The break-glass REST basic-auth form, which a header or a log can carry.
		out = append(out, base64.StdEncoding.EncodeToString([]byte(breakglassUser+":"+breakglassPassword)))
		return out
	}
}
