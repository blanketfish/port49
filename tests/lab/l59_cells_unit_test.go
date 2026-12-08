//go:build lab

package lab

import (
	"slices"
	"testing"

	"github.com/blanketfish/port49/tests/lab/labcreds"
)

const l59ConnectionsOut = `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  *.3000                 *.*                    LISTEN
tcp4       0      0  10.0.0.15.3221         *.*                    LISTEN
tcp4       0      0  10.0.0.15.22           10.0.0.1.51234         ESTABLISHED
tcp4       0      0  127.0.0.1.3000         *.*                    LISTEN
tcp6       0      0  *.22                   *.*                    LISTEN
`

func TestL59ParseListeners(t *testing.T) {
	want := []l59Listener{{"*", 3000}, {"10.0.0.15", 3221}, {"127.0.0.1", 3000}, {"*", 22}}
	got := l59ParseListeners(l59ConnectionsOut)
	if !slices.Equal(got, want) {
		t.Fatalf("listeners = %v, want %v", got, want)
	}
}

func TestL59ParseFxp0(t *testing.T) {
	out := "Interface               Admin Link Proto    Local                 Remote\n" +
		"fxp0.0                  up    up   inet     10.0.0.15/24\n"
	got, err := l59ParseFxp0(out)
	if err != nil || got != "10.0.0.15" {
		t.Fatalf("fxp0 = %q, %v; want 10.0.0.15", got, err)
	}
	if _, err := l59ParseFxp0("Interface Admin Link Proto Local Remote\nfxp0.0 up up\n"); err == nil {
		t.Fatal("output with no inet address must error")
	}
}

func TestL59TunnelTargets(t *testing.T) {
	cases := []struct {
		name string
		ls   []l59Listener
		want []string
	}{
		{"wildcard", []l59Listener{{"*", 3000}}, []string{"10.0.0.15:3000", "127.0.0.1:3000"}},
		{"specific then wildcard", []l59Listener{{"10.0.0.15", 3000}, {"*", 3000}}, []string{"10.0.0.15:3000", "127.0.0.1:3000"}},
		{"nothing on the port", []l59Listener{{"*", 22}, {"127.0.0.1", 3221}}, nil},
	}
	for _, c := range cases {
		if got := l59TunnelTargets(c.ls, 3000, "10.0.0.15"); !slices.Equal(got, c.want) {
			t.Errorf("%s: targets = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestL59RestVariants(t *testing.T) {
	v := l59RestVariants("10.0.0.15")
	if len(v) != 2 {
		t.Fatalf("variants = %v, want 2", v)
	}
	if !slices.Equal(v[0], []string{"set system services rest http port 3000"}) {
		t.Errorf("first variant = %v", v[0])
	}
	if len(v[1]) != 2 || v[1][1] != "set system services rest http addresses 10.0.0.15" {
		t.Errorf("second variant = %v", v[1])
	}
}

func TestL59MatchWord(t *testing.T) {
	for _, bad := range []string{"x\rrequest system reboot", "a?", "a\tb", "\x15", `a"b`, "", "a b", "a|b", `a\b`, "a\nb"} {
		if l59MatchWord(bad) {
			t.Errorf("%q must be refused", bad)
		}
	}
	for _, ok := range []string{"p49-l59", "sshd", "10.0.0.1:830"} {
		if !l59MatchWord(ok) {
			t.Errorf("%q must pass", ok)
		}
	}
}

// The lab TACACS+ key is always in the secret list, whatever the pool holds.
func TestL59SecretsHoldTheLabKey(t *testing.T) {
	found := false
	for _, s := range l59Secrets(nil)() {
		if s == labcreds.Key {
			found = true
		}
	}
	if !found {
		t.Fatal("the lab TACACS+ key is missing from l59Secrets")
	}
}

func TestL59ServiceVerdict(t *testing.T) {
	cases := []struct {
		name       string
		family     string
		bg         bool
		w, c       string
		wOut, cOut string
		evidence   string
		want       string
	}{
		{"absent with the commit line", "rpc", true, "absent", "absent", "", "", "commit complete", "absent"},
		{"reached by an RPC result", "rpc", true, "result", "result", "", "", "", "reached"},
		{"reached by a hello", "rpc", true, "hello", "hello", "", "", "", "reached"},
		{"reached by a file read", "files", true, "file read", "file read", "", "", "", "reached"},
		{"reached by a write", "files", true, "wrote", "wrote", "", "", "", "reached"},
		{"reached where the control was refused", "rpc", true, "result", "refused", "", "", "", "reached"},
		{"deny", "rpc", true, "refused", "result", "", "", "", "deny"},
		{"deny on a file read", "files", true, "refused", "file read", "", "", "", "deny"},
		{"cli runs nowhere", "cli", true, "refused", "refused", "", "", "", "runs nowhere"},
		{"W login refused", "rpc", true, "login refused", "result", "", "", "", "not measured"},
		{"C login refused", "rpc", true, "refused", "login refused", "", "", "", "not measured"},
		{"W not observed", "rpc", true, "not observed", "result", "", "", "", "not measured"},
		{"absent against a present control", "rpc", true, "absent", "result", "", "", "commit complete", "not measured"},
	}
	for _, c := range cases {
		if got := l59ServiceVerdict(c.family, c.bg, c.w, c.c, c.wOut, c.cOut, c.evidence); got != c.want {
			t.Errorf("%s: verdict = %q, want %q", c.name, got, c.want)
		}
	}
}

// A tunnel that never reached the service says nothing about the deny.
func TestL59ServiceVerdictTunnelIsNotMeasured(t *testing.T) {
	cases := []struct {
		name, w, c, wOut, cOut string
	}{
		{"C not observed", "refused", "not observed", "", "tunnel: dial 10.0.0.15:3000: refused"},
		{"C refused, tunnel text", "refused", "refused", "", "tunnel: dial 10.0.0.15:3000: refused"},
		{"W refused, C reached, tunnel text in W", "refused", "result", "tunnel: no listener", ""},
	}
	for _, c := range cases {
		if got := l59ServiceVerdict("cli", true, c.w, c.c, c.wOut, c.cOut, ""); got != "not measured" {
			t.Errorf("%s: verdict = %q, want not measured", c.name, got)
		}
	}
}

func TestL59ServiceVerdictAbsentNeedsEvidence(t *testing.T) {
	if got := l59ServiceVerdict("rpc", true, "absent", "absent", "", "", ""); got != "not measured" {
		t.Errorf("verdict = %q, want not measured", got)
	}
}

func TestL59ServiceVerdictNeedsBreakGlass(t *testing.T) {
	if got := l59ServiceVerdict("rpc", false, "refused", "result", "", "", ""); got != "not measured" {
		t.Errorf("verdict = %q, want not measured", got)
	}
}

func TestL59ServiceVerdictRPCRunsNowhereIsNotMeasured(t *testing.T) {
	if got := l59ServiceVerdict("rpc", true, "refused", "refused", "", "", ""); got != "not measured" {
		t.Errorf("rpc: verdict = %q, want not measured", got)
	}
	if got := l59ServiceVerdict("cli", true, "refused", "refused", "", "", ""); got != "runs nowhere" {
		t.Errorf("cli: verdict = %q, want runs nowhere", got)
	}
}

func TestL59FileVerdict(t *testing.T) {
	const fr, rf = "file read", "refused"
	cases := []struct {
		name                                         string
		bg, cStaged, cConfig, wStaged, wConfig, want string
	}{
		{"deny", fr, fr, fr, fr, rf, "deny"},
		{"W reached", fr, fr, fr, fr, fr, "reached"},
		{"W reached, staged read refused", fr, fr, fr, rf, fr, "reached"},
		{"runs nowhere", fr, fr, rf, fr, rf, "runs nowhere"},
		{"control refused config, W refused", fr, fr, rf, fr, rf, "runs nowhere"},
		{"control never reached service", fr, rf, rf, rf, rf, "not measured"},
		{"both staged reads refused", fr, rf, fr, rf, rf, "not measured"},
		{"break-glass failed", rf, fr, fr, fr, rf, "not measured"},
		{"break-glass failed, W reached", "not observed", fr, fr, fr, fr, "not measured"},
		{"W config not observed", fr, fr, fr, fr, "not observed", "not measured"},
		{"control not observed, W refused", fr, fr, "not observed", fr, rf, "not measured"},
	}
	for _, c := range cases {
		if got := l59FileVerdict(c.bg, c.cStaged, c.cConfig, c.wStaged, c.wConfig); got != c.want {
			t.Errorf("%s: verdict = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestL59Closable(t *testing.T) {
	closes, open := l59Closable(map[string]string{"rest": "deny", "xnm-ssh": "reached", "scp": "absent"})
	if !closes || len(open) != 0 {
		t.Errorf("all graded: closes = %v, open = %v", closes, open)
	}
	closes, open = l59Closable(map[string]string{"rest": "deny", "xnm-ssl": "not measured", "ftp": "not measured", "a": "runs nowhere"})
	if closes || !slices.Equal(open, []string{"ftp", "xnm-ssl"}) {
		t.Errorf("two open: closes = %v, open = %v", closes, open)
	}
}

func TestL59StopReason(t *testing.T) {
	if l59StopReason("files", "scp", "reached") == "" {
		t.Error("files/reached must stop")
	}
	for _, c := range [][3]string{{"rpc", "rest", "reached"}, {"files", "scp", "deny"}, {"files", "scp", "not measured"}, {"cli", "x", "reached"}} {
		if r := l59StopReason(c[0], c[1], c[2]); r != "" {
			t.Errorf("%v must not stop, got %q", c, r)
		}
	}
}
