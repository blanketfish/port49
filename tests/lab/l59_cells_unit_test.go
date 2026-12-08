//go:build lab

package lab

import (
	"slices"
	"strings"
	"testing"
	"time"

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
		{"runs nowhere, staged read refused for W", fr, fr, rf, rf, rf, "runs nowhere"},
		{"control refused config, W not observed", fr, fr, rf, fr, "not observed", "not measured"},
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
	closes, open := l59Closable(map[string]string{"rest": "deny", "xnm-ssh": "reached", "scp": "absent", "cli": "runs nowhere"})
	if !closes || len(open) != 0 {
		t.Errorf("all graded: closes = %v, open = %v", closes, open)
	}
	closes, open = l59Closable(map[string]string{"rest": "deny", "xnm-ssl": "not measured", "ftp": "not measured", "a": "runs nowhere"})
	if closes || !slices.Equal(open, []string{"ftp", "xnm-ssl"}) {
		t.Errorf("two open: closes = %v, open = %v", closes, open)
	}
	if closes, _ := l59Closable(map[string]string{}); closes {
		t.Error("an empty map must not close")
	}
	if closes, _ := l59Closable(nil); closes {
		t.Error("a nil map must not close")
	}
	closes, open = l59Closable(map[string]string{"rest": "deny", "b": ""})
	if closes || !slices.Equal(open, []string{"b"}) {
		t.Errorf("empty verdict: closes = %v, open = %v", closes, open)
	}
	closes, open = l59Closable(map[string]string{"rest": "deny", "c": "denied"})
	if closes || !slices.Equal(open, []string{"c"}) {
		t.Errorf("typo verdict: closes = %v, open = %v", closes, open)
	}
}

// The stop follows W's raw outcome, not the grade: a denied user reading a
// file is a security item even when the control or the tunnel did not measure.
func TestL59StopReason(t *testing.T) {
	for _, w := range []string{"file read", "wrote"} {
		if l59StopReason("files", "scp", w) == "" {
			t.Errorf("files family, W %q must stop", w)
		}
	}
	for _, c := range [][3]string{{"rpc", "rest", "result"}, {"cli", "x", "result"}, {"files", "scp", "refused"}, {"files", "scp", "not observed"}, {"files", "scp", "login refused"}, {"files", "scp", "absent"}} {
		if r := l59StopReason(c[0], c[1], c[2]); r != "" {
			t.Errorf("%v must not stop, got %q", c, r)
		}
	}
}

func TestL59RequestLoginEscapes(t *testing.T) {
	got := l59RequestLogin("u<ser", "a<b&c")
	if !strings.Contains(got, "<challenge-response>a&lt;b&amp;c</challenge-response>") {
		t.Errorf("secret not escaped: %s", got)
	}
	if !strings.Contains(got, "<username>u&lt;ser</username>") {
		t.Errorf("user not escaped: %s", got)
	}
	if !strings.HasPrefix(got, "<rpc><request-login>") || !strings.HasSuffix(got, "</request-login></rpc>") {
		t.Errorf("shape: %s", got)
	}
	if strings.Contains(got, "a<b&c") {
		t.Error("the raw secret appears in the request")
	}
}

func TestL59LoginCell(t *testing.T) {
	cases := map[string]string{
		"<rpc-reply><status>success</status></rpc-reply>": "hello",
		"<rpc-reply><status>fail</status></rpc-reply>":    "login refused",
		"<rpc-reply><status>fail":                         "login refused",
		"garbage":                                         "not observed",
		"":                                                "not observed",
	}
	for in, want := range cases {
		if got := l59LoginCell(in); got != want {
			t.Errorf("l59LoginCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestL59PKIFingerprint(t *testing.T) {
	both := "Certificate identifier: p49-l59\n  Fingerprint:\n    ab:CD:01:02 (sha1)\n    AA:bb:CC:dd:ee (sha256)\n"
	alg, hex, err := l59PKIFingerprint(both)
	if err != nil || alg != "sha256" || hex != "aabbccddee" {
		t.Errorf("both: %q %q %v", alg, hex, err)
	}
	alg, hex, err = l59PKIFingerprint("  Fingerprint:\n    ab:CD:01:02 (sha1)\n")
	if err != nil || alg != "sha1" || hex != "abcd0102" {
		t.Errorf("sha1 only: %q %q %v", alg, hex, err)
	}
	alg, hex, err = l59PKIFingerprint("  Fingerprint:\n    ab cd 01 (sha1)\n    11 22 (sha256)\n")
	if err != nil || alg != "sha256" || hex != "1122" {
		t.Errorf("spaces: %q %q %v", alg, hex, err)
	}
	if _, _, err := l59PKIFingerprint("Certificate identifier: p49-l59\n"); err == nil {
		t.Error("no fingerprint must error")
	}
}

func TestL59NewListeners(t *testing.T) {
	before := []l59Listener{{"*", 22}, {"*", 830}}
	after := []l59Listener{{"*", 22}, {"*", 830}, {"*", 3220}}
	if got := l59NewListeners(before, after); !slices.Equal(got, []l59Listener{{"*", 3220}}) {
		t.Errorf("new = %v", got)
	}
	if got := l59NewListeners(before, before); got != nil {
		t.Errorf("identical lists = %v, want nil", got)
	}
	moved := []l59Listener{{"*", 22}, {"10.0.0.15", 830}}
	if got := l59NewListeners(before, moved); !slices.Equal(got, []l59Listener{{"10.0.0.15", 830}}) {
		t.Errorf("a changed address must count as new: %v", got)
	}
}

func TestL59ServiceAbsent(t *testing.T) {
	if l59ServiceAbsent != "syntax error" {
		t.Fatalf("l59ServiceAbsent = %q", l59ServiceAbsent)
	}
}

func TestL59ScrubAndAbsentLine(t *testing.T) {
	if got := l59Scrub("a tok123 b tok123", []string{"tok123", ""}); strings.Contains(got, "tok123") {
		t.Errorf("scrub left the secret: %q", got)
	}
	if got := l59AbsentLine("ok\n  ^syntax error, expecting <command>.\nx"); got != "^syntax error, expecting <command>." {
		t.Errorf("absent line = %q", got)
	}
	if got := l59AbsentLine("commit failed"); got != "" {
		t.Errorf("absent line = %q, want empty", got)
	}
}

// The service commit alone decides `absent`: a syntax error there. A knob
// phase error, a certificate error or any other commit error is never absent.
func TestL59CommitVerdict(t *testing.T) {
	syn := "applying [set system services xnm-ssl]: x\n  ^syntax error, expecting <statement>"
	cases := []struct {
		name, phase, text string
		want              bool
	}{
		{"syntax error on the service commit", "service", syn, true},
		{"certificate error on the service commit", "service", "error: local-certificate p49-l59 not found", false},
		{"other commit error", "service", "error: commit failed", false},
		{"a knob syntax error alone", "knob", syn, false},
	}
	for _, c := range cases {
		if got := l59CommitAbsent(c.phase, c.text); got != c.want {
			t.Errorf("%s: absent = %v, want %v", c.name, got, c.want)
		}
	}
}

// Break-glass reach proves the service ran, not that a socket accepted.
func TestL59ProbeReached(t *testing.T) {
	if !l59ProbeReached("result") {
		t.Error("result must count")
	}
	for _, c := range []string{"hello", "refused", "login refused", "not observed", ""} {
		if l59ProbeReached(c) {
			t.Errorf("%q must not count as reached", c)
		}
	}
}

// replyOnRPC is a device stand-in: it answers an <rpc> write with a host name
// and records every write.
type replyOnRPC struct {
	out    *xnmOut
	writes strings.Builder
}

func (r *replyOnRPC) Write(p []byte) (int, error) {
	r.writes.Write(p)
	if strings.Contains(string(p), "<get-configuration>") {
		r.out.Write([]byte("<rpc-reply><configuration><system><host-name>x</host-name></system></configuration></rpc-reply>"))
	}
	return len(p), nil
}

// xnm-ssh is logged in by SSH: no request-login is sent for it; the others send it.
func TestL59XnmExchangeSSHLoginSkipsRequestLogin(t *testing.T) {
	run := func(ssh bool) (l59Exchange, string) {
		var out xnmOut
		out.Write([]byte("<junoscript version=\"1.0\">"))
		w := &replyOnRPC{out: &out}
		go func() {
			time.Sleep(50 * time.Millisecond)
			if !ssh {
				out.Write([]byte("<rpc-reply><status>success</status></rpc-reply>"))
			}
		}()
		return l59XnmExchange(w, &out, "u", "s", ssh), w.writes.String()
	}
	x, w := run(true)
	if x.rpc != "result" || strings.Contains(w, "request-login") {
		t.Errorf("ssh: rpc %q, writes %q", x.rpc, w)
	}
	x, w = run(false)
	if x.rpc != "result" || !strings.Contains(w, "request-login") {
		t.Errorf("token: rpc %q, writes %q", x.rpc, w)
	}
}
