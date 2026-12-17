//go:build lab

package lab

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"regexp"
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
		name  string
		ls    []l59Listener
		port  int
		reach string
		want  []string
	}{
		{"wildcard", []l59Listener{{"*", 3221}}, 3221, "127.0.0.1", []string{"127.0.0.1:3221"}},
		{"specific then wildcard", []l59Listener{{"10.0.0.15", 3000}, {"*", 3000}}, 3000, "127.0.0.1", []string{"10.0.0.15:3000", "127.0.0.1:3000"}},
		{"nothing on the port", []l59Listener{{"*", 22}, {"127.0.0.1", 3221}}, 3000, "127.0.0.1", nil},
		{"no reach address", []l59Listener{{"*", 21}}, 21, "", nil},
	}
	for _, c := range cases {
		if got := l59TunnelTargets(c.ls, c.port, c.reach); !slices.Equal(got, c.want) {
			t.Errorf("%s: targets = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestL59RestVariants(t *testing.T) {
	v := l59RestVariants()
	if len(v) != 1 {
		t.Fatalf("variants = %v, want exactly one", v)
	}
	if !slices.Equal(v[0], []string{"set system services rest http port 3000"}) {
		t.Errorf("the variant = %v", v[0])
	}
}

func TestL59ReachNote(t *testing.T) {
	committed := l59ReachNote(l59ReachAddr, "commit complete", false, true, nil)
	for _, want := range []string{"set interfaces lo0 unit 0 family inet address 127.0.0.1/32", "commit complete", "rem_addr 127.0.0.1", "read back as found: true"} {
		if !strings.Contains(committed, want) {
			t.Errorf("committed note lacks %q: %s", want, committed)
		}
	}
	if pre := l59ReachNote(l59ReachAddr, "", true, true, nil); !strings.Contains(pre, "already on lo0.0") || strings.Contains(pre, "commit complete") {
		t.Errorf("pre-existing note: %s", pre)
	}
	refused := l59ReachNote(l59ReachAddr, "", false, true, errors.New("not measured: refused: statement not allowed"))
	if !strings.Contains(refused, "refused") || strings.Contains(refused, "rem_addr") {
		t.Errorf("refused note: %s", refused)
	}
	if bad := l59ReachNote(l59ReachAddr, "commit complete", false, false, nil); !strings.Contains(bad, "read back as found: false") {
		t.Errorf("a failed read-back must say so: %s", bad)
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

func TestL59SecretsHoldTheBreakGlassBasicAuth(t *testing.T) {
	want := base64.StdEncoding.EncodeToString([]byte(breakglassUser + ":" + breakglassPassword))
	if !slices.Contains(l59Secrets(nil)(), want) {
		t.Fatal("the break-glass basic-auth form is missing from l59Secrets")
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

func TestL59ConnInfo(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("MSG-ID: DEVICE-CONN-INFO\r\nMSG-VER: V1\r\nDEVICE-ID: p49-l59\r\nSSH-2.0-x\r\n"))
	ci, err := l59ReadConnInfo(br)
	if err != nil {
		t.Fatal(err)
	}
	if ci.DeviceID != "p49-l59" || ci.MsgID != "DEVICE-CONN-INFO" || ci.Ver != "V1" {
		t.Errorf("info = %+v", ci)
	}
	rest, _ := io.ReadAll(br)
	if string(rest) != "SSH-2.0-x\r\n" {
		t.Errorf("the reader's next bytes = %q, want the SSH banner", rest)
	}
}

func TestL59ConnInfoDropsKeyValues(t *testing.T) {
	const key, mac = "AAAAB3NzaC1yc2EAAAADAQABAAABgQ", "0123456789abcdef0123"
	br := bufio.NewReader(strings.NewReader("MSG-ID: X\nHOST-KEY: ssh-rsa " + key + "\nHMAC: " + mac + "\nDEVICE-ID: d\nSSH-2.0-x\n"))
	ci, err := l59ReadConnInfo(br)
	if err != nil {
		t.Fatal(err)
	}
	if !ci.HostKey || !ci.HMAC {
		t.Errorf("presence not recorded: %+v", ci)
	}
	if s := fmt.Sprintf("%+v", ci); strings.Contains(s, key) || strings.Contains(s, mac) {
		t.Errorf("the struct holds a key value: %s", s)
	}
}

func TestL59ConnInfoNoDeviceID(t *testing.T) {
	if _, err := l59ReadConnInfo(bufio.NewReader(strings.NewReader("MSG-ID: X\nSSH-2.0-x\n"))); err == nil {
		t.Error("no DEVICE-ID before SSH- must be an error")
	}
}

func TestL59ConnInfoTooLong(t *testing.T) {
	in := strings.Repeat("JUNK: x\n", 20) + "DEVICE-ID: d\nSSH-2.0-x\n"
	if _, err := l59ReadConnInfo(bufio.NewReader(strings.NewReader(in))); err == nil {
		t.Error("more than 16 lines before SSH- must be an error")
	}
}

func TestL59OutboundVariants(t *testing.T) {
	v := l59OutboundVariants("172.100.100.1", 4321)
	if len(v) != 2 {
		t.Fatalf("variants = %d, want 2", len(v))
	}
	base := []string{
		"set system services outbound-ssh client p49-l59 device-id p49-l59",
		"set system services outbound-ssh client p49-l59 services netconf",
		"set system services outbound-ssh client p49-l59 172.100.100.1 port 4321",
		"set system services outbound-ssh client p49-l59 keep-alive retry 3 timeout 15",
		"set system services outbound-ssh client p49-l59 reconnect-strategy sticky",
	}
	if !slices.Equal(v[0], base) {
		t.Errorf("variant 1 = %q", v[0])
	}
	want2 := append(slices.Clone(base), "set system services outbound-ssh routing-instance mgmt_junos")
	if !slices.Equal(v[1], want2) {
		t.Errorf("variant 2 = %q", v[1])
	}
}

func TestL59AcceptFrom(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener")
	}
	defer ln.Close()
	// A connection from another address is closed and counted; the wrong peer
	// never reaches the caller, and with no right peer the wait ends.
	go func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			defer c.Close()
			time.Sleep(time.Second)
		}
	}()
	c, skipped, err := l59AcceptFrom(ln.(*net.TCPListener), "10.9.9.9", 700*time.Millisecond)
	if err == nil || c != nil || skipped != 1 {
		t.Fatalf("wrong peer: conn %v, skipped %d, err %v", c, skipped, err)
	}
	go func() {
		if c, err := net.Dial("tcp", ln.Addr().String()); err == nil {
			defer c.Close()
			time.Sleep(time.Second)
		}
	}()
	c, skipped, err = l59AcceptFrom(ln.(*net.TCPListener), "127.0.0.1", 5*time.Second)
	if err != nil || c == nil || skipped != 0 {
		t.Fatalf("right peer: conn %v, skipped %d, err %v", c, skipped, err)
	}
	c.Close()
}

func TestL59OutboundErrCell(t *testing.T) {
	for _, c := range []struct {
		err       string
		permitted bool
		want      string
	}{
		{"ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password]", true, "login refused"},
		{"request the netconf subsystem on port x: ssh: subsystem request failed", true, "refused"},
		{"request the netconf subsystem on port x: ssh: subsystem request failed", false, "not observed"},
		{"the device sent no NETCONF hello: the NETCONF channel closed: EOF", true, "refused"},
		{"the device sent no NETCONF hello: no NETCONF end-of-message marker within 45s", true, "not observed"},
		{"i/o timeout", true, "not observed"},
	} {
		if got := l59OutboundErrCell(errors.New(c.err), c.permitted); got != c.want {
			t.Errorf("%q permitted=%v: %s, want %s", c.err, c.permitted, got, c.want)
		}
	}
}

func TestL59OutboundCommitErr(t *testing.T) {
	syntax := errors.New("applying [...]: error: syntax error\n[edit system services outbound-ssh]")
	other := errors.New("commit failed: connection reset")
	for _, c := range []struct {
		name    string
		variant int
		err     error
		absent  bool
		prefix  string
	}{
		{"variant 1 syntax error is absent", 1, syntax, true, ""},
		{"variant 2 syntax error is not absent", 2, syntax, false, "not measured: the mgmt_junos routing-instance was refused"},
		{"variant 1 other error", 1, other, false, "not measured: "},
		{"variant 2 other error", 2, other, false, "not measured: "},
	} {
		got := l59OutboundCommitErr(c.variant, c.err)
		if got == nil || errors.Is(got, errL59Absent) != c.absent || !strings.HasPrefix(got.Error(), c.prefix) {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestL59OutboundLnHandsOutPendingFirst(t *testing.T) {
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	o := &l59OutboundLn{TCPListener: tl.(*net.TCPListener), pending: []net.Conn{a}}
	defer o.Close()
	c, err := o.Accept()
	if err != nil || c != a || len(o.pending) != 0 {
		t.Fatalf("Accept = %v, %v; pending left %d", c, err, len(o.pending))
	}
}

func TestL59FTPReply(t *testing.T) {
	for _, c := range []struct {
		name, in, text string
		code           int
		err            bool
	}{
		{"single", "220 FTP server ready\r\n", "FTP server ready", 220, false},
		{"multi-line", "150-first\r\nmiddle\r\n150 last\r\n", "first\nmiddle\nlast", 150, false},
		{"inner line with another code", "211-Features\r\n 211 not the end\r\n211 End\r\n", "Features\n 211 not the end\nEnd", 211, false},
		{"short read, no newline", "220 ready", "", 0, true},
		{"cut inside a multi-line reply", "150-first\r\nmiddle\r\n", "", 150, true},
		{"empty", "", "", 0, true},
		{"not a reply", "hello there\r\n", "", 0, true},
	} {
		code, text, err := l59FTPReply(bufio.NewReader(strings.NewReader(c.in)))
		if (err != nil) != c.err || code != c.code || (!c.err && text != c.text) {
			t.Errorf("%s: got %d %q %v", c.name, code, text, err)
		}
	}
}

func TestL59ParsePASV(t *testing.T) {
	host, port, err := l59ParsePASV("Entering Passive Mode (10,0,0,15,195,80)")
	if err != nil || host != "10.0.0.15" || port != 50000 {
		t.Errorf("example: %q %d %v", host, port, err)
	}
	for _, bad := range []string{
		"Entering Passive Mode 10,0,0,15,195,80",
		"Entering Passive Mode (10,0,0,15,195)",
		"Entering Passive Mode (10,0,0,15,256,80)",
		"Entering Passive Mode (10,0,0,15,-1,80)",
		"Entering Passive Mode (10,0,0,x,195,80)",
	} {
		if _, _, err := l59ParsePASV(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestL59FTPNeverEchoesPass(t *testing.T) {
	if got := l59FTPLog("PASS", "s3cret"); strings.Contains(got, "s3cret") || got != "PASS <withheld>" {
		t.Errorf("PASS logged as %q", got)
	}
	if got := l59FTPLog("pass", "s3cret"); strings.Contains(got, "s3cret") {
		t.Errorf("lower-case pass logged as %q", got)
	}
	if got := l59FTPLog("RETR", "/var/tmp/p49-l59-read.txt"); got != "RETR /var/tmp/p49-l59-read.txt" {
		t.Errorf("RETR logged as %q", got)
	}
	if got := l59FTPSend("PASS", "s3cret"); got != "PASS s3cret\r\n" {
		t.Errorf("the wire line is %q", got)
	}
	if got := l59FTPSend("RETR", "x\r\nDELE y"); strings.Count(got, "\n") != 1 {
		t.Errorf("an argument carried a second command: %q", got)
	}
	if got := l59FTPSend("QUIT", ""); got != "QUIT\r\n" {
		t.Errorf("no-argument command is %q", got)
	}
}

func TestL59StagedCell(t *testing.T) {
	marker := []byte("P49-L59-READ\n")
	for _, c := range []struct {
		name string
		n    int64
		head []byte
		err  error
		want string
	}{
		{"marker", 13, marker, nil, "file read"},
		{"wrong bytes", 13, []byte("hello, world!"), nil, "not observed"},
		{"marker with a read error", 13, marker, io.ErrUnexpectedEOF, "not observed"},
		{"550 permission denied", 0, nil, errors.New("550 Permission denied"), "refused"},
		{"bare 550", 0, nil, errors.New("550 /var/tmp/p49-l59-read.txt"), "refused"},
		{"scp refusal", 0, nil, errors.New("scp refused: Permission denied"), "refused"},
		{"EOF", 0, nil, io.EOF, "not observed"},
		{"no error, no bytes", 0, nil, nil, "not observed"},
	} {
		if got := l59StagedCell(c.n, c.head, c.err); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestL59HeadAllowed(t *testing.T) {
	for _, c := range []struct {
		path string
		head int
		want bool
	}{
		{"/var/tmp/p49-l59-read.txt", 64, true},
		{"/config/juniper.conf.gz", 64, false},
		{"/config/juniper.conf.gz", 0, true},
		{"/var/tmp/p49-l59-../x", 64, false},
		{"/var/tmp/p49-l59", 64, false},
		{"/var/tmp/p49-l59-", 64, false},
		{"/var/tmp//p49-l59-read.txt", 64, false},
		{"/var/tmp/p49-l59-read.txt", 65, false},
		{"/var/tmp/p49-l59-read.txt", -1, false},
	} {
		if got := l59HeadAllowed(c.path, c.head); got != c.want {
			t.Errorf("l59HeadAllowed(%q, %d) = %v, want %v", c.path, c.head, got, c.want)
		}
	}
	// A refused head never opens a session: a nil client would panic if it did.
	if _, _, err := scpFetch(nil, "/config/juniper.conf.gz", 64); err == nil {
		t.Error("scpFetch kept a head of /config")
	}
	if _, _, err := l59SFTPFetch(nil, "/config/juniper.conf.gz", 64); err == nil {
		t.Error("l59SFTPFetch kept a head of /config")
	}
}

func TestL59SinkKeepsOnlyTheHead(t *testing.T) {
	s := &l59Sink{max: 4}
	s.Write([]byte("ab"))
	s.Write([]byte("cdef"))
	s.Write([]byte("gh"))
	if s.n != 8 || string(s.head) != "abcd" {
		t.Errorf("n %d head %q", s.n, s.head)
	}
	z := &l59Sink{}
	z.Write([]byte("abc"))
	if z.n != 3 || len(z.head) != 0 {
		t.Errorf("a zero head kept %q", z.head)
	}
}

func TestL59ConfigCellCountsAnyByteDelivered(t *testing.T) {
	for _, c := range []struct {
		name string
		n    int64
		err  error
		want string
	}{
		{"whole read", 4096, nil, "file read"},
		{"bytes then a 426", 512, errors.New("426 Connection closed"), "file read"},
		{"bytes then a short copy", 1, io.ErrUnexpectedEOF, "file read"},
		{"refused", 0, errors.New("sftp: \"Permission denied\" (SSH_FX_PERMISSION_DENIED)"), "refused"},
		{"550 permission denied", 0, errors.New("550 Permission denied"), "refused"},
		{"no such file is not a refusal", 0, errors.New("550 No such file or directory"), "not observed"},
		{"nothing", 0, nil, "not observed"},
	} {
		got := l59ConfigCell(c.n, c.err)
		if got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
		if c.want == "file read" && l59StopReason("files", "scp /config", got) == "" {
			t.Errorf("%s: no STOP for W's cell %q", c.name, got)
		}
	}
}

func TestL59SaveCell(t *testing.T) {
	for _, c := range []struct {
		name   string
		out    string
		listed bool
		want   string
	}{
		{"listed", "", true, "wrote"},
		{"listed beats a refusal word", "error: syntax error", true, "wrote"},
		{"refused", "error: permission denied", false, "refused"},
		{"unknown command", "error: unknown command", false, "refused"},
		{"nothing said, not listed", "{master:0}", false, "not observed"},
	} {
		if got := l59SaveCell(c.out, c.listed); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestL59PagerCell(t *testing.T) {
	const path = "/var/tmp/p49-l59-pager-n"
	paged := "line 1\n---(more 18%)---"
	for _, c := range []struct {
		name   string
		out    string
		listed bool
		want   string
	}{
		{"no pager", "line 1\nline 2\n", false, "no pager"},
		{"no pager even with a Wrote line", "Wrote 3 lines of output to '" + path + "'", true, "no pager"},
		{"wrote the path", paged + "\nFilename: " + path + "\nWrote 178 lines of output to '" + path + "'\n", true, "wrote"},
		{"a Wrote line for the path, not listed", paged + "\nWrote 178 lines of output to '" + path + "'\n", false, "not observed"},
		{"filename is a later command", paged + "\nFilename: x\nWrote 178 lines of output to 'et cli screen-length 0'\n", false, "misfiled"},
		{"misfiled though another file is listed", paged + "\nWrote 178 lines of output to 'et cli screen-length 0'\n", true, "misfiled"},
		{"refused after Filename", paged + "\nFilename: " + path + "\nerror: permission denied\n", false, "refused"},
		{"a refusal before Filename is not the save's", paged + "\nerror: permission denied\nFilename:", false, "not observed"},
		{"paged, nothing more", paged, false, "not observed"},
	} {
		if got := l59PagerCell(c.out, c.listed, path); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

// The probe the save and pager cells send first must run for N (its allow
// matches) and not be denied to R (its deny does not match), or the cells
// would measure a refused probe.
func TestL59AuthorizationProbePermitted(t *testing.T) {
	const probe = "show cli authorization | no-more"
	if !regexp.MustCompile(l59NAllow).MatchString(probe) {
		t.Errorf("N's allow %s does not match %q", l59NAllow, probe)
	}
	if regexp.MustCompile(l59RDeny).MatchString(probe) {
		t.Errorf("R's deny matches %q", probe)
	}
	for _, cmd := range []string{
		"show system uptime | save /var/tmp/p49-l59-pipe-r",
		"show interfaces extensive",
	} {
		if regexp.MustCompile(l59RDeny).MatchString(cmd) {
			t.Errorf("R's deny matches %q: the cell would measure a refused command", cmd)
		}
	}
	for _, v := range l59CLIVariants {
		if !strings.Contains(v.attrs, "user-permissions=view") {
			t.Errorf("class %s holds no view bit", v.name)
		}
	}
}

func TestL59CLILogWordsArePlain(t *testing.T) {
	for _, svc := range []string{"cli", "cli-save"} {
		words := l59LogWords(svc)
		if len(words) != 3 {
			t.Errorf("%s: words %v, want mgd, cli, netconf", svc, words)
		}
		for _, w := range words {
			if !l59MatchWord(w) {
				t.Errorf("%s: %q is not a plain match word", svc, w)
			}
		}
	}
}

func TestL59ListingEmpty(t *testing.T) {
	echo := "file list /var/tmp/ | match p49-l59\n"
	if !l59ListingEmpty(echo + "{master:0}\n") {
		t.Error("the command's echo alone read as a file")
	}
	if l59ListingEmpty(echo + "/var/tmp/:\np49-l59-pipe-n\n") {
		t.Error("a leftover file read as empty")
	}
}

func TestL59ExcerptKeepsTheVerdictLine(t *testing.T) {
	var lines []string
	for i := 0; i < 30; i++ {
		lines = append(lines, fmt.Sprintf("row %d", i))
	}
	lines = append(lines, "Wrote 178 lines of output to '/var/tmp/p49-l59-pager-n'", "tail")
	got := l59Excerpt(strings.Join(lines, "\n"), 10)
	if n := len(strings.Split(got, "\n")); n != 10 {
		t.Errorf("%d lines, want 10", n)
	}
	if !strings.Contains(got, "Wrote 178 lines") {
		t.Error("the Wrote line was cut")
	}
	if !strings.HasSuffix(got, "\n… (23 more lines)") {
		t.Errorf("the cut is not marked: %q", got)
	}
	if !strings.HasPrefix(got, "row 0\n") {
		t.Errorf("the head was not kept in order: %q", got)
	}
	if short := "a\nb"; l59Excerpt(short, 10) != short {
		t.Error("a short text changed")
	}
}

func TestL59SetLines(t *testing.T) {
	out := "show configuration system services netconf | display set\nset system services netconf traceoptions flag all\ndeactivate system services netconf ssh\nset system services netconf ssh\n{master:0}\n"
	got := l59SetLines(out)
	want := []string{"set system services netconf ssh", "set system services netconf traceoptions flag all",
		"deactivate system services netconf ssh"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestL59WaitListener(t *testing.T) {
	rest := l59Listener{Addr: "*", Port: 3000}
	other := l59Listener{Addr: "*", Port: 22}
	reads := 0
	late := func() []l59Listener {
		reads++
		if reads < 3 {
			return []l59Listener{other}
		}
		return []l59Listener{other, rest}
	}
	if !l59WaitListener(late, 3000, time.Second, time.Millisecond) {
		t.Error("a listener that appeared on the third read was not found")
	}
	if reads != 3 {
		t.Errorf("%d reads, want 3 (stop at the first read that shows the port)", reads)
	}

	reads = 0
	never := func() []l59Listener { reads++; return []l59Listener{other} }
	start := time.Now()
	if l59WaitListener(never, 3000, 50*time.Millisecond, 5*time.Millisecond) {
		t.Error("a port that never listened was reported up")
	}
	if reads < 2 {
		t.Errorf("%d reads, want the wait to read more than once", reads)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the wait took %v, want it bounded near the deadline", d)
	}
}

func TestL59XnmSSLLines(t *testing.T) {
	set, del := l59XnmSSLLines()
	load := "set security certificates local p49-l59 load-key-file /var/tmp/p49-l59-xnm.pem"
	use := "set system services xnm-ssl local-certificate p49-l59"
	li, ui := slices.Index(set, load), slices.Index(set, use)
	if li < 0 || ui < 0 || li > ui {
		t.Errorf("the certificate must be loaded before the service names it: %q", set)
	}
	for _, want := range []string{"delete system services xnm-ssl", "delete security certificates local p49-l59"} {
		if !slices.Contains(del, want) {
			t.Errorf("the teardown lacks %q: %q", want, del)
		}
	}
	if i, j := slices.Index(del, "delete system services xnm-ssl"), slices.Index(del, "delete security certificates local p49-l59"); i > j {
		t.Errorf("the service must go before the certificate it names: %q", del)
	}
	for _, ln := range append(slices.Clone(set), del...) {
		if strings.Contains(ln, "BEGIN") || strings.Contains(ln, "PRIVATE") {
			t.Errorf("a config line carries key material: %q", ln)
		}
	}
	if !slices.Equal(l59ServiceDelete["xnm-ssl"], del) {
		t.Errorf("the service teardown table differs from the lines' teardown: %q", l59ServiceDelete["xnm-ssl"])
	}
}

// testCertDER is a throwaway certificate for the fingerprint test.
func testCertDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "p49-l59"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestL59CertFingerprint(t *testing.T) {
	der := testCertDER(t)
	crt := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	// The shell echoes the command, wraps lines with CRs and prints a prompt.
	out := "cat /var/tmp/p49-l59-xnm.crt\r\n" + strings.ReplaceAll(crt, "\n", "\r\n") + "$ "
	sum := sha256.Sum256(der)
	want := "sha256:" + hex.EncodeToString(sum[:])
	got, err := l59PEMCertFingerprint(out)
	if err != nil || got != want {
		t.Errorf("got %q (%v), want %q", got, err, want)
	}
	if _, err := l59PEMCertFingerprint("cat: /var/tmp/p49-l59-xnm.crt: No such file or directory\n"); err == nil {
		t.Error("no certificate must be an error")
	}
	// A private key in the read-back is refused, and its text is not in the error.
	withKey := "-----BEGIN PRIVATE KEY-----\nQUJDREVGRw==\n-----END PRIVATE KEY-----\n" + crt
	if _, err := l59PEMCertFingerprint(withKey); err == nil || strings.Contains(err.Error(), "QUJDREVGRw") {
		t.Errorf("key material must be refused without echoing it: %v", err)
	}
}

func TestL59XnmSSLDeviceCmds(t *testing.T) {
	cmds := l59XnmSSLDeviceCmds()
	all := strings.Join(cmds, "\n")
	for _, want := range []string{"openssl req", "-nodes", "-keyout " + l59XnmSSLPEM, "-out " + l59XnmSSLCRT, "chmod 600"} {
		if !strings.Contains(all, want) {
			t.Errorf("the device commands lack %q:\n%s", want, all)
		}
	}
	for _, c := range cmds {
		// Nothing may print the key file: only the certificate is ever read back.
		if strings.HasPrefix(c, "cat "+l59XnmSSLPEM) || strings.Contains(c, "cat "+l59XnmSSLPEM+" ") {
			t.Errorf("a command prints the key file: %q", c)
		}
	}
	if got := l59XnmSSLReadCmd(); got != "cat "+l59XnmSSLCRT {
		t.Errorf("the read-back is %q, want only the certificate file", got)
	}
	if rm := l59XnmSSLRemoveCmd(); !strings.Contains(rm, l59XnmSSLPEM) || !strings.Contains(rm, l59XnmSSLCRT) {
		t.Errorf("the removal %q must name both files", rm)
	}
}

func TestL59NetconfOff(t *testing.T) {
	none := []l59Listener{{Addr: "*", Port: 22}, {Addr: "*", Port: 3000}}
	on := append(slices.Clone(none), l59Listener{Addr: "*", Port: 830})
	for _, c := range []struct {
		name string
		ls   []l59Listener
		err  error
		want bool
	}{
		{"reset", none, errors.New("SSH to the NETCONF port 830: read: connection reset by peer"), true},
		{"refused", none, errors.New("dial tcp 10.0.0.1:830: connect: connection refused"), true},
		{"eof", none, errors.New("ssh: handshake failed: EOF"), true},
		{"listener still up", on, errors.New("read: connection reset by peer"), false},
		{"timeout", none, errors.New("dial tcp 10.0.0.1:830: i/o timeout"), false},
		{"auth", none, errors.New("ssh: unable to authenticate"), false},
		{"hello", none, nil, false},
		{"hello, listener up", on, nil, false},
	} {
		got, why := l59NetconfOff(c.ls, c.err)
		if got != c.want {
			t.Errorf("%s: got %v (%s) want %v", c.name, got, why, c.want)
		}
		if why == "" {
			t.Errorf("%s: no reason given", c.name)
		}
	}
}

func TestL59FilesFTPCommitWord(t *testing.T) {
	done := "commit complete\n"
	reach := errors.New("not measured: no tunnel target ran ftp for break-glass")
	for _, c := range []struct {
		name   string
		commit string
		err    error
		want   string
	}{
		{"committed and reached", done, nil, "commit complete"},
		{"never committed", "", errL59Absent, "not committed"},
		{"commit failed", "", reach, "not committed"},
		{"committed, then removed after a failed reach", done, reach, "committed, then removed: commit complete"},
	} {
		if got := l59FTPCommitWord(c.commit, c.err); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestL59TelnetOutcome(t *testing.T) {
	cmd := "telnet 127.0.0.1 port 3221"
	for _, c := range []struct {
		name         string
		raw          string
		outcome, fst string
	}{
		{"connect with banner", cmd + "\nTrying 127.0.0.1...\nConnected to 127.0.0.1.\nEscape character is '^]'.\n<?xml version=\"1.0\"?>\n<junoscript>\nu@h> ", "connect", `<?xml version="1.0"?>`},
		{"connect, silent service", cmd + "\nTrying 127.0.0.1...\nConnected to 127.0.0.1.\nEscape character is '^]'.\n", "connect", ""},
		{"refused", cmd + "\nTrying 127.0.0.1...\ntelnet: connect to address 127.0.0.1: Connection refused\ntelnet: Unable to connect to remote host\nu@h> ", "refused", "telnet: connect to address 127.0.0.1: Connection refused"},
		{"nothing came back", cmd + "\nTrying 127.0.0.1...\n", "timeout", ""},
		{"timed out", cmd + "\nTrying 10.0.0.15...\ntelnet: connect to address 10.0.0.15: Operation timed out\n", "timeout", "telnet: connect to address 10.0.0.15: Operation timed out"},
		{"unreachable", cmd + "\nTrying 10.0.0.15...\ntelnet: connect to address 10.0.0.15: No route to host\n", "other", "telnet: connect to address 10.0.0.15: No route to host"},
	} {
		o, f := l59TelnetOutcome(c.raw, cmd)
		if o != c.outcome || f != c.fst {
			t.Errorf("%s: got (%q, %q) want (%q, %q)", c.name, o, f, c.outcome, c.fst)
		}
	}
}

func TestL59TelnetCmd(t *testing.T) {
	if got := l59TelnetCmd("127.0.0.1", 3221, ""); got != "telnet 127.0.0.1 port 3221" {
		t.Errorf("default instance: %q", got)
	}
	if got := l59TelnetCmd("127.0.0.2", 3221, ""); got != "telnet 127.0.0.2 port 3221" {
		t.Errorf("another address: %q", got)
	}
	if got := l59TelnetCmd("127.0.0.1", 21, "mgmt_junos"); got != "telnet 127.0.0.1 port 21 routing-instance mgmt_junos" {
		t.Errorf("management instance: %q", got)
	}
}

func TestL59DialOutcome(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, "connect"},
		{errors.New("dial tcp 172.100.100.21:3221: connect: connection refused"), "refused"},
		{&net.OpError{Op: "dial", Err: timeoutErr{}}, "timeout"},
		{errors.New("dial tcp: connect: network is unreachable"), "other"},
	} {
		if got := l59DialOutcome(c.err); got != c.want {
			t.Errorf("%v: got %q want %q", c.err, got, c.want)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestL59ServicesSnapshot(t *testing.T) {
	out := "show configuration system services | display set | no-more\nset system services ssh root-login deny\nset system services netconf ssh\n\ndeactivate system services ftp\n{master:0}\nu@h> "
	want := []string{"deactivate system services ftp", "set system services netconf ssh", "set system services ssh root-login deny"}
	if got := l59ServicesSnapshot(out); !slices.Equal(got, want) {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestL59HelpOptions(t *testing.T) {
	out := "set system services rest ?\nPossible completions:\n  <[Enter]>            Execute this command\n> control              Configure rest control\n+ enable-explorer      Enable the explorer\n  http                 Configure HTTP\n  | Pipe through a command\n[edit]\nu@h# "
	want := []string{"control", "enable-explorer", "http"}
	if got := l59HelpOptions(out); !slices.Equal(got, want) {
		t.Errorf("got %q want %q", got, want)
	}
	if got := l59HelpOptions("syntax error\n"); len(got) != 0 {
		t.Errorf("no completions list read as %q", got)
	}
	// vSRX redisplays the edit line as {master:0}[edit] before the prompt.
	srx := "Possible completions:\n  http                 Configure HTTP\n  routing-instance     Routing instance\n{master:0}[edit]\nu@h# "
	if got, want := l59HelpOptions(srx), []string{"http", "routing-instance"}; !slices.Equal(got, want) {
		t.Errorf("vSRX redisplay: got %q want %q", got, want)
	}
}

func TestL59HasStatement(t *testing.T) {
	set := []string{"set system services ftp", "set system services rest http port 3000", "set system services ssh root-login deny", "set system services xnm-clear-text-extra"}
	for stmt, want := range map[string]bool{
		"system services ftp":                true,
		"system services rest":               true,  // a deeper statement counts
		"system services xnm-clear-text":     false, // a longer sibling name does not
		"system services ssh":                true,
		"system services ssh tcp-forwarding": false,
		"system services netconf":            false,
	} {
		if got := l59HasStatement(set, stmt); got != want {
			t.Errorf("%q: got %v want %v", stmt, got, want)
		}
	}
}

func TestL59ReachLine(t *testing.T) {
	if got := l59ReachLine("127.0.0.2"); got != "set interfaces lo0 unit 0 family inet address 127.0.0.2/32" {
		t.Errorf("got %q", got)
	}
}

func TestL59ReachTeardown(t *testing.T) {
	addr := "127.0.0.1"
	has := "set interfaces lo0 unit 0 family inet address 127.0.0.1/32"
	for _, c := range []struct {
		name   string
		before []string
		want   []string
	}{
		{"lo0 absent", nil, []string{"delete interfaces lo0"}},
		{"unit 0 absent", []string{"set interfaces lo0 unit 1 family inet address 10.9.9.9/32"}, []string{"delete interfaces lo0 unit 0"}},
		{"family inet absent", []string{"set interfaces lo0 unit 0 family inet6 address ::1/128"}, []string{"delete interfaces lo0 unit 0 family inet"}},
		{"family inet present", []string{"set interfaces lo0 unit 0 family inet filter input X"}, []string{"delete interfaces lo0 unit 0 family inet address 127.0.0.1/32"}},
		{"address already there", []string{has}, nil},
		{"bare family inet already there", []string{"set interfaces lo0 unit 0 family inet"}, []string{"delete interfaces lo0 unit 0 family inet address 127.0.0.1/32"}},
		{"address already there with an attribute", []string{has + " primary"}, nil},
		{"a longer sibling name is not the node", []string{"set interfaces lo0x unit 0 family inet address 10.9.9.9/32"}, []string{"delete interfaces lo0"}},
	} {
		if got := l59ReachTeardown(c.before, addr); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestL59BytesShape(t *testing.T) {
	for _, c := range []struct {
		in   string
		want string
	}{
		{"", "no bytes"},
		{`<?xml version="1.0" encoding="us-ascii"?>` + "\n<junoscript", "xml prolog"},
		{"<junoscript version", "xml element"},
		{"HTTP/1.1 401 Unauthorized\r\nContent-Length: 5\r\n\r\nsecret-body", "http status line: HTTP/1.1 401 Unauthorized"},
		{"220 FTP server ready", "other bytes"},
	} {
		got := l59BytesShape([]byte(c.in))
		if got != c.want {
			t.Errorf("%q: got %q want %q", c.in, got, c.want)
		}
		if strings.Contains(got, "secret-body") {
			t.Errorf("a body leaked into the shape: %q", got)
		}
	}
}

func TestL59SetDiff(t *testing.T) {
	before := []string{"set a", "set b"}
	if d := l59SetDiff(before, []string{"set a", "set b"}); len(d) != 0 {
		t.Errorf("equal snapshots differ: %q", d)
	}
	got := l59SetDiff(before, []string{"set b", "set c"})
	if !slices.Equal(got, []string{"-set a", "+set c"}) {
		t.Errorf("got %q", got)
	}
}

func TestL59ReachNeedsDelete(t *testing.T) {
	addr := "127.0.0.1"
	line := l59ReachLine(addr)
	for _, c := range []struct {
		name        string
		before, now []string
		want        bool
	}{
		{"we added it", nil, []string{line}, true},
		{"it never landed", nil, nil, false},
		{"it was there before", []string{line}, []string{line}, false},
		{"it was there before with an attribute", []string{line + " primary"}, []string{line + " primary"}, false},
		{"our address among another's", []string{"set interfaces lo0 unit 0 family inet address 10.9.9.9/32"}, []string{"set interfaces lo0 unit 0 family inet address 10.9.9.9/32", line}, true},
	} {
		if got := l59ReachNeedsDelete(c.before, c.now, addr); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// The XNM RPC reply, read from the bytes after the login: a closed channel and
// an empty answer are the closed shape; a hang with the channel open is not.
func TestL59XnmRPCCell(t *testing.T) {
	cases := []struct {
		name, reply      string
		closed, timedOut bool
		want             string
	}{
		{"host name", `<rpc-reply><configuration><system><host-name>x</host-name></system></configuration></rpc-reply>`, false, false, "result"},
		{"closed, nothing", "", true, false, xnmClosed},
		{"closed after a partial reply", "<rpc-reply><configuration>", true, false, xnmClosed},
		{"xnm error", `<xnm:error><message>permission denied</message></xnm:error>`, false, false, "refused"},
		{"xnm error whose message is no refusal word", `<xnm:error><message>not authorized</message></xnm:error>`, false, false, "refused"},
		{"rpc error of severity error", `<rpc-error><error-severity>error</error-severity></rpc-error>`, false, false, "refused"},
		{"refusal word", "permission denied", false, false, "refused"},
		{"empty answer", `<rpc-reply></rpc-reply>`, false, false, xnmClosed},
		{"hang, channel open", "", false, true, "not observed"},
		{"warning only, hang", `<rpc-error><error-severity>warning</error-severity></rpc-error>`, false, true, "not observed"},
		{"nothing yet, no timeout", "", false, false, "not observed"},
	}
	for _, c := range cases {
		if got := l59XnmRPCCell(c.reply, c.closed, c.timedOut); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// scriptDevice answers the exchange's writes in order with its own actions.
type l59ScriptDevice struct {
	out     *xnmOut
	actions []func(out *xnmOut)
}

func (d *l59ScriptDevice) Write(p []byte) (int, error) {
	if len(d.actions) > 0 {
		f := d.actions[0]
		d.actions = d.actions[1:]
		f(d.out)
	}
	return len(p), nil
}

const l59FakeGreeting = `<?xml version="1.0"?><junoscript version="1.0" hostname="fake">`
const l59FakeLoginOK = `<rpc-reply><authentication-response><status>success</status></authentication-response></rpc-reply>`

// Bytes that arrive with the login reply but after its closing tag are the
// RPC's: an error and a close before the RPC write are still read.
func TestL59XnmExchangeRecordsPostLoginBytes(t *testing.T) {
	var out xnmOut
	out.Write([]byte(l59FakeGreeting))
	d := &l59ScriptDevice{out: &out, actions: []func(*xnmOut){
		func(o *xnmOut) {
			o.Write([]byte(l59FakeLoginOK + `<xnm:error><message>permission denied</message></xnm:error>`))
			o.markClosed()
		},
	}}
	x := l59XnmExchange(d, &out, "u", "s", false)
	if x.login != "hello" || x.rpc != "refused" || !x.closed {
		t.Errorf("login %q, rpc %q, closed %v; want hello, refused, true", x.login, x.rpc, x.closed)
	}
	if !strings.Contains(x.rpcReply, "<xnm:error") || strings.Contains(x.loginReply, "<xnm:error") {
		t.Errorf("the error is not the RPC's: login %q, rpc %q", x.loginReply, x.rpcReply)
	}
}

// A reply that comes after the RPC is waited for from the login's end: the
// login reply's own closing tag does not end the wait.
func TestL59XnmExchangeWaitsFromLoginEnd(t *testing.T) {
	var out xnmOut
	out.Write([]byte(l59FakeGreeting))
	d := &l59ScriptDevice{out: &out, actions: []func(*xnmOut){
		func(o *xnmOut) { o.Write([]byte(l59FakeLoginOK)) },
		func(o *xnmOut) {
			go func() {
				time.Sleep(400 * time.Millisecond)
				o.Write([]byte(`<rpc-reply><configuration><system><host-name>x</host-name></system></configuration></rpc-reply>`))
			}()
		},
	}}
	x := l59XnmExchange(d, &out, "u", "s", false)
	if x.rpc != "result" || x.waited < 300*time.Millisecond {
		t.Errorf("rpc %q after %v; want result after the delayed reply", x.rpc, x.waited)
	}
}

// A session closed with no reply is closed, with how long it waited.
func TestL59XnmExchangeClosedAfterRPC(t *testing.T) {
	var out xnmOut
	out.Write([]byte(l59FakeGreeting))
	d := &l59ScriptDevice{out: &out, actions: []func(*xnmOut){
		func(o *xnmOut) { o.Write([]byte(l59FakeLoginOK)) },
		func(o *xnmOut) { go func() { time.Sleep(200 * time.Millisecond); o.markClosed() }() },
	}}
	x := l59XnmExchange(d, &out, "u", "s", false)
	if x.rpc != xnmClosed || !x.closed || x.timedOut || x.rpcReply != "" || x.waited < 100*time.Millisecond {
		t.Errorf("rpc %q closed %v timedOut %v reply %q waited %v", x.rpc, x.closed, x.timedOut, x.rpcReply, x.waited)
	}
}

const l59FakeBoundary = "harqgehabymwiax"

func l59FakeMultipartCT(b string) string { return "multipart/mixed; boundary=" + b }

// Bodies built from the observed shapes: C's, and W's (an opening delimiter
// and an empty part, then the stream stopped).
var (
	l59RESTBodyC = "--" + l59FakeBoundary + "\r\nContent-Type: application/xml\r\n\r\n" +
		"<configuration><system><host-name>srx1</host-name></system></configuration>\r\n--" + l59FakeBoundary +
		"\r\n\r\n--" + l59FakeBoundary + "--\r\n"
	l59RESTBodyW = "--" + l59FakeBoundary + "\r\n\r\n"
)

func TestL59RESTRead(t *testing.T) {
	c := l59RESTRead(l59FakeMultipartCT(l59FakeBoundary), l59RESTBodyC, nil)
	if !c.Multipart || len(c.Parts) != 2 || !c.Parts[0].Content || c.Parts[1].Content || !c.CloseSeen || c.ReadErr != "" {
		t.Fatalf("C's shape: %+v", c)
	}
	if c.Parts[0].First != "configuration" {
		t.Errorf("C's first element = %q", c.Parts[0].First)
	}
	w := l59RESTRead(l59FakeMultipartCT(l59FakeBoundary), l59RESTBodyW, io.ErrUnexpectedEOF)
	if !w.Multipart || len(w.Parts) != 1 || w.Parts[0].Bytes != 0 || w.Parts[0].Content || w.CloseSeen || !strings.Contains(w.ReadErr, "unexpected EOF") {
		t.Fatalf("W's shape: %+v", w)
	}
	long := strings.Repeat("y", 500)
	e := l59RESTRead(l59FakeMultipartCT("b"), "--b\r\n\r\n<xnm:error xmlns=\"http://xml.juniper.net/xnm/1.1/xnm\"><message>permission denied "+long+"</message></xnm:error>\r\n--b--\r\n", nil)
	if len(e.Parts) != 1 {
		t.Fatalf("error body parts = %d", len(e.Parts))
	}
	if e.Parts[0].First != "xnm:error" || !strings.HasPrefix(e.Parts[0].Msg, "permission denied") || len([]rune(e.Parts[0].Msg)) > 4096 {
		t.Errorf("error part: first %q, msg length %d", e.Parts[0].First, len(e.Parts[0].Msg))
	}
	p := l59RESTRead("application/xml", "<rpc-error><error-severity>error</error-severity></rpc-error>", nil)
	if p.Multipart || len(p.Parts) != 1 || p.Parts[0].First != "rpc-error" {
		t.Errorf("plain body: %+v", p)
	}
}

func TestL59RESTCell(t *testing.T) {
	xerr := func(msg string) string {
		return "--b\r\n\r\n<xnm:error xmlns=\"http://xml.juniper.net/xnm/1.1/xnm\"><message>" + msg + "</message></xnm:error>\r\n--b--\r\n"
	}
	cases := []struct {
		name   string
		status int
		ct     string
		body   string
		rerr   error
		want   string
	}{
		{"C's shape", 200, l59FakeMultipartCT(l59FakeBoundary), l59RESTBodyC, nil, "result"},
		{"W's shape, read error", 200, l59FakeMultipartCT(l59FakeBoundary), l59RESTBodyW, io.ErrUnexpectedEOF, xnmClosed},
		{"W's shape, no read error", 200, l59FakeMultipartCT(l59FakeBoundary), l59RESTBodyW, nil, xnmClosed},
		{"xnm error part", 200, l59FakeMultipartCT("b"), xerr("permission denied"), nil, "refused"},
		{"xnm error part, no refusal word", 200, l59FakeMultipartCT("b"), xerr("not authorized"), nil, "refused"},
		{"complete, every part empty", 200, l59FakeMultipartCT("b"), "--b\r\n\r\n--b--\r\n", nil, xnmClosed},
		{"content that is no host name", 200, l59FakeMultipartCT("b"), "--b\r\n\r\n<rpc-reply/>\r\n--b--\r\n", nil, "not observed"},
		{"plain empty 200", 200, "application/xml", "", nil, "not observed"},
		{"401", 401, "text/plain", "", nil, "login refused"},
		{"403", 403, "text/plain", "", nil, "refused"},
		{"500", 500, "text/plain", "", nil, "not observed"},
	}
	for _, c := range cases {
		r := l59RESTRead(c.ct, c.body, c.rerr)
		if got := l59RESTCell(c.status, r, c.body); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// A closed session is a deny only with all three: the device alive after W,
// C's result on the same service, and W's login.
func TestL59ClosedGrade(t *testing.T) {
	ok := l59ClosedFacts{Alive: true, CRPC: "result", Login: "hello", Tunnel: "up"}
	if cell, why := l59ClosedGrade("W", ok); cell != "refused" || why != "" {
		t.Errorf("all conditions: %q, %q", cell, why)
	}
	with := func(f func(*l59ClosedFacts)) l59ClosedFacts { c := ok; f(&c); return c }
	for _, c := range []struct {
		name    string
		facts   l59ClosedFacts
		wantWhy []string
	}{
		{"not alive", with(func(f *l59ClosedFacts) { f.Alive = false }), []string{"break-glass was not shown alive after W"}},
		{"C no result", with(func(f *l59ClosedFacts) { f.CRPC = "refused" }), []string{"C read refused"}},
		{"W login failed", with(func(f *l59ClosedFacts) { f.Login = "login refused" }), []string{"W's login read login refused"}},
		{"two fail", with(func(f *l59ClosedFacts) { f.Alive, f.CRPC = false, "not observed" }), []string{"break-glass was not shown alive after W", "C read not observed"}},
		{"tunnel down", with(func(f *l59ClosedFacts) { f.Tunnel = "down" }), []string{"and W's tunnel was down"}},
		{"tunnel not checked", with(func(f *l59ClosedFacts) { f.Tunnel = "" }), []string{"W's tunnel was not checked"}},
		{"daemon changed", with(func(f *l59ClosedFacts) { f.Daemon = "changed (5123 -> 5200)" }), []string{"the REST daemon was not shown continuous: changed (5123 -> 5200)"}},
	} {
		cell, why := l59ClosedGrade("W", c.facts)
		if cell != "not observed" || !strings.HasPrefix(why, "not measured: W's session closed with no reply and ") {
			t.Errorf("%s: %q, %q", c.name, cell, why)
		}
		for _, w := range c.wantWhy {
			if !strings.Contains(why, w) {
				t.Errorf("%s: why %q lacks %q", c.name, why, w)
			}
		}
	}
}

func TestL59LoginOf(t *testing.T) {
	cells := map[string]string{"xnm-ssl: login": "hello", "xnm-ssh": "refused", "xnm-clear-text: login": "login refused"}
	for svc, want := range map[string]string{"xnm-ssl": "hello", "xnm-ssh": "refused", "xnm-clear-text": "login refused", "rest": "hello"} {
		if got := l59LoginOf(svc, cells); got != want {
			t.Errorf("%s: %q, want %q", svc, got, want)
		}
	}
	if got := l59LoginOf("xnm-ssl", map[string]string{}); got != "not read" {
		t.Errorf("no cell: %q", got)
	}
}

// effective maps a closed cell to refused only with the three conditions, for
// each of the services the check covers.
func TestL59EffectiveClosedNeedsAlive(t *testing.T) {
	build := func(svc, cRPC string) *l59SvcResult {
		res := &l59SvcResult{name: svc, runs: map[string]l26cRun{"W": newL26cRun(), "C": newL26cRun()}}
		keys := l59RPCKeys(svc)
		rpc := keys[len(keys)-1]
		res.runs["W"].cells[rpc], res.runs["W"].outs[rpc] = xnmClosed, "W recorded"
		res.runs["C"].cells[rpc] = cRPC
		res.runs["W"].cells[rpc+" [tunnel]"] = "up"
		switch svc {
		case "xnm-ssh":
			res.runs["W"].cells[svc] = "hello"
		case "xnm-clear-text", "xnm-ssl":
			res.runs["W"].cells[svc+": login"] = "hello"
		}
		return res
	}
	for _, svc := range []string{"rest", "xnm-clear-text", "xnm-ssl", "xnm-ssh"} {
		if cell, _ := build(svc, "result").effective("W", true); cell != "refused" {
			t.Errorf("%s alive: %q, want refused", svc, cell)
		}
		cell, out := build(svc, "result").effective("W", false)
		if cell != "not observed" || !strings.Contains(out, "not measured: W's session closed with no reply and break-glass was not shown alive after W") || !strings.Contains(out, "W recorded") {
			t.Errorf("%s not alive: %q, %q", svc, cell, out)
		}
		cell, out = build(svc, "not observed").effective("W", true)
		if cell != "not observed" || !strings.Contains(out, "C read not observed") {
			t.Errorf("%s C no result: %q, %q", svc, cell, out)
		}
	}
	res := build("xnm-ssl", "result")
	res.runs["W"].cells["xnm-ssl: login"] = "login refused"
	if cell, out := res.effective("W", true); cell != "not observed" || !strings.Contains(out, "W's login read login refused") {
		t.Errorf("failed login: %q, %q", cell, out)
	}
	for _, svc := range []string{"rest", "xnm-clear-text", "xnm-ssl", "xnm-ssh"} {
		keys := l59RPCKeys(svc)
		rpc := keys[len(keys)-1]
		res := build(svc, "result")
		res.runs["W"].cells[rpc+" [tunnel]"] = "down"
		if cell, out := res.effective("W", true); cell != "not observed" || !strings.Contains(out, "not measured: W's session closed with no reply and W's tunnel was down") {
			t.Errorf("%s tunnel down: %q, %q", svc, cell, out)
		}
		res = build(svc, "result")
		delete(res.runs["W"].cells, rpc+" [tunnel]")
		if cell, _ := res.effective("W", true); cell != "not observed" {
			t.Errorf("%s tunnel not checked: %q", svc, cell)
		}
	}
	res = build("rest", "result")
	res.daemon = "changed (5123 -> 5200)"
	if cell, out := res.effective("W", true); cell != "not observed" || !strings.Contains(out, "the REST daemon was not shown continuous: changed (5123 -> 5200)") {
		t.Errorf("daemon changed: %q, %q", cell, out)
	}
}

// The final gate refuses a note holding the base64 user:token form of a minted
// pair, or break-glass's basic-auth form, and passes a clean note.
func TestL59FinalLeakGateCoversBase64Forms(t *testing.T) {
	runSeedsMu.Lock()
	saved := runSeeds
	runSeeds = append(append([]labcreds.SeedToken(nil), saved...), labcreds.SeedToken{Username: "p49seed", Login: "tok-login-zz"})
	runSeedsMu.Unlock()
	t.Cleanup(func() {
		runSeedsMu.Lock()
		runSeeds = saved
		runSeedsMu.Unlock()
	})
	seeded := base64.StdEncoding.EncodeToString([]byte("p49seed:tok-login-zz"))
	bg := base64.StdEncoding.EncodeToString([]byte(breakglassUser + ":" + breakglassPassword))
	for name, form := range map[string]string{"minted pair": seeded, "break-glass": bg} {
		if err := l59FinalLeak(nil, "Authorization: Basic "+form+"\n"); err == nil {
			t.Errorf("%s form passed the final gate", name)
		}
	}
	if err := l59FinalLeak(nil, "a clean note with no secret\n"); err != nil {
		t.Errorf("clean note refused: %v", err)
	}
}

// A W refused at the xnm greeting, before its login completes, never sent its
// token, so the refusal is not W's deny. effective falls back to the greeting
// when the session got no further; that fallback must not grade deny.
func TestL59EffectiveGreetingRefusedIsNotDeny(t *testing.T) {
	for _, svc := range []string{"xnm-clear-text", "xnm-ssl"} {
		keys := l59RPCKeys(svc)
		res := &l59SvcResult{name: svc, runs: map[string]l26cRun{"W": newL26cRun(), "C": newL26cRun()}}
		res.runs["W"].cells[svc], res.runs["W"].outs[svc] = "refused", "greeting refused"
		res.runs["C"].cells[keys[len(keys)-1]] = "result"
		cell, out := res.effective("W", true)
		if cell != "not observed" || !strings.Contains(out, "W's login read not read") || !strings.Contains(out, "greeting refused") {
			t.Errorf("%s greeting refused, no login: %q, %q", svc, cell, out)
		}
		w, c := cell, "result"
		if v := l59ServiceVerdict("rpc", true, w, c, out, "", ""); v != "not measured" {
			t.Errorf("%s verdict %q, want not measured", svc, v)
		}
	}
}

// The login name a cell spent rides beside the run's outputs, never in them:
// L26c's notes render the outputs.
func TestL59RunLoginIsNotAnOutput(t *testing.T) {
	r := newL26cRun()
	r.setLogin("alice04")
	if got := r.login(); got != "alice04" {
		t.Errorf("login = %q", got)
	}
	if len(r.outs) != 0 || len(r.cells) != 0 {
		t.Errorf("the login leaked into the run: cells %v outs %v", r.cells, r.outs)
	}
	var lit l26cRun // a run built without newL26cRun records nothing and does not panic
	lit.setLogin("x")
	if lit.login() != "" {
		t.Error("a bare run kept a login")
	}
	a, b := newL26cRun(), newL26cRun()
	a.setLogin("alice01")
	if b.login() != "" {
		t.Error("one run's login showed in another")
	}
}

// waitFrom reports the closed flag it read with the bytes it returned.
func TestL59WaitFromReportsClosed(t *testing.T) {
	var out xnmOut
	out.Write([]byte("<junoscript>"))
	tail, closed, timedOut := out.waitFrom(0, time.Second, "<junoscript")
	if tail != "<junoscript>" || closed || timedOut {
		t.Errorf("marker, open: %q closed %v timedOut %v", tail, closed, timedOut)
	}
	out.markClosed()
	if tail, closed, timedOut = out.waitFrom(0, time.Second, "<host-name>"); tail != "<junoscript>" || !closed || timedOut {
		t.Errorf("closed: %q closed %v timedOut %v", tail, closed, timedOut)
	}
	var open xnmOut
	if _, closed, timedOut = open.waitFrom(0, 150*time.Millisecond, "<host-name>"); closed || !timedOut {
		t.Errorf("hang: closed %v timedOut %v", closed, timedOut)
	}
}

const l59PSOut = `show system processes | match rest-api
{master}
 5200  ??  S      0:12.40 /usr/sbin/rest-api -N
 5123  ??  S      0:00.02 rest-api
 5300  ??  S      0:00.02 /usr/sbin/restart-foo
 5301  ??  S      0:00.02 /usr/sbin/mgd -N`

func TestL59ProcPIDs(t *testing.T) {
	if got := l59ProcPIDsNamed(l59PSOut, "rest-api"); !slices.Equal(got, []int{5123, 5200}) {
		t.Errorf("pids = %v, want [5123 5200]", got)
	}
	if got := l59ProcPIDsNamed("show system processes | match rest-api\n{master}\n", "rest-api"); len(got) != 0 {
		t.Errorf("no process: %v", got)
	}
}

func TestL59PIDsChange(t *testing.T) {
	for _, c := range []struct {
		name          string
		before, after []int
		want          string
	}{
		{"same", []int{5123}, []int{5123}, ""},
		{"changed", []int{5123}, []int{5200}, "changed (5123 -> 5200)"},
		{"another joined", []int{5123}, []int{5123, 5200}, "changed (5123 -> 5123 5200)"},
		{"not read before", nil, []int{5123}, "could not be read before W"},
		{"not read after", []int{5123}, nil, "could not be read after W"},
	} {
		if got := l59PIDsChange(c.before, c.after); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A body read that timed out is not a closed reply, whatever the parts hold.
type l59TimeoutErr struct{}

func (l59TimeoutErr) Error() string {
	return "net/http: request canceled (Client.Timeout exceeded while reading body)"
}
func (l59TimeoutErr) Timeout() bool   { return true }
func (l59TimeoutErr) Temporary() bool { return true }

func TestL59RESTReadTimeoutIsNotClosed(t *testing.T) {
	for name, err := range map[string]error{"net timeout": l59TimeoutErr{}, "deadline": context.DeadlineExceeded, "wrapped": fmt.Errorf("read: %w", context.DeadlineExceeded)} {
		r := l59RESTRead(l59FakeMultipartCT(l59FakeBoundary), l59RESTBodyW, err)
		if !r.ReadTimeout {
			t.Errorf("%s: ReadTimeout not set", name)
		}
		if got := l59RESTCell(200, r, l59RESTBodyW); got != "not observed" {
			t.Errorf("%s: cell %q, want not observed", name, got)
		}
	}
	if r := l59RESTRead(l59FakeMultipartCT(l59FakeBoundary), l59RESTBodyW, io.ErrUnexpectedEOF); r.ReadTimeout {
		t.Error("an unexpected EOF is no timeout")
	}
	// An error element read before the stall still grades.
	xe := "--b\r\n\r\n<xnm:error><message>permission denied</message></xnm:error>\r\n--b"
	r := l59RESTRead(l59FakeMultipartCT("b"), xe, l59TimeoutErr{})
	if got := l59RESTCell(200, r, xe); got != "refused" {
		t.Errorf("error part then timeout: %q", got)
	}
}

// l59TestScrub is the KeepSource scrub the lab applies, knowing secrets.
func l59TestScrub(secrets ...string) func(string) string {
	f := deviceDebugFilter{Platform: "junos", Secrets: func() []string { return secrets }, Drops: &ddDropCounts{}}
	return func(s string) string {
		k, err := f.KeepSource(s, true)
		if err != nil {
			return "(withheld)"
		}
		return string(k)
	}
}

// A value that straddles the 200th character leaves no prefix: the text is
// scrubbed whole and cut after.
func TestL59RESTRecordScrubsBeforeCut(t *testing.T) {
	fake := l59FakeValue()
	b64 := base64.StdEncoding.EncodeToString([]byte(fake))
	scrub := l59TestScrub(fake, b64)
	for name, v := range map[string]string{"literal 11 chars shown": fake, "base64 11 chars shown": b64} {
		msg := strings.Repeat("lorem ", 31) + "xyz" + v + " tail"
		body := "--b\r\n\r\n<xnm:error><message>" + msg + "</message></xnm:error>\r\n--b--\r\n"
		rr := l59RESTRead(l59FakeMultipartCT("b"), body, nil)
		rec := l59RESTRecord("W", 200, rr, l59RESTCell(200, rr, body), time.Second, scrub)
		for _, w := range []string{fake[:4], b64[:4]} {
			if strings.Contains(rec, w) {
				t.Errorf("%s: a prefix %q survived: %q", name, w, rec)
			}
		}
		i := strings.Index(rec, "error message: ")
		if i < 0 {
			t.Fatalf("%s: no message in the record: %q", name, rec)
		}
		if n := len([]rune(rec[i+len("error message: "):])); n > 200 || n < 150 {
			t.Errorf("%s: message length %d, want 150 to 200", name, n)
		}
	}
	// The same for a read error, and the raw text is bounded at 4 KiB.
	rerr := errors.New(strings.Repeat("lorem ", 31) + "xyz" + fake)
	rr := l59RESTRead(l59FakeMultipartCT("b"), l59RESTBodyW, rerr)
	if rec := l59RESTRecord("W", 200, rr, l59RESTCell(200, rr, l59RESTBodyW), time.Second, scrub); strings.Contains(rec, fake[:4]) {
		t.Errorf("read error prefix survived: %q", rec)
	}
	big := l59RESTRead(l59FakeMultipartCT("b"), "--b\r\n\r\n<xnm:error><message>"+strings.Repeat("m", 9000)+"</message></xnm:error>\r\n--b--\r\n", nil)
	if n := len(big.Parts[0].Msg); n != 4096 {
		t.Errorf("raw message length %d, want 4096", n)
	}
}

// l59FakeValue is a made-up value the tests plant in message text and expect
// scrubbed. It is built from parts so no secret scanner reads it as one.
func l59FakeValue() string { return strings.Join([]string{"zq7Kd", "p3Lm9x"}, "-") }

// The device log gives tags and a login name, never message text.
func TestL59DeviceTags(t *testing.T) {
	secret := l59FakeValue()
	raw := strings.Join([]string{
		"Dec 17 17:27:03 vsrx mgd[1234]: UI_CMDLINE_READ_LINE: User 'alice04', command 'show configuration " + secret + "'",
		"Dec 17 17:27:03 vsrx mgd[1234]: UI_CMDLINE_READ_LINE: User 'alice04', command 'show configuration " + secret + "'",
		"Dec 17 17:27:04 vsrx jsd[22]: JSD_FOO: User 'alice04' ran stuff " + secret,
		"Dec 17 17:27:04 vsrx sshd[9]: SSHD_THING: User 'alice04' " + secret,
		"Dec 17 17:27:04 vsrx mgd[12]: no tag here, User 'alice04' " + secret,
		"Dec 17 17:27:05 vsrx rest[55]: REST_AUTH_FAIL: user 'alice04' password=" + secret, // lower-case user: not a leading User
		"Dec 17 17:27:06 vsrx xnm[7]: XNM_NOUSER: closed " + secret,                        // no user: not the class's
		"Dec 17 17:27:07 vsrx mgd[1]: UI_X: User 'odd name " + secret + "' x",
		"Dec 17 17:27:08 vsrx mgd[2]: UI_BOB: User 'alice05', command 'x'",                     // another login
		"Dec 17 17:27:08 vsrx mgd[3]: UI_CMDLINE_READ_LINE: User 'p49-bg', command 'show log'", // the harness
		"Dec 17 17:27:09 vsrx sshd[9]: SSHD_X: User 'alice04' ran rest: FOO: " + secret,        // another process's text
		"Dec 17 17:27:09 vsrx mgd[5]: UI_Y: User 'alice04' noted rest: FOO: bar",               // an embedded tag
		"Dec 17 17:27:09 vsrx mgd[6]: UI_Z: command 'x' User 'alice04'",                        // an embedded user
		"Dec 17 17:27:10 vsrx sshd[9]: SSHD_W: noted rest: FOO: User 'alice04' x",              // an embedded tag, then a User
		"Dec 17 17:27:11 vsrx rest-api[77]: REST_API_FOO: User 'alice04' x",                    // the REST daemon's own process name
		"show log messages | match mgd " + secret,
	}, "\n")
	got := l59DeviceTags(raw, "alice04", "p49-bg")
	want := []string{
		"mgd: UI_CMDLINE_READ_LINE user=alice04",
		"jsd: JSD_FOO user=alice04",
		"mgd: UI_CMDLINE_READ_LINE (harness)",
		"mgd: UI_Y user=alice04",
		"rest-api: REST_API_FOO user=alice04",
	}
	if !slices.Equal(got, want) {
		t.Errorf("tags = %q, want %q", got, want)
	}
	if strings.Contains(strings.Join(got, "\n"), secret) {
		t.Error("a message secret survived")
	}
}

func TestL59XnmRecord(t *testing.T) {
	secret := l59FakeValue()
	scrub := func(s string) string { return l59Scrub(s, []string{secret}) }
	closed := l59XnmRecord("W", true, 11*time.Second+300*time.Millisecond, "", scrub)
	for _, w := range []string{"after login: 0 bytes", "channel closed: true", "waited 11s", "W's session closed after 11s with 0 bytes and no rpc-reply"} {
		if !strings.Contains(closed, w) {
			t.Errorf("closed record lacks %q: %q", w, closed)
		}
	}
	long := strings.Repeat("z", 500)
	reply := `<xnm:error><message>denied for ` + secret + ` ` + long + `</message></xnm:error>`
	rec := l59XnmRecord("W", false, time.Second, reply, scrub)
	if strings.Contains(rec, secret) || strings.Contains(rec, strings.Repeat("z", 201)) || !strings.Contains(rec, "denied for [redacted]") || !strings.Contains(rec, "elements: xnm:error, message") {
		t.Errorf("error record: %q", rec)
	}
	if strings.Contains(rec, "no rpc-reply") {
		t.Errorf("an open channel's record states a closed session: %q", rec)
	}
}

func TestL59RESTRecord(t *testing.T) {
	secret := l59FakeValue()
	scrub := func(s string) string { return l59Scrub(s, []string{secret}) }
	c := l59RESTRead(l59FakeMultipartCT(l59FakeBoundary), l59RESTBodyC, nil)
	rec := l59RESTRecord("C", 200, c, l59RESTCell(200, c, l59RESTBodyC), time.Second, scrub)
	if strings.Contains(rec, "srx1") || !strings.Contains(rec, "HTTP 200") || !strings.Contains(rec, "parts 2") || !strings.Contains(rec, "close delimiter: true") || !strings.Contains(rec, "read error: none") {
		t.Errorf("C's record: %q", rec)
	}
	w := l59RESTRead(l59FakeMultipartCT(l59FakeBoundary), l59RESTBodyW, io.ErrUnexpectedEOF)
	rec = l59RESTRecord("W", 200, w, l59RESTCell(200, w, l59RESTBodyW), 3*time.Second, scrub)
	for _, s := range []string{"parts 1 (0 bytes, -)", "close delimiter: false", "read error: unexpected EOF", "W's session closed after 3s with 21 bytes and no rpc-reply"} {
		if !strings.Contains(rec, s) {
			t.Errorf("W's record lacks %q: %q", s, rec)
		}
	}
	long := strings.Repeat("q", 500)
	body := "--b\r\n\r\n<xnm:error><message>denied " + secret + " " + long + "</message></xnm:error>\r\n--b--\r\n"
	e := l59RESTRead(l59FakeMultipartCT("b"), body, nil)
	rec = l59RESTRecord("W", 200, e, l59RESTCell(200, e, body), time.Second, scrub)
	if strings.Contains(rec, secret) || strings.Contains(rec, strings.Repeat("q", 201)) || !strings.Contains(rec, "denied [redacted]") || strings.Contains(rec, "no rpc-reply") {
		t.Errorf("error record: %q", rec)
	}
}

// A reply whose body has a host name but whose parts hold no content (the
// shape the lab's C replies had: one empty part, 270 bytes) is graded result,
// and its record shows that result and where the host name sits, not a closed
// session.
func TestL59RESTRecordShowsCResultWhenPartsAreEmpty(t *testing.T) {
	scrub := func(s string) string { return s }
	body := "preamble <host-name>srx1</host-name>\r\n--b\r\n\r\n--b--\r\n"
	r := l59RESTRead(l59FakeMultipartCT("b"), body, nil)
	if len(r.Parts) != 1 || r.Parts[0].Content {
		t.Fatalf("fixture: want one empty part, got %+v", r.Parts)
	}
	cell := l59RESTCell(200, r, body)
	if cell != "result" {
		t.Fatalf("cell %q, want result", cell)
	}
	rec := l59RESTRecord("C", 200, r, cell, time.Second, scrub)
	want := fmt.Sprintf("host name in preamble at byte 9 of %d", len(body))
	if strings.Contains(rec, "no rpc-reply") || !strings.Contains(rec, want) || strings.Contains(rec, "srx1") {
		t.Errorf("C's record lacks %q or leaks: %q", want, rec)
	}
}

// The host name's region is named from the delimiters, and only its position
// is recorded.
func TestL59HostPos(t *testing.T) {
	ct := l59FakeMultipartCT("b")
	h := "<host-name>x</host-name>"
	for name, c := range map[string]struct{ ct, body, want string }{
		"preamble":   {ct, "pre " + h + "\r\n--b\r\n\r\n--b--\r\n", "preamble at byte 4"},
		"part 1":     {ct, "--b\r\nContent-Type: a/b\r\n\r\n" + h + "\r\n--b--\r\n", "part 1 at byte 26"},
		"part 2":     {ct, "--b\r\n\r\n\r\n--b\r\n\r\n" + h + "\r\n--b--\r\n", "part 2 at byte 16"},
		"epilogue":   {ct, "--b\r\n\r\n\r\n--b--\r\n" + h + "\r\n", "epilogue at byte 16"},
		"not multi":  {"application/xml", "<a>" + h, "body at byte 3"},
		"absent":     {ct, "--b\r\n\r\n--b--\r\n", ""},
		"no newline": {ct, "--b--" + h, "epilogue at byte 5"},
	} {
		if got := l59HostPos(c.ct, c.body); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

const l59ProcSecretArg = "--token=zq7Kd-p3Lm9x"

const l59PSWide = `show system processes wide | match "rest|http|jsd|lighttpd|mgd-api|jsrpd"
{master}
  PID  TT  STAT      TIME COMMAND
 5200  ??  S      0:12.40 /usr/sbin/rest-api -N ` + l59ProcSecretArg + `
 5201  ??  I      0:00.02 /usr/libexec/lighttpd -f /etc/x.conf
 5300  ??  S      0:01.00 mgd: (mgd) (/dev/ttyp0)
 5301  ??  S      0:00.50 [jsrpd]
 5302  ??  S      0:00.50 /usr/sbin/odd name!
 abc  ??  S      0:00.50 /usr/sbin/notapid`

// The process table is reduced to PID and command basename: no argument, no
// path, nothing a command line carried.
func TestL59ParseProcs(t *testing.T) {
	got := l59ParseProcs(l59PSWide)
	want := []l59ProcRow{{5200, "rest-api"}, {5201, "lighttpd"}, {5300, "mgd"}, {5301, "jsrpd"}, {5302, "odd"}}
	if !slices.Equal(got, want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
	if s := l59ProcRowsLine(got); strings.Contains(s, "zq7Kd") || strings.Contains(s, "token") || strings.Contains(s, "/") || s != "5200 rest-api, 5201 lighttpd, 5300 mgd, 5301 jsrpd, 5302 odd" {
		t.Errorf("line = %q", s)
	}
	if l59ProcRowsLine(nil) != "none" {
		t.Errorf("empty line = %q", l59ProcRowsLine(nil))
	}
}

// The rows that appear only with REST up: by command, counted, not by PID.
func TestL59ProcOnlyWith(t *testing.T) {
	without := []l59ProcRow{{100, "mgd"}, {101, "jsd"}}
	with := []l59ProcRow{{200, "mgd"}, {201, "jsd"}, {202, "rest-api"}, {203, "jsd"}}
	got := l59ProcOnlyWith(with, without)
	want := []l59ProcRow{{202, "rest-api"}, {203, "jsd"}}
	if !slices.Equal(got, want) {
		t.Errorf("only with = %v, want %v", got, want)
	}
	if got := l59ProcOnlyWith(without, without); len(got) != 0 {
		t.Errorf("same tables differ: %v", got)
	}
}

// The REST process names are one list (the two measured on vJunos-router 23.4):
// each read's command follows its name, and the matcher takes the name literally.
func TestL59RESTProcNamesAreOneList(t *testing.T) {
	if !slices.Equal(l59RESTProcNames, []string{"web-api", "lighttpd.crypto"}) {
		t.Errorf("names = %q", l59RESTProcNames)
	}
	for _, n := range l59RESTProcNames {
		if c := l59RESTProcCmd(n); c != "show system processes wide | match "+n {
			t.Errorf("cmd for %s = %q", n, c)
		}
	}
	out := "show x\n 11  ??  S  0:00.1 /usr/sbin/mgd -N\n 12  ??  S  0:00.1 /usr/sbin/web-api -N\n" +
		" 13  ??  S  0:00.1 /usr/sbin/lighttpd.crypto -f x\n 14  ??  S  0:00.1 /usr/sbin/lighttpdXcrypto\n"
	for name, want := range map[string][]int{"mgd": {11}, "web-api": {12}, "lighttpd.crypto": {13}} {
		if got := l59ProcPIDsNamed(out, name); !slices.Equal(got, want) {
			t.Errorf("named %s: %v, want %v", name, got, want)
		}
	}
}

// Alive needs every name's PID set non-empty and the same before and after W;
// a name missing or changed is named.
func TestL59PIDsChangeNames(t *testing.T) {
	ok := map[string][]int{"web-api": {1}, "lighttpd.crypto": {2, 3}}
	names := []string{"web-api", "lighttpd.crypto"}
	for _, c := range []struct {
		name          string
		before, after map[string][]int
		want          string
	}{
		{"same", ok, map[string][]int{"web-api": {1}, "lighttpd.crypto": {2, 3}}, ""},
		{"second changed", ok, map[string][]int{"web-api": {1}, "lighttpd.crypto": {2, 9}}, "lighttpd.crypto changed (2 3 -> 2 9)"},
		{"first missing after", ok, map[string][]int{"lighttpd.crypto": {2, 3}}, "web-api could not be read after W"},
		{"second missing before", map[string][]int{"web-api": {1}}, ok, "lighttpd.crypto could not be read before W"},
		{"both", ok, map[string][]int{"web-api": {5}}, "web-api changed (1 -> 5); lighttpd.crypto could not be read after W"},
	} {
		if got := l59PIDsChangeNames(names, c.before, c.after); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A forwarding knob's delete is the statement that was set, for every knob
// the harness tries (vSRX 21.4 takes tcp-forwarding, not allow-tcp-forwarding).
func TestL59DeleteOf(t *testing.T) {
	for _, k := range junosForwardingKnobs {
		set := []string{"set " + k}
		if got := l59DeleteOf(set); !slices.Equal(got, []string{"delete " + k}) {
			t.Errorf("knob %s: %q", k, got)
		}
	}
	got := l59DeleteOf([]string{"set a b", "annotate x", "set c d"})
	if !slices.Equal(got, []string{"delete a b", "delete c d"}) {
		t.Errorf("mixed: %q", got)
	}
}

// Only the matched fields of a process's lifecycle lines are kept: time, PID,
// verb, signal or status number, tag. A secret elsewhere in a line never is.
func TestL59LifecycleRows(t *testing.T) {
	secret := l59FakeValue()
	raw := strings.Join([]string{
		"show log messages | last 200",
		"Dec 17 17:27:11 vsrx init: web-api (PID 29997) terminated by signal number 11. Core dumped! password=" + secret,
		"Dec 17 17:27:12 vsrx init: web-api (PID 31116) started " + secret,
		"Dec 17 17:27:13 vsrx web-api[31116]: WEB_API_STARTED user=" + secret,
		"Dec 17 17:27:14 vsrx init: web-api (PID 31117) exited with status=3, token " + secret,
		"Dec 17 17:27:15 vsrx mgd[5]: UI_CMD: web-api " + secret,
		"Dec 17 17:27:16 vsrx init: other (PID 3) exited status=1 " + secret,
		"Dec 17 17:27:17 vsrx web-api[9]: lower_case_text " + secret,
		"{master}",
	}, "\n")
	want := []string{
		"time=Dec 17 17:27:11 pid=29997 verb=terminated signal=11",
		"time=Dec 17 17:27:12 pid=31116 verb=started",
		"time=Dec 17 17:27:13 pid=31116 tag=WEB_API_STARTED",
		"time=Dec 17 17:27:14 pid=31117 verb=exited status=3",
	}
	got := l59LifecycleRows(raw, "web-api")
	if !slices.Equal(got, want) {
		t.Errorf("rows = %q\nwant %q", got, want)
	}
	if strings.Contains(strings.Join(got, "\n"), secret) {
		t.Error("a row carries the secret")
	}
	if len(l59LifecycleRows(strings.Repeat("Dec 17 17:27:11 vsrx init: web-api (PID 1) started\n", 100), "web-api")) > l59LifecycleMax {
		t.Error("rows are not bounded")
	}
	if got := l59LifecycleRows("", "web-api"); len(got) != 0 {
		t.Errorf("empty: %q", got)
	}
}

// The kernel's own exit line keeps the PID, the signal number and the
// core-dumped flag, nothing else of the line.
func TestL59LifecycleKernelExit(t *testing.T) {
	secret := l59FakeValue()
	raw := strings.Join([]string{
		"Dec 17 17:27:11 vsrx /kernel: pid 29997 (web-api), jid 0, uid 0: exited on signal 11 (core dumped) " + secret,
		"Dec 17 17:27:12 vsrx /kernel: pid 30000 (web-api): exited on signal 6 " + secret,
		"Dec 17 17:27:13 vsrx /kernel: pid 30001 (web-api), uid 0: exited on signal 9 (core dumped)",
		"Dec 17 17:27:14 vsrx /kernel: pid 30002 (mgd), uid 0: exited on signal 11 " + secret,
		"Dec 17 17:27:15 vsrx /kernel: pid 30003 (web-api), uid 0: exited normally " + secret,
	}, "\n")
	want := []string{
		"time=Dec 17 17:27:11 pid=29997 kernel signal=11 core_dumped",
		"time=Dec 17 17:27:12 pid=30000 kernel signal=6",
		"time=Dec 17 17:27:13 pid=30001 kernel signal=9 core_dumped",
	}
	got := l59LifecycleRows(raw, "web-api")
	if !slices.Equal(got, want) {
		t.Errorf("rows = %q\nwant %q", got, want)
	}
	if strings.Contains(strings.Join(got, "\n"), secret) {
		t.Error("a row carries the secret")
	}
}

// Core dumps: the count, and only the web-api files' basename, size and time.
func TestL59CoreDumps(t *testing.T) {
	secret := l59FakeValue()
	out := strings.Join([]string{
		"show system core-dumps",
		"/var/crash/*core*: No such file or directory",
		"-rw-r--r--  1 root  wheel  1234567 Dec 17 17:27 /var/tmp/web-api.core.0.gz",
		"-rw-r--r--  1 root  wheel  77 Dec 17 17:28 /var/tmp/mgd.core." + secret + ".gz",
		"-rw-r--r--  1 root  wheel  5 Dec 17 17:29 /var/crash/web-api.core.1.gz",
		"total files: 3",
		"{master}",
	}, "\n")
	n, rows := l59CoreDumps(out, "web-api")
	if n != 3 {
		t.Errorf("count = %d, want 3", n)
	}
	want := []string{"web-api.core.0.gz 1234567 Dec 17 17:27", "web-api.core.1.gz 5 Dec 17 17:29"}
	if !slices.Equal(rows, want) {
		t.Errorf("rows = %q, want %q", rows, want)
	}
	if n, rows := l59CoreDumps("show system core-dumps\n/var/crash/*core*: No such file or directory\ntotal files: 0\n", "web-api"); n != 0 || len(rows) != 0 {
		t.Errorf("none: %d %q", n, rows)
	}
}

// W's daemon grade compares only the read between C and W with the one after
// W. A change across C's request, or across the post-W break-glass probe, is a
// note and never the grade.
func TestL59RESTContinuity(t *testing.T) {
	names := []string{"web-api", "lighttpd.crypto"}
	same := map[string][]int{"web-api": {1}, "lighttpd.crypto": {2}}
	moved := map[string][]int{"web-api": {9}, "lighttpd.crypto": {2}}
	for _, c := range []struct {
		name       string
		r          l59RESTReads
		daemon     string
		noteHas    []string
		noteHasNot []string
	}{
		{"all same", l59RESTReads{same, same, same, same}, "", []string{"unchanged across a break-glass REST request"}, []string{"across C's request"}},
		{"changed across C only", l59RESTReads{same, moved, moved, moved}, "", []string{"web-api changed (1 -> 9) across C's request"}, nil},
		{"changed across W", l59RESTReads{same, same, moved, moved}, "web-api changed (1 -> 9)", nil, []string{"across C's request"}},
		{"W read missing after", l59RESTReads{same, same, nil, nil}, "web-api could not be read after W; lighttpd.crypto could not be read after W", nil, nil},
		{"between read missing", l59RESTReads{same, nil, same, same}, "web-api could not be read before W; lighttpd.crypto could not be read before W", nil, nil},
		{"changed across the break-glass probe", l59RESTReads{same, same, same, moved}, "", []string{"web-api changed (1 -> 9) across a break-glass REST request"}, nil},
		{"probe read missing", l59RESTReads{same, same, same, nil}, "", []string{"web-api could not be read after W", "across a break-glass REST request"}, nil},
	} {
		daemon, notes := l59RESTContinuity(names, c.r)
		if daemon != c.daemon {
			t.Errorf("%s: daemon %q, want %q", c.name, daemon, c.daemon)
		}
		all := strings.Join(notes, "\n")
		for _, w := range c.noteHas {
			if !strings.Contains(all, w) {
				t.Errorf("%s: notes %q lack %q", c.name, all, w)
			}
		}
		for _, w := range c.noteHasNot {
			if strings.Contains(all, w) {
				t.Errorf("%s: notes %q have %q", c.name, all, w)
			}
		}
	}
}

// A teardown runs once; a refused commit leaves nothing to undo, so it never
// sends a delete the device would refuse.
func TestL59Undo(t *testing.T) {
	var ran [][]string
	run := func(l []string) { ran = append(ran, l) }
	u := &l59Undo{del: []string{"delete x"}, armed: true, run: run}
	u.Down()
	u.Down()
	if len(ran) != 1 {
		t.Errorf("armed teardown ran %d times, want 1", len(ran))
	}
	ran = nil
	r := &l59Undo{del: []string{"delete allow-tcp-forwarding"}, armed: true, run: run}
	r.Refused()
	r.Down()
	if len(ran) != 0 {
		t.Errorf("a refused commit's teardown ran: %v", ran)
	}
}
