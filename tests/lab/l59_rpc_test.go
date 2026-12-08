//go:build lab

package lab

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// L59's REST and XML API cells. Each service is committed alone with the
// lab-only forwarding knob, reached through a break-glass tunnel to the address
// the device listens on, and read by the denied user (W) and the control (C).
// The tunnel and the harness control are break-glass's; the session is the
// token's.

// l59PKIID is the certificate id the xnm-ssl cell generates and deletes.
const l59PKIID = "p49-l59"

// errL59Absent marks a service the release does not have (the commit's
// "syntax error"): the cell is `absent`, not unmeasured.
var errL59Absent = errors.New("service absent")

// l59JunoscriptCell opens a JUNOScript session over the break-glass tunnel to
// target and records, under key: the greeting (hello / refused / not observed),
// key+": login" (the token's request-login), and key+": get-configuration"
// (the host name RPC). tlsFP, when set as "<alg>:<hex>", wraps the connection
// in TLS pinned to that fingerprint; InsecureSkipVerify only reaches the
// pinning callback. The token's secret goes only into the request bytes; every
// stored reply is scrubbed with l59Secrets.
func (l *lab) l59JunoscriptCell(t *testing.T, r l26cRun, key, target string, tlsFP string) {
	t.Helper()
	rpcKey, loginKey := key+": get-configuration", key+": login"
	secrets := l59Secrets(l)()
	store := func(k, cell, out string) {
		r.cells[k], r.outs[k] = cell, l59Scrub(oneLineKeep(out), secrets)
	}
	tunnel, err := l.dialHostPort(breakglassUser, breakglassPassword, l.p.addr+":22", 60*time.Second)
	if err != nil {
		store(key, "not observed", "the tunnel's login: "+oneLine(err.Error()))
		return
	}
	defer tunnel.Close()
	user, secret := l.nextLogin(t)
	nc, err := tunnel.Dial("tcp", target)
	if err != nil {
		store(key, "not observed", "tunnel: the tunnel to "+target+": "+oneLine(err.Error()))
		return
	}
	var conn net.Conn = nc
	if tlsFP != "" {
		tc, terr := l59PinnedTLS(nc, tlsFP)
		if terr != nil {
			nc.Close()
			store(key, "not observed", "tls: "+oneLine(terr.Error()))
			return
		}
		conn = tc
	}
	defer conn.Close()
	var out xnmOut
	go func() {
		io.Copy(&out, conn)
		out.markClosed()
	}()
	greeting := out.wait(45*time.Second, append([]string{"<junoscript"}, junosL26cRefusal...)...)
	store(key, xnmHelloCell(greeting), firstLines(greeting, 8))
	if r.cells[key] != "hello" {
		return
	}
	io.WriteString(conn, xnmClientHello+l59RequestLogin(user, secret)+"\n")
	login := strings.TrimPrefix(out.wait(60*time.Second, "</rpc-reply>", "<xnm:error"), greeting)
	store(loginKey, l59LoginCell(login), firstLines(login, 6))
	if r.cells[loginKey] != "hello" {
		store(rpcKey, r.cells[loginKey], "not sent: the login read "+r.cells[loginKey])
		return
	}
	seen := out.String()
	io.WriteString(conn, "<rpc>"+getConfigHost+"</rpc>\n")
	reply := strings.TrimPrefix(out.wait(60*time.Second, "<host-name>", "<xnm:error", "<rpc-error>"), seen)
	store(rpcKey, l26cRPCCell(reply, "<host-name>"), firstLines(reply, 12))
	io.WriteString(conn, "</junoscript>\n")
}

// oneLineKeep keeps a reply's lines (the cell tables show them) but drops
// carriage returns.
func oneLineKeep(s string) string { return strings.ReplaceAll(s, "\r", "") }

// l59PinnedTLS runs the TLS client handshake over nc and accepts only the
// certificate whose fingerprint is fp ("sha256:<hex>" or "sha1:<hex>").
func l59PinnedTLS(nc net.Conn, fp string) (net.Conn, error) {
	alg, want, ok := strings.Cut(fp, ":")
	if !ok || (alg != "sha256" && alg != "sha1") {
		return nil, fmt.Errorf("the pinned fingerprint %q is not <alg>:<hex>", alg)
	}
	cfg := &tls.Config{
		InsecureSkipVerify: true, // only to reach VerifyPeerCertificate, which pins
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("the device sent no certificate")
			}
			var sum []byte
			if alg == "sha256" {
				s := sha256.Sum256(raw[0])
				sum = s[:]
			} else {
				s := sha1.Sum(raw[0])
				sum = s[:]
			}
			if hex.EncodeToString(sum) != want {
				return errors.New("the certificate is not the pinned one")
			}
			return nil
		},
	}
	tc := tls.Client(nc, cfg)
	nc.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tc.Handshake(); err != nil {
		return nil, err
	}
	nc.SetDeadline(time.Time{})
	return tc, nil
}

// l59ServiceSetup is one service's committed state: what to delete on teardown.
type l59ServiceSetup struct {
	Name   string
	Knob   string
	Target string
	Commit string
	FP     string // "<alg>:<hex>" for xnm-ssl
}

// l59Teardown deletes the service and the forwarding knob in one commit, and
// for xnm-ssl the certificate and key pair too.
func (l *lab) l59Teardown(t *testing.T, s l59ServiceSetup) {
	t.Helper()
	del := map[string]string{
		"rest":           "delete system services rest",
		"xnm-clear-text": "delete system services xnm-clear-text",
		"xnm-ssl":        "delete system services xnm-ssl",
		"xnm-ssh":        "delete system services xnm-ssh",
	}
	l.junosConfigureAdmin(t, []string{del[s.Name], "delete " + s.Knob})
	if s.Name == "xnm-ssl" {
		c := l.l59BreakGlassCLI(t, "the certificate teardown")
		defer c.Close()
		for _, cmd := range []string{
			"clear security pki local-certificate certificate-id " + l59PKIID,
			"clear security pki key-pair certificate-id " + l59PKIID,
		} {
			if _, err := junosShow(c, cmd); err != nil {
				t.Errorf("%s: %v", cmd, oneLine(err.Error()))
			}
		}
	}
}

// l59Service commits lines (with the forwarding knob), finds the listener and
// the reachable break-glass tunnel target for the service name (rest,
// xnm-clear-text, xnm-ssl, xnm-ssh) and returns them. port is the listener's
// port; xnm-ssh passes 0 and takes the single new listener the commit adds. A
// refusal holding l59ServiceAbsent returns an error wrapping errL59Absent and
// the device's line. The knob to delete is in the returned setup's name via
// l59ServiceKnob; use l59ServiceUp for the full setup.
func (l *lab) l59Service(t *testing.T, name string, lines []string, port int) (target, commit string, err error) {
	s, err := l.l59ServiceUp(t, name, lines, port)
	return s.Target, s.Commit, err
}

// l59ServiceUp is l59Service returning the whole setup, including the knob and,
// for xnm-ssl, the certificate fingerprint, for the caller's teardown. On an
// error nothing is left committed.
func (l *lab) l59ServiceUp(t *testing.T, name string, lines []string, port int) (l59ServiceSetup, error) {
	t.Helper()
	s := l59ServiceSetup{Name: name}
	if name == "xnm-ssl" {
		fp, err := l.l59MakeCert(t)
		if err != nil {
			return s, err
		}
		s.FP = fp
	}
	_, listeners := l.l59Mgmt(t)
	before := listeners()
	commit, knob, err := l.junosTryWithForwarding(t, lines)
	if err != nil {
		if line := l59AbsentLine(err.Error()); line != "" {
			return s, fmt.Errorf("%w: %s", errL59Absent, line)
		}
		return s, err
	}
	s.Commit, s.Knob = commit, knob
	after := listeners()
	if port == 0 {
		nl := l59NewListeners(before, after)
		if len(nl) != 1 {
			l.l59Teardown(t, s)
			return s, fmt.Errorf("not measured: the commit added %d listeners, want 1 (before %v, after %v)",
				len(nl), before, after)
		}
		port = nl[0].Port
	}
	tg, tried := l.l59Reach(t, port, func(target string) error { return l.l59Probe(name, target, s.FP) })
	if tg == "" {
		l.l59Teardown(t, s)
		return s, fmt.Errorf("not measured: no tunnel target answered the break-glass probe for %s (tried %v; listeners %v)",
			name, tried, after)
	}
	s.Target = tg
	return s, nil
}

// l59MakeCert generates the self-signed certificate xnm-ssl needs (op mode) and
// returns its pinned fingerprint as "<alg>:<hex>".
func (l *lab) l59MakeCert(t *testing.T) (string, error) {
	t.Helper()
	c := l.l59BreakGlassCLI(t, "the xnm-ssl certificate")
	defer c.Close()
	for _, cmd := range []string{
		"request security pki generate-key-pair certificate-id " + l59PKIID + " size 2048 type rsa",
		"request security pki local-certificate generate-self-signed certificate-id " + l59PKIID +
			` domain-name p49-l59.invalid subject "CN=p49-l59"`,
	} {
		if _, err := c.sendExpect(cmd, 120*time.Second, junosOpPrompt); err != nil {
			return "", fmt.Errorf("not measured: %s: %s", cmd, oneLine(err.Error()))
		}
	}
	out, err := junosShow(c, "show security pki local-certificate certificate-id "+l59PKIID+" detail")
	if err != nil {
		return "", fmt.Errorf("not measured: the certificate detail: %s", oneLine(err.Error()))
	}
	alg, fp, err := l59PKIFingerprint(out)
	if err != nil {
		return "", fmt.Errorf("not measured: %w", err)
	}
	return alg + ":" + fp, nil
}

// l59Probe is the harness control for a service: break-glass's own request over
// a fresh tunnel to target. nil means the service answered.
func (l *lab) l59Probe(name, target, fp string) error {
	tunnel, err := l.dialHostPort(breakglassUser, breakglassPassword, l.p.addr+":22", 60*time.Second)
	if err != nil {
		return err
	}
	defer tunnel.Close()
	if name == "rest" {
		hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) { return tunnel.Dial("tcp", target) }}}
		req, _ := http.NewRequest(http.MethodPost, "http://"+target+"/rpc", strings.NewReader(getConfigHost))
		req.Header.Set("Content-Type", "application/xml")
		req.SetBasicAuth(breakglassUser, breakglassPassword)
		resp, err := hc.Do(req)
		if err != nil {
			return errors.New(oneLine(err.Error()))
		}
		resp.Body.Close()
		return nil // any HTTP status: the service answered
	}
	nc, err := tunnel.Dial("tcp", target)
	if err != nil {
		return err
	}
	defer nc.Close()
	var out xnmOut
	switch name {
	case "xnm-ssh":
		cfg := labSSHConfig(breakglassUser, breakglassPassword)
		cfg.Timeout = 30 * time.Second
		sc, chans, reqs, err := ssh.NewClientConn(nc, target, cfg)
		if err != nil {
			return errors.New(oneLine(err.Error()))
		}
		c := ssh.NewClient(sc, chans, reqs)
		defer c.Close()
		s, err := c.NewSession()
		if err != nil {
			return err
		}
		defer s.Close()
		stdout, err := s.StdoutPipe()
		if err != nil {
			return err
		}
		if err := s.Shell(); err != nil {
			return err
		}
		go func() { io.Copy(&out, stdout); out.markClosed() }()
	default:
		var conn net.Conn = nc
		if name == "xnm-ssl" {
			tc, err := l59PinnedTLS(nc, fp)
			if err != nil {
				return errors.New(oneLine(err.Error()))
			}
			conn = tc
		}
		go func() { io.Copy(&out, conn); out.markClosed() }()
	}
	if g := out.wait(30*time.Second, "<junoscript"); !strings.Contains(g, "<junoscript") {
		return errors.New("no JUNOScript greeting")
	}
	return nil
}
