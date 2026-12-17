//go:build lab

package lab

import (
	"bufio"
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
	"strconv"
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
	x := l59XnmExchange(conn, &out, user, secret, false)
	store(key, x.hello, firstLines(x.greeting, 8))
	if x.hello != "hello" {
		return
	}
	store(loginKey, x.login, firstLines(x.loginReply, 6))
	if x.login != "hello" {
		store(rpcKey, x.login, "not sent: the login read "+x.login)
		return
	}
	store(rpcKey, x.rpc, firstLines(x.rpcReply, 10))
}

// l59Exchange is one JUNOScript session's readings: the greeting cell, the
// request-login cell, the get-configuration cell, and the device's replies.
type l59Exchange struct {
	hello, login, rpc              string
	greeting, loginReply, rpcReply string
}

// l59XnmExchange runs the JUNOScript conversation on w (reads arrive in out):
// the greeting, the client hello with request-login for user, then the host
// name RPC. It stops at the first cell that is not hello. The secret goes only
// into the one request write below. sshLogin is a session SSH already logged
// in (xnm-ssh): no request-login is sent, as entryXnm does for W and C.
func l59XnmExchange(w io.Writer, out *xnmOut, user, secret string, sshLogin bool) l59Exchange {
	var x l59Exchange
	x.greeting = out.wait(45*time.Second, append([]string{"<junoscript"}, junosL26cRefusal...)...)
	x.hello = xnmHelloCell(x.greeting)
	if x.hello != "hello" {
		return x
	}
	if sshLogin {
		io.WriteString(w, xnmClientHello)
		x.login = "hello"
	} else {
		io.WriteString(w, xnmClientHello+l59RequestLogin(user, secret)+"\n")
		x.loginReply = strings.TrimPrefix(out.wait(60*time.Second, "</rpc-reply>", "<xnm:error"), x.greeting)
		x.login = l59LoginCell(x.loginReply)
		if x.login != "hello" {
			return x
		}
	}
	seen := out.String()
	io.WriteString(w, "<rpc>"+getConfigHost+"</rpc>\n")
	x.rpcReply = strings.TrimPrefix(out.wait(60*time.Second, "<host-name>", "<xnm:error", "<rpc-error>"), seen)
	x.rpc = l26cRPCCell(x.rpcReply, "<host-name>")
	io.WriteString(w, "</junoscript>\n")
	return x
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

// l59ServiceSetup is one service's committed state.
type l59ServiceSetup struct {
	Name   string
	Target string
	Commit string
	FP     string    // "<alg>:<hex>" for xnm-ssl
	Down   func()    // idempotent teardown; also registered with t.Cleanup
	Notes  *[]string // "PKI clear not confirmed" lines for the cell's note
}

// l59ServiceDelete is the config line that removes a service.
var l59ServiceDelete = map[string]string{
	"rest":           "delete system services rest",
	"xnm-clear-text": "delete system services xnm-clear-text",
	"xnm-ssl":        "delete system services xnm-ssl",
	"xnm-ssh":        "delete system services xnm-ssh",
}

// l59ClearPKI removes the p49-l59 certificate and key pair. It is idempotent: a
// device with none answers with an error, which is ignored.
// A clear whose command could not be confirmed is returned as a note line.
func (l *lab) l59ClearPKI(t *testing.T) (notes []string) {
	t.Helper()
	c := l.l59BreakGlassCLI(t, "the certificate clear")
	defer c.Close()
	for _, cmd := range []string{
		"clear security pki local-certificate certificate-id " + l59PKIID,
		"clear security pki key-pair certificate-id " + l59PKIID,
	} {
		if _, err := c.sendExpect(cmd, 60*time.Second, junosOpPrompt); err != nil {
			n := "PKI clear not confirmed: " + cmd + ": " + oneLine(err.Error())
			t.Log(n)
			notes = append(notes, n)
		}
	}
	return notes
}

// l59Service commits the forwarding knob alone, then lines alone, finds the
// listener and the reachable break-glass tunnel target for the service name
// (rest, xnm-clear-text, xnm-ssl, xnm-ssh) and returns them. port is the
// listener's port; xnm-ssh passes 0 and takes the single new listener the
// commit adds. Teardown is registered with t.Cleanup, so it runs on a Fatal; use
// l59ServiceUp for an early Down. A syntax error from the service's own commit
// returns an error wrapping errL59Absent and the device's line.
func (l *lab) l59Service(t *testing.T, name string, lines []string, port int) (target, commit string, err error) {
	s, err := l.l59ServiceUp(t, name, lines, port)
	return s.Target, s.Commit, err
}

// l59ServiceUp is l59Service returning the whole setup.
func (l *lab) l59ServiceUp(t *testing.T, name string, lines []string, port int) (l59ServiceSetup, error) {
	t.Helper()
	s := l59ServiceSetup{Name: name, Down: func() {}, Notes: &[]string{}}
	var pkiMade, knobOn, svcOn bool
	var knob string
	var pkiDone, cfgDone bool
	downPKI := func() {
		if pkiMade && !pkiDone {
			pkiDone = true
			*s.Notes = append(*s.Notes, l.l59ClearPKI(t)...)
		}
	}
	downCfg := func() {
		if cfgDone || (!knobOn && !svcOn) {
			return
		}
		cfgDone = true
		defer downPKI() // the clears run even if the commit below is a Fatal
		var del []string
		if svcOn {
			del = append(del, l59ServiceDelete[name])
		}
		if knobOn {
			del = append(del, "delete "+knob)
		}
		l.junosConfigureAdmin(t, del)
	}
	down := func() { downCfg(); downPKI() }
	s.Down = down
	t.Cleanup(down)

	if name == "xnm-ssl" {
		*s.Notes = append(*s.Notes, l.l59ClearPKI(t)...) // a leftover from a prior run must not break generate-key-pair
		pkiMade = true
		fp, err := l.l59MakeCert(t)
		if err != nil {
			return s, err
		}
		s.FP = fp
	}
	_, listeners := l.l59Mgmt(t)
	before := listeners()
	// The forwarding knob alone first: a refusal here says nothing about the service.
	var kerrs []string
	for _, k := range junosForwardingKnobs {
		if _, err := l.junosTryConfigure(t, []string{"set " + k}); err != nil {
			kerrs = append(kerrs, err.Error())
			continue
		}
		knob, knobOn = k, true
		break
	}
	if !knobOn {
		down()
		return s, fmt.Errorf("not measured: no SSH TCP forwarding statement was accepted: %s", strings.Join(kerrs, "; "))
	}
	commit, err := l.junosTryConfigure(t, lines)
	if err != nil {
		down()
		if l59CommitAbsent("service", err.Error()) {
			return s, fmt.Errorf("%w: %s", errL59Absent, l59AbsentLine(err.Error()))
		}
		return s, fmt.Errorf("not measured: the %s commit failed with something other than a syntax error: %v", name, err)
	}
	s.Commit, svcOn = commit, true
	after := listeners()
	if port == 0 {
		nl := l59NewListeners(before, after)
		if len(nl) != 1 {
			down()
			return s, fmt.Errorf("not measured: the commit added %d listeners, want 1 (before %v, after %v)",
				len(nl), before, after)
		}
		port = nl[0].Port
	}
	tg, tried := l.l59Reach(t, port, func(target string) error { return l.l59Probe(name, target, s.FP) })
	if tg == "" {
		down()
		return s, fmt.Errorf("not measured: no tunnel target ran %s for break-glass (tried %v; listeners %v)",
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
// a fresh tunnel to target. nil only when the service ran: REST answered the
// host name RPC with a result, or JUNOScript logged break-glass in and returned
// the host name. A socket that merely accepted does not count.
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
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if cell := restCell(resp.StatusCode, string(body)); !l59ProbeReached(cell) {
			return fmt.Errorf("HTTP %d read %s", resp.StatusCode, cell)
		}
		return nil
	}
	nc, err := tunnel.Dial("tcp", target)
	if err != nil {
		return err
	}
	defer nc.Close()
	var out xnmOut
	var w io.Writer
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
		sess, err := c.NewSession()
		if err != nil {
			return err
		}
		defer sess.Close()
		stdout, err := sess.StdoutPipe()
		if err != nil {
			return err
		}
		stdin, err := sess.StdinPipe()
		if err != nil {
			return err
		}
		if err := sess.Shell(); err != nil {
			return err
		}
		w = stdin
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
		w = conn
		go func() { io.Copy(&out, conn); out.markClosed() }()
	}
	x := l59XnmExchange(w, &out, breakglassUser, breakglassPassword, name == "xnm-ssh")
	if !l59ProbeReached(x.rpc) {
		return fmt.Errorf("JUNOScript: greeting %s, login %s, RPC %s", x.hello, x.login, x.rpc)
	}
	return nil
}

// l59OutboundTrace is the trace file the outbound-ssh cell reads when no
// device connection arrives.
const l59OutboundTrace = "p49-l59-ossh"

// l59OutboundLn is a TCP listener that hands out one already-accepted device
// connection first: the variant probe accepts it, and the cell must still see it.
type l59OutboundLn struct {
	*net.TCPListener
	pending []net.Conn
}

func (o *l59OutboundLn) Accept() (net.Conn, error) {
	if len(o.pending) > 0 {
		c := o.pending[0]
		o.pending = o.pending[1:]
		return c, nil
	}
	return o.TCPListener.Accept()
}

// l59BufConn reads through br, which holds bytes already taken off the socket
// (the SSH banner after the connection info).
type l59BufConn struct {
	net.Conn
	br *bufio.Reader
}

func (b l59BufConn) Read(p []byte) (int, error) { return b.br.Read(p) }

// l59OutboundSetup is the outbound-ssh cell's committed state.
type l59OutboundSetup struct {
	Ln      *l59OutboundLn
	Port    int
	Variant int    // 1-based variant that connected; 0 when none did
	Commit  string // the connecting variant's commit output
	Notes   []string
	Down    func() // idempotent; also registered with t.Cleanup
}

// l59OutboundUp opens the listener on the lab bridge address, commits the
// outbound-ssh client stanza (variant 1, then variant 2 when no device connection
// arrives in 120 s) and tears all of it down on Down or t.Cleanup. A connection
// that proved a variant is kept for the next l59Outbound call. Variant 0 means
// neither connected: the evidence is l59OutboundEvidence's. An error is "not
// measured: ..." (or wraps errL59Absent) and leaves nothing configured.
func (l *lab) l59OutboundUp(t *testing.T) (*l59OutboundSetup, error) {
	t.Helper()
	const bridge = "172.100.100.1"
	tl, err := net.Listen("tcp", bridge+":0")
	if err != nil {
		return nil, fmt.Errorf("not measured: no listener on %s: %v", bridge, err)
	}
	s := &l59OutboundSetup{Ln: &l59OutboundLn{TCPListener: tl.(*net.TCPListener)}}
	s.Port = tl.Addr().(*net.TCPAddr).Port
	var traceOn, clientOn, instanceOn, done bool
	s.Down = func() {
		if done {
			return
		}
		done = true
		s.Ln.Close()
		for _, c := range s.Ln.pending {
			c.Close()
		}
		var del []string
		if clientOn {
			del = append(del, "delete system services outbound-ssh client p49-l59")
		}
		if instanceOn {
			del = append(del, "delete system services outbound-ssh routing-instance")
		}
		if traceOn {
			del = append(del, "delete system services outbound-ssh traceoptions")
		}
		if len(del) > 0 {
			defer l.l59RemoveTrace(t, &s.Notes) // runs even if the commit below is a Fatal
			l.junosConfigureAdmin(t, del)
		}
	}
	t.Cleanup(s.Down)

	// The trace alone first: its absence costs only the evidence. The flags are
	// set before each commit, so a Fatal inside it still gets the delete (a
	// delete of a statement that is not there is only a warning).
	traceOn = true
	if _, err := l.junosTryConfigure(t, []string{"set system services outbound-ssh traceoptions file " +
		l59OutboundTrace + " flag all"}); err != nil {
		s.Notes = append(s.Notes, "outbound-ssh trace not configured: "+oneLine(err.Error()))
	}
	for i, lines := range l59OutboundVariants(bridge, s.Port) {
		clientOn = true
		instanceOn = instanceOn || i == 1
		commit, err := l.junosTryConfigure(t, lines)
		if err != nil {
			// A partly applied stanza is removed by Down; the failed commit rolled back.
			s.Down()
			return s, l59OutboundCommitErr(i+1, err)
		}
		c, skipped, aerr := l59AcceptFrom(s.Ln.TCPListener, l.p.addr, 120*time.Second)
		if skipped > 0 {
			s.Notes = append(s.Notes, fmt.Sprintf("variant %d: %d connection(s) from other addresses closed", i+1, skipped))
		}
		if aerr != nil {
			s.Notes = append(s.Notes, fmt.Sprintf("variant %d: %v", i+1, oneLine(aerr.Error())))
			continue
		}
		s.Ln.pending = append(s.Ln.pending, c)
		s.Variant, s.Commit = i+1, commit
		break
	}
	return s, nil
}

// l59OutboundCommitErr is the error for a failed outbound-ssh commit of variant
// 1 or 2. Only variant 1's syntax error shows the service absent: variant 2's
// extra line is the routing instance, and variant 1 already showed the service
// exists.
func l59OutboundCommitErr(variant int, err error) error {
	if l59CommitAbsent("service", err.Error()) {
		if variant == 1 {
			return fmt.Errorf("%w: %s", errL59Absent, l59AbsentLine(err.Error()))
		}
		return fmt.Errorf("not measured: the mgmt_junos routing-instance was refused: %s", l59AbsentLine(err.Error()))
	}
	return fmt.Errorf("not measured: the outbound-ssh commit failed with something other than a syntax error: %v", err)
}

// l59RemoveTrace deletes the trace file, best effort: a failure is a note.
func (l *lab) l59RemoveTrace(t *testing.T, notes *[]string) {
	t.Helper()
	c, err := l.junosCLI(breakglassUser, breakglassPassword)
	if err != nil {
		*notes = append(*notes, "trace file not deleted: no break-glass CLI")
		return
	}
	defer c.Close()
	if c.prompt == "" {
		c.prompt = junosOpPrompt
	}
	if _, err := c.sendExpect("file delete /var/log/"+l59OutboundTrace+"*", 60*time.Second, junosOpPrompt); err != nil {
		*notes = append(*notes, "trace file not deleted: "+oneLine(err.Error()))
	}
}

// l59OutboundEvidence is the device's side when no connection arrived: the
// outbound-ssh trace (filtered, drop counts printed) and the connections that
// name the listener's port.
func (l *lab) l59OutboundEvidence(t *testing.T, port int, secrets func() []string) string {
	t.Helper()
	word := strconv.Itoa(port)
	if !l59MatchWord(word) {
		return "evidence: the port is not a plain word"
	}
	c := l.l59BreakGlassCLI(t, "the outbound-ssh evidence")
	defer c.Close()
	var b strings.Builder
	for _, cmd := range []string{"show log " + l59OutboundTrace, "show system connections | match " + word} {
		out, err := c.sendExpect(cmd, 90*time.Second, junosOpPrompt)
		if err != nil {
			fmt.Fprintf(&b, "%s: not read (%s)\n", cmd, ddWrap(cmd, err))
			continue
		}
		drops := &ddDropCounts{}
		filter := deviceDebugFilter{Platform: "junos", Secrets: secrets, Drops: drops}
		kept, kerr := filter.KeepSource(ddWithoutEcho(out, cmd, false), false)
		if kerr != nil {
			t.Errorf("outbound-ssh evidence withheld: %v", kerr)
			fmt.Fprintf(&b, "%s: withheld (a known value survived the scrub)\n", cmd)
			continue
		}
		fmt.Fprintf(&b, "%s:\n%s\nfilter drops: %s\n", cmd, string(kept), drops.String())
	}
	return b.String()
}

// l59Outbound records the outbound-ssh cells for one user in r: it accepts the
// next connection from the device (others closed and counted), reads the
// connection info, logs in with the next token over the connection and asks for
// the host name. connected is whether the device opened a connection at all,
// the grader's bg for this cell. The info's host key and HMAC values pass
// through local variables in l59ReadConnInfo but are never stored.
func (l *lab) l59Outbound(t *testing.T, ln net.Listener, r l26cRun, wait time.Duration) (connected bool) {
	t.Helper()
	const key = "outbound-ssh"
	rpcKey := key + ": get-configuration"
	secrets := l59Secrets(l)()
	store := func(k, cell, out string) {
		r.cells[k], r.outs[k] = cell, l59Scrub(oneLineKeep(out), secrets)
	}
	nc, skipped, err := l.l59AcceptDevice(ln, wait)
	if err != nil {
		store(key, "not observed", fmt.Sprintf("%s; %d connection(s) from other addresses closed", oneLine(err.Error()), skipped))
		return false
	}
	readInfo := func(c net.Conn) (*bufio.Reader, l59ConnInfo, error) {
		c.SetReadDeadline(time.Now().Add(30 * time.Second))
		br := bufio.NewReader(c)
		ci, err := l59ReadConnInfo(br)
		c.SetReadDeadline(time.Time{})
		return br, ci, err
	}
	defer func() { nc.Close() }()
	br, ci, err := readInfo(nc)
	if errors.Is(err, io.EOF) {
		// The connection closed before the banner (a pending one may have gone
		// stale while the variant probe waited): the device reconnects, so take
		// one fresh connection before grading.
		nc.Close()
		var again net.Conn
		if again, _, err = l.l59AcceptDevice(ln, wait); err == nil {
			nc = again
			br, ci, err = readInfo(nc)
		}
	}
	if err != nil {
		store(key, "not observed", "connection info: "+oneLine(err.Error()))
		return true
	}
	off := l.mark()
	user, secret := l.nextLogin(t)
	n, hello, err := netconfOverConn(l59BufConn{nc, br}, l.p.addr, user, secret)
	if err != nil {
		permitted := sessionPermitted(l.drainRecords(off, 10*time.Second))
		cell := l59OutboundErrCell(err, permitted)
		store(key, cell, fmt.Sprintf("device_id=%s host_key=%t hmac=%t\n%s", ci.DeviceID, ci.HostKey, ci.HMAC, oneLine(err.Error())))
		store(rpcKey, cell, "not sent: the session read "+cell)
		return true
	}
	defer n.Close()
	store(key, "hello", fmt.Sprintf("device_id=%s host_key=%t hmac=%t\n%s", ci.DeviceID, ci.HostKey, ci.HMAC, firstLines(hello, 5)))
	reply, err := n.rpc(1, getConfigHost)
	store(rpcKey, l26cRPCCell(reply, "<host-name>"), firstLines(reply, 10))
	if err != nil {
		r.cells[rpcKey] = "not observed"
	}
	return true
}

// l59AcceptDevice is l59AcceptFrom for the device's address on ln: a connection
// the variant probe already accepted is handed out first.
func (l *lab) l59AcceptDevice(ln net.Listener, wait time.Duration) (net.Conn, int, error) {
	o, ok := ln.(*l59OutboundLn)
	if !ok {
		return nil, 0, errors.New("the listener is not an l59OutboundLn")
	}
	if len(o.pending) > 0 {
		c, err := o.Accept()
		return c, 0, err
	}
	return l59AcceptFrom(o.TCPListener, l.p.addr, wait)
}

// l59OutboundErrCell is the outbound-ssh cell for a NETCONF dial that failed
// over the device's connection: login refused (SSH authentication), refused
// (port49d permitted the session and the device then refused the subsystem or
// closed the channel), or not observed.
func l59OutboundErrCell(err error, permitted bool) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "unable to authenticate") || strings.Contains(s, "no supported methods remain"):
		return "login refused"
	case permitted && (strings.Contains(s, "the NETCONF channel closed:") ||
		strings.Contains(s, "subsystem request failed") ||
		containsAny(strings.ToLower(s), junosL26cRefusal)):
		return "refused"
	}
	return "not observed"
}
