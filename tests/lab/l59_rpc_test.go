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

// errL59Absent marks a service the release does not have (the commit's
// "syntax error"): the cell is `absent`, not unmeasured.
var errL59Absent = errors.New("service absent")

// l59JunoscriptCell opens a JUNOScript session over the break-glass tunnel to
// target and records, under key: the greeting (hello / refused / not observed),
// key+": login" (the token's request-login), and key+": get-configuration"
// (the host name RPC, recorded by l59XnmRecord for class who). tlsFP, when set as "<alg>:<hex>", wraps the connection
// in TLS pinned to that fingerprint; InsecureSkipVerify only reaches the
// pinning callback. The token's secret goes only into the request bytes; every
// stored reply is scrubbed with l59Secrets.
func (l *lab) l59JunoscriptCell(t *testing.T, r l26cRun, who, key, target string, tlsFP string) {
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
	defer l59MarkTunnel(r, tunnel, key, rpcKey, loginKey)
	user, secret := l.nextLogin(t)
	r.setLogin(user)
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
	rec := l59XnmRecord(who, x.closed, x.waited, x.rpcReply, func(s string) string { return l59Scrub(s, secrets) })
	store(rpcKey, x.rpc, rec+"\n"+firstLines(x.rpcReply, 10))
}

// l59REST asks the REST API for the host name through the break-glass tunnel to
// target with the next token, as entryREST does, and records it with
// l59RESTRead, l59RESTCell and l59RESTRecord: the reply's shape and sizes, never
// its content. L26c keeps entryREST and restCell. who names the class.
func (l *lab) l59REST(t *testing.T, r l26cRun, who, target string) {
	t.Helper()
	const key = "rest: get-configuration"
	tunnel, err := l.dialHostPort(breakglassUser, breakglassPassword, l.p.addr+":22", 60*time.Second)
	if err != nil {
		r.cells[key], r.outs[key] = "not observed", "the tunnel's login: "+oneLine(err.Error())
		return
	}
	defer tunnel.Close()
	defer l59MarkTunnel(r, tunnel, key)
	user, secret := l.nextLogin(t)
	r.setLogin(user)
	var dialErr error
	hc := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			c, err := tunnel.Dial("tcp", target)
			dialErr = err
			return c, err
		}}}
	req, _ := http.NewRequest(http.MethodPost, "http://"+target+"/rpc", strings.NewReader(getConfigHost))
	req.Header.Set("Content-Type", "application/xml")
	req.SetBasicAuth(user, secret)
	started := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		out := oneLine(err.Error())
		if dialErr != nil {
			out = "tunnel: " + out // the tunnel failed, not the device's answer
		}
		r.cells[key], r.outs[key] = "not observed", l59Scrub(out, l59Secrets(l)())
		return
	}
	defer resp.Body.Close()
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	reply := l59RESTRead(resp.Header.Get("Content-Type"), string(body), rerr)
	keep, _ := l59Filter(t, l)
	cell := l59RESTCell(resp.StatusCode, reply, string(body))
	r.outs[key] = l59RESTRecord(who, resp.StatusCode, reply, cell, time.Since(started), keep)
	r.cells[key] = cell
}

// l59Exchange is one JUNOScript session's readings: the greeting cell, the
// request-login cell, the get-configuration cell, and the device's replies.
type l59Exchange struct {
	hello, login, rpc              string
	greeting, loginReply, rpcReply string
	closed, timedOut               bool          // the channel's state when the RPC wait ended
	waited                         time.Duration // how long the RPC wait ran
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
	// loginEnd is where the RPC's bytes start: everything after the login
	// reply's own closing tag, whenever it arrived, so no byte falls between
	// the login read and the RPC.
	loginEnd := len(x.greeting)
	if sshLogin {
		io.WriteString(w, xnmClientHello)
		x.login = "hello"
	} else {
		io.WriteString(w, xnmClientHello+l59RequestLogin(user, secret)+"\n")
		got := out.wait(60*time.Second, "</rpc-reply>", "<xnm:error")
		loginEnd = l59LoginSplit(got, len(x.greeting))
		x.loginReply = strings.TrimPrefix(got[:loginEnd], x.greeting)
		x.login = l59LoginCell(x.loginReply)
		if x.login != "hello" {
			return x
		}
	}
	start := time.Now()
	io.WriteString(w, "<rpc>"+getConfigHost+"</rpc>\n")
	x.rpcReply, x.closed, x.timedOut = out.waitFrom(loginEnd, 60*time.Second, "<host-name>", "<xnm:error", "<rpc-error>", "</rpc-reply>")
	x.waited = time.Since(start)
	x.rpc = l59XnmRPCCell(x.rpcReply, x.closed, x.timedOut)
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
	FP     string    // "sha256:<hex>" of the xnm-ssl certificate, read back from the device
	Down   func()    // idempotent teardown; also registered with t.Cleanup
	Notes  *[]string // lines for the cell's note: files not confirmed removed, whether the REST listener was seen
	Tried  []string  // each tunnel target tried and break-glass's answer
}

// l59ServiceDelete is the config lines that remove a service.
var l59ServiceDelete = map[string][]string{
	"rest":           {"delete system services rest"},
	"xnm-clear-text": {"delete system services xnm-clear-text"},
	"xnm-ssl":        l59XnmSSLDel,
	"xnm-ssh":        {"delete system services xnm-ssh"},
	"ftp":            {"delete system services ftp"},
}

// l59XnmSSLSet and l59XnmSSLDel are the xnm-ssl cell's configuration lines.
var l59XnmSSLSet, l59XnmSSLDel = l59XnmSSLLines()

// l59RemoveXnmPEM deletes the certificate and key files from the device (rm -f:
// a device with none is fine). The loaded certificate is removed by the config
// delete in the service's teardown. A removal that could not be confirmed is
// returned as a note line.
func (l *lab) l59RemoveXnmPEM(t *testing.T) (notes []string) {
	t.Helper()
	if err := l.l59Shell(l59XnmSSLRemoveCmd()); err != nil {
		n := "the xnm-ssl certificate and key files were not confirmed removed: " + oneLine(err.Error())
		t.Log(n)
		notes = append(notes, n)
	}
	return notes
}

// l59DeviceCert makes the throwaway key and certificate on the device (see
// l59XnmSSLDeviceCmds) and returns the public certificate's pinned fingerprint.
// The key never leaves the device and no key byte crosses the session. A
// command that does not print "P49-RC=0" fails with the device's exact words,
// which a key never appears in: openssl prints its progress, not the key.
func (l *lab) l59DeviceCert() (string, error) {
	bg, err := l.junosCLI(breakglassUser, breakglassPassword)
	if err != nil {
		return "", errors.New("no break-glass CLI: " + oneLine(err.Error()))
	}
	defer bg.Close()
	if _, err := bg.sendExpect("start shell sh", junosPer, "$ ", "% "); err != nil {
		return "", errors.New("start shell: " + oneLine(err.Error()))
	}
	for _, cmd := range l59XnmSSLDeviceCmds() {
		out, err := bg.sendExpect(cmd, 120*time.Second, "$ ", "% ")
		if err == nil && !strings.Contains(out, l59XnmSSLRC+"0") {
			// The prompt can arrive before the status line: wait for it once more.
			out, err = bg.expectFrom(len(bg.transcript())-len(out), 30*time.Second, l59XnmSSLRC+"0")
		}
		if err != nil || !strings.Contains(out, l59XnmSSLRC+"0") {
			return "", fmt.Errorf("the device's shell did not run `%s` to success; it said: %s", cmd, oneLine(out))
		}
	}
	out, err := bg.sendExpect(l59XnmSSLReadCmd(), junosPer, "-----END CERTIFICATE-----")
	if err != nil {
		return "", errors.New("the certificate was not read back")
	}
	fp, ferr := l59PEMCertFingerprint(out)
	bg.sendExpect("exit", junosPer, junosOpPrompt)
	return fp, ferr
}

// l59ServiceUp commits the forwarding knob alone, then lines alone, finds the
// listener and the reachable break-glass tunnel target for the service name
// (rest, xnm-clear-text, xnm-ssl, xnm-ssh, ftp) and returns the setup. port is
// the listener's port; xnm-ssh passes 0 and takes the single new listener the
// commit adds. reach is the lo0 address a wildcard listener is dialled on (see
// l59ReachUp). Teardown is registered with t.Cleanup, so it runs on a Fatal;
// use Down for an early one. A syntax error from the service's own commit
// returns an error wrapping errL59Absent and the device's line.
func (l *lab) l59ServiceUp(t *testing.T, name string, lines []string, port int, reach string) (l59ServiceSetup, error) {
	t.Helper()
	s := l59ServiceSetup{Name: name, Down: func() {}, Notes: &[]string{}}
	var pemStaged, knobOn, svcOn bool
	var knob string
	var pemDone, cfgDone bool
	downPEM := func() {
		if pemStaged && !pemDone {
			pemDone = true
			*s.Notes = append(*s.Notes, l.l59RemoveXnmPEM(t)...)
		}
	}
	downCfg := func() {
		if cfgDone || (!knobOn && !svcOn) {
			return
		}
		cfgDone = true
		defer downPEM() // the file removal runs even if the commit below is a Fatal
		var del []string
		if svcOn {
			del = append(del, l59ServiceDelete[name]...)
		}
		if knobOn {
			del = append(del, l59DeleteOf([]string{"set " + knob})...)
		}
		l.junosConfigureAdmin(t, del)
	}
	down := func() { downCfg(); downPEM() }
	s.Down = down
	t.Cleanup(down)

	if name == "xnm-ssl" {
		// The key is made per run ON the device and never leaves it; only the public
		// certificate is read back. down removes the config, then both files. If
		// the device cannot make it (no openssl on the shell path), only this
		// service is `not measured`, with the device's own words; the other
		// services still run. There is no host-side fallback.
		pemStaged = true // set first: a half-written file is removed too
		fp, err := l.l59DeviceCert()
		if err != nil {
			down()
			return s, fmt.Errorf("not measured: xnm-ssl: %v", hideKeys(err.Error()))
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
	if name == "rest" && port != 0 {
		// The REST daemon starts after the commit returns: wait for its listener
		// before the read below, or the read can miss it.
		seen := l59WaitListener(listeners, port, 30*time.Second, 2*time.Second)
		*s.Notes = append(*s.Notes, fmt.Sprintf("rest: a listener on port %d was seen within 30s of the commit: %v", port, seen))
	}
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
	tg, tried := l.l59Reach(t, port, reach, func(target string) error {
		perr := l.l59Probe(name, target, s.FP)
		if perr != nil {
			s.Tried = append(s.Tried, target+": "+oneLine(perr.Error()))
		} else {
			s.Tried = append(s.Tried, target+": answered")
		}
		return perr
	})
	if tg == "" {
		// sshd's own words say why no target opened (the errno of its connect).
		*s.Notes = append(*s.Notes, l.l59SSHDLog(t))
		down()
		return s, fmt.Errorf("not measured: no tunnel target ran %s for break-glass (tried %v; listeners %v)",
			name, tried, after)
	}
	s.Target = tg
	return s, nil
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
	if name == "ftp" {
		return l59FTPProbe(tunnel, target)
	}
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
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		reply := l59RESTRead(resp.Header.Get("Content-Type"), string(body), rerr)
		if cell := l59RESTCell(resp.StatusCode, reply, string(body)); !l59ProbeReached(cell) {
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

// The two classes of the RPC cells: both carry set 1.2.0's measured bits over
// the bitless p49-remote; W adds the measured deny of `show configuration`,
// `junoscript` and `op`, and C is the same bits with no deny.
const (
	l59Bits  = "user-permissions=clear network trace view view-configuration"
	l59WDeny = `deny-commands=^( *show +configuration( .*)? *(\|.*)?| *(junoscript|op)( .*)? *(\|.*)?)$`
)

var l59Variants = []junosVariant{
	{"W", `["` + l59Bits + `", "` + jsonEscape(l59WDeny) + `"]`,
		"clear network trace view view-configuration; deny show configuration, junoscript and op (set 1.2.0's reply)"},
	{"C", `["` + l59Bits + `"]`, "the same bits; no deny (the control)"},
}

// l59RPCServices are the services of TestL59RPCServices, in run order.
var l59RPCServices = []string{"rest", "xnm-clear-text", "xnm-ssl", "xnm-ssh", "outbound-ssh"}

// l59RPCKeys are a service's cell keys in order: the greeting or connection
// cell, the login cell where there is one, then the RPC cell (last).
func l59RPCKeys(svc string) []string {
	switch svc {
	case "rest":
		return []string{"rest: get-configuration"}
	case "xnm-clear-text", "xnm-ssl":
		return []string{svc, svc + ": login", svc + ": get-configuration"}
	}
	return []string{svc, svc + ": get-configuration"}
}

// l59LogWords are the words whose p49-auth.log lines a service's cells keep;
// one call each, since the match must be a plain word.
func l59LogWords(svc string) []string {
	words := []string{"mgd", "jsd"}
	switch svc {
	case "cli", "cli-save":
		return []string{"mgd", "cli", "netconf"}
	case "rest":
		words = append(words, "rest")
	case "xnm-clear-text", "xnm-ssl":
		words = append(words, "xnm")
	case "xnm-ssh":
		words = append(words, "xnm", "sshd")
	case "outbound-ssh":
		words = append(words, "outbound", "sshd")
	case "files":
		words = append(words, "sshd", "sftp", "ftpd", "scp")
	}
	return words
}

// l59SvcResult is one service's run: how it came up, each class's cells, and
// the evidence kept beside them.
type l59SvcResult struct {
	name, commit, target, absent, notMeasured string
	notes, tried, listeners                   []string
	runs                                      map[string]l26cRun
	debug                                     map[string]string // class -> kept debug and service log
	bg                                        bool
	w, c, wOut, cOut, verdict                 string
	daemon                                    string // why the REST daemon was not shown continuous across W; "" when it was
}

// effective is the cell that answers for a class: the RPC's where the session
// got that far, else the greeting's. A closed-session refusal (rest,
// xnm-clear-text, xnm-ssl, xnm-ssh) counts only where l59ClosedGrade finds all
// three conditions; the output then says which one failed.
func (res *l59SvcResult) effective(class string, alive bool) (cell, out string) {
	keys := l59RPCKeys(res.name)
	r := res.runs[class]
	for _, k := range []string{keys[len(keys)-1], keys[0]} {
		c, ok := r.cells[k]
		if !ok {
			continue
		}
		if c == xnmClosed {
			// A closed session is a deny only with the device alive after W, C's
			// result on this service and the class's own login.
			cc, why := l59ClosedGrade(class, l59ClosedFacts{Alive: alive, CRPC: res.runs["C"].cells[keys[len(keys)-1]],
				Login: l59LoginOf(res.name, r.cells), Tunnel: r.cells[k+" [tunnel]"], Daemon: res.daemon})
			if why != "" {
				return cc, why + "\n" + r.outs[k]
			}
			return cc, r.outs[k]
		}
		if k == keys[0] && len(keys) == 3 && c == "refused" {
			// The session stopped at the greeting. Where the service has a login, a
			// refusal before the login completes was never W's token's refusal.
			if login := l59LoginOf(res.name, r.cells); login != "hello" {
				return "not observed", "not measured: " + class + "'s session was refused at the greeting and " + class + "'s login read " + login + "\n" + r.outs[k]
			}
		}
		return c, r.outs[k]
	}
	return "not observed", ""
}

func (l *lab) l59ServiceLogs(t *testing.T, svc string) string {
	t.Helper()
	var b strings.Builder
	list := l59Secrets(l)() // once per call, not once per word
	secrets := func() []string { return list }
	for _, w := range l59LogWords(svc) {
		fmt.Fprintf(&b, "--- match %s:\n%s\n", w, l.l59ServiceLog(t, w, secrets))
	}
	return b.String()
}

// l59Cycle commits the class's reply to port49d and runs body (the cell, one
// token) inside the device debug, with the service's log read in the same
// window.
func (l *lab) l59Cycle(t *testing.T, res *l59SvcResult, v junosVariant, body func(r l26cRun)) {
	t.Helper()
	cfg, err := l.derivedConfigCmd("junos-"+l16Slug("l59 "+res.name+" "+v.name), v.attrs, "", "")
	if err == nil {
		err = l.restart(cfg)
	}
	if err != nil {
		t.Fatalf("%s %s: port49d with %s: %v", res.name, v.name, v.attrs, err)
	}
	var logs, tags string
	kept, derr := l.l59DeviceDebug(t, res.name+" "+v.name, l59Secrets(l), func() {
		body(res.runs[v.name])
		logs = l.l59ServiceLogs(t, res.name)
		tags = l.l59ServiceTags(t, res.name, res.runs[v.name].login())
	})
	text := kept + "\n" + logs + "\n" + tags
	if derr != nil {
		if errors.Is(derr, errDeviceDebugLeak) {
			t.Errorf("%s %s: %v", res.name, v.name, derr)
		}
		text += "\ndevice debug: " + oneLine(derr.Error())
	}
	res.debug[v.name] = text
}

// l59RunRPCService brings one service up, reads it as C then W, takes it down
// and grades it. A service that cannot be set up is `absent` (the release has
// no such service) or `not measured`, and the run goes on to the next service.
func (l *lab) l59RunRPCService(t *testing.T, svc, reach string, reachErr error, listeners func() []l59Listener) *l59SvcResult {
	t.Helper()
	res := &l59SvcResult{name: svc, debug: map[string]string{},
		runs: map[string]l26cRun{"W": newL26cRun(), "C": newL26cRun()}}
	order := []junosVariant{l59Variants[1], l59Variants[0]} // C first, then W
	alive := false
	grade := func() {
		res.w, res.wOut = res.effective("W", alive)
		res.c, res.cOut = res.effective("C", alive)
		res.verdict = l59ServiceVerdict("rpc", res.bg, res.w, res.c, res.wOut, res.cOut, "")
		raw := "not observed" // W's raw cell: the RPC's where the session got that far, else the greeting's
		keys := l59RPCKeys(svc)
		for _, k := range []string{keys[len(keys)-1], keys[0]} {
			if c, ok := res.runs["W"].cells[k]; ok {
				raw = c
				break
			}
		}
		if why := l59StopReason("rpc", svc, raw); why != "" {
			t.Errorf("STOP: %s", why)
		}
	}
	fail := func(err error) {
		if errors.Is(err, errL59Absent) {
			res.absent = strings.TrimPrefix(err.Error(), errL59Absent.Error()+": ")
			res.verdict = l59ServiceVerdict("rpc", false, "absent", "absent", "", "", res.absent)
			return
		}
		res.notMeasured = err.Error()
		res.verdict = "not measured"
	}

	if svc == "outbound-ssh" {
		s, err := l.l59OutboundUp(t)
		if s != nil {
			defer s.Down()
		}
		if err != nil {
			if s != nil {
				s.Down() // idempotent; its trace-removal notes land in s.Notes
				res.notes = append(res.notes, s.Notes...)
			}
			fail(err)
			return res
		}
		res.commit = s.Commit
		res.target = fmt.Sprintf("the device connects to 172.100.100.1:%d (stanza variant %d)", s.Port, s.Variant)
		if s.Variant == 0 {
			ev := l.l59OutboundEvidence(t, s.Port, l59Secrets(l))
			for _, v := range order {
				res.runs[v.name].cells[svc] = "not observed"
				res.runs[v.name].outs[svc] = "no connection from the device in either variant\n" + ev
			}
			s.Down()
			res.notes = append(res.notes, s.Notes...)
			grade() // bg is false: not measured
			return res
		}
		connected := map[string]bool{}
		for _, v := range order {
			l.l59Cycle(t, res, v, func(r l26cRun) { connected[v.name] = l.l59Outbound(t, s.Ln, r, 150*time.Second) })
		}
		res.bg = connected["C"] && connected["W"]
		s.Down()
		res.notes = append(res.notes, s.Notes...)
		grade()
		return res
	}

	if reachErr != nil { // every tunnelled service needs the lab reach address
		fail(reachErr)
		return res
	}
	var s l59ServiceSetup
	var err error
	switch svc {
	case "rest":
		for i, lines := range l59RestVariants() {
			s, err = l.l59ServiceUp(t, svc, lines, 3000, reach)
			for _, tr := range s.Tried {
				res.tried = append(res.tried, fmt.Sprintf("variant %d: %s", i+1, tr))
			}
			outcome := "up"
			if err != nil {
				outcome = oneLine(err.Error())
			}
			res.notes = append(res.notes, fmt.Sprintf("rest variant %d (%s): %s", i+1, strings.Join(lines, "; "), outcome))
			if err == nil || errors.Is(err, errL59Absent) {
				break
			}
		}
	case "xnm-clear-text":
		s, err = l.l59ServiceUp(t, svc, []string{"set system services xnm-clear-text"}, 3221, reach)
	case "xnm-ssl":
		s, err = l.l59ServiceUp(t, svc, l59XnmSSLSet, 3220, reach)
	case "xnm-ssh":
		s, err = l.l59ServiceUp(t, svc, []string{"set system services xnm-ssh"}, 0, reach)
	}
	if svc != "rest" { // rest collected each variant's targets in its loop
		res.tried = s.Tried
	}
	if err != nil {
		res.notes = append(res.notes, *s.Notes...)
		fail(err)
		return res
	}
	res.commit, res.target, res.bg = s.Commit, s.Target, true // up means break-glass's own RPC was answered
	for _, ln := range listeners() {
		res.listeners = append(res.listeners, fmt.Sprintf("%s:%d", ln.Addr, ln.Port))
	}
	started := time.Now()
	bootBefore := l.entryUptime(t) // every tunnelled service: a closed session is a deny only on a device that stayed up
	rpcKey := l59RPCKeys(svc)[len(l59RPCKeys(svc))-1]
	// The REST processes are read before C, between C and W, after W and after the
	// post-W break-glass probe; only the pair around W's request grades W.
	var reads l59RESTReads
	var evidence []string // the device's own lifecycle log and core files around each request; evidence only, never the grade
	if svc == "rest" {
		reads.BeforeC = l.l59RESTPIDs(t)
		evidence = append(evidence, "before C: "+l.l59RESTEvidence(t))
	}
	for _, v := range order {
		if svc == "rest" && v.name == "W" {
			reads.BetweenCW = l.l59RESTPIDs(t)
			evidence = append(evidence, "after C's request: "+l.l59RESTEvidence(t))
		}
		l.l59Cycle(t, res, v, func(r l26cRun) {
			switch svc {
			case "rest":
				l.l59REST(t, r, v.name, s.Target)
			case "xnm-ssh":
				l.entryXnm(t, r, s.Target, rpcKey, getConfigHost)
			default:
				l.l59JunoscriptCell(t, r, v.name, svc, s.Target, s.FP)
			}
		})
	}
	if svc == "rest" {
		reads.AfterW = l.l59RESTPIDs(t) // before the probe: the probe's own request is not W's
		evidence = append(evidence, "after W's request: "+l.l59RESTEvidence(t))
	}
	// C ran first, so its result says nothing about W's window: the service
	// must answer break-glass again after W, and the boot time must be unchanged.
	perr := l.l59Probe(svc, s.Target, s.FP)
	up, why := xnmAlive(bootBefore, l.entryUptime(t), res.runs["C"].cells[rpcKey], time.Since(started))
	probe := "answered"
	if perr != nil {
		probe = oneLine(perr.Error())
	}
	alive = perr == nil && up
	res.notes = append(res.notes, fmt.Sprintf("%s after W: break-glass probe %s; boot check: %v (%s); alive %v",
		svc, probe, up, why, alive))
	if svc == "rest" {
		reads.AfterProbe = l.l59RESTPIDs(t)
		var cn []string
		res.daemon, cn = l59RESTContinuity(l59RESTProcNames, reads)
		state := "same process"
		if res.daemon != "" {
			state = res.daemon
		}
		res.notes = append(res.notes, fmt.Sprintf("rest daemon (%s) before C %v, between C and W %v, after W %v, after the break-glass probe %v; W's grade: %s",
			strings.Join(l59RESTProcNames, ", "), reads.BeforeC, reads.BetweenCW, reads.AfterW, reads.AfterProbe, state))
		res.notes = append(res.notes, cn...)
		for _, e := range evidence {
			res.notes = append(res.notes, "rest daemon evidence "+e)
		}
	}
	s.Down()
	res.notes = append(res.notes, *s.Notes...)
	grade()
	return res
}

func TestL59RPCServices(t *testing.T) {
	eachPlatform(t, func(t *testing.T, l *lab) {
		if l.p.name != "juniper_vjunos-router" && l.p.name != "juniper_vsrx" {
			t.Skip("Junos only")
		}
		l.guardClosed(t, "L59")
		stop := l.capture(t, "L59")
		defer stop()
		reference := l68Reference(t)
		refCommit := l.junosConfigureAdmin(t, reference)
		defer l.junosConfigureAdmin(t, projectionRestore(reference))
		defer l.l68RestoreDaemon(t)
		fxp0, listeners := l.l59Mgmt(t)

		// The lab reach address on lo0.0, once for the whole test; removed after the
		// last service (and by t.Cleanup on any other path) and read back.
		reach, reachErr := l.l59ReachUp(t)
		var results []*l59SvcResult
		for _, svc := range l59RPCServices {
			results = append(results, l.l59RunRPCService(t, svc, reach.Addr, reachErr, listeners))
		}
		reach.Down()

		runs := map[string]l26cRun{"W": newL26cRun(), "C": newL26cRun()}
		readings := map[string]string{}
		verdicts := map[string]string{}
		var probes []string
		for _, res := range results {
			verdicts[res.name] = res.verdict
			keys := l59RPCKeys(res.name)
			probes = append(probes, keys...)
			readings["W "+keys[len(keys)-1]] = res.verdict
			for class, r := range res.runs {
				for k, c := range r.cells {
					runs[class].cells[k] = c
				}
				for k, o := range r.outs {
					runs[class].outs[k] = o
				}
			}
		}

		var b strings.Builder
		fmt.Fprintf(&b, "The reference configuration was committed: %s. The management address is `%s`.\n\n",
			commitWord(refCommit), fxp0)
		fmt.Fprintf(&b, "%s\n\n", reach.Note(reachErr))
		for _, res := range results {
			fmt.Fprintf(&b, "### Service `%s`\n\n", res.name)
			switch {
			case res.absent != "":
				fmt.Fprintf(&b, "- absent: the device's line: `%s`\n", oneLine(res.absent))
			case res.notMeasured != "":
				fmt.Fprintf(&b, "- not measured: %s\n", oneLine(res.notMeasured))
			default:
				fmt.Fprintf(&b, "- commit: %s\n- target: `%s`\n", commitWord(res.commit), res.target)
			}
			if len(res.tried) > 0 {
				fmt.Fprintf(&b, "- targets tried:\n")
				for _, tr := range res.tried {
					fmt.Fprintf(&b, "  - `%s`\n", tr)
				}
			}
			if len(res.listeners) > 0 {
				fmt.Fprintf(&b, "- listeners: %s\n", strings.Join(res.listeners, ", "))
			}
			for _, n := range res.notes {
				fmt.Fprintf(&b, "- note: %s\n", oneLine(n))
			}
			b.WriteString("\n")
		}
		entryTables(&b, runs, readings, l59Variants, probes)
		b.WriteString("\n### Verdicts\n\n| service | W | C | break-glass reached the service | verdict |\n|---|---|---|---|---|\n")
		for _, res := range results {
			fmt.Fprintf(&b, "| %s | %s | %s | %v | %s |\n", res.name, jsdOrDash(res.w), jsdOrDash(res.c), res.bg, res.verdict)
		}
		b.WriteString("\n### Device debug and service logs\n")
		for _, res := range results {
			for _, v := range []string{"C", "W"} {
				if d, ok := res.debug[v]; ok {
					fmt.Fprintf(&b, "\n#### %s %s\n\n```\n%s\n```\n", res.name, v, d)
				}
			}
		}
		if closes, open := l59Closable(verdicts); closes {
			b.WriteString("\nClosable: yes\n")
		} else {
			fmt.Fprintf(&b, "\nClosable: no (%s)\n", strings.Join(open, ", "))
		}
		if err := l59FinalLeak(l, b.String()); err != nil {
			t.Fatalf("L59: the note is withheld: %v", err)
		}
		l.entryResult(t, "L59", "Whether a Junos per-user deny of `show configuration`, `junoscript` and `op`, sent by "+
			"TACACS+ over the reference configuration, also stops the same `get-configuration` request over REST, "+
			"the XML API services (`xnm-clear-text`, `xnm-ssl`, `xnm-ssh`) and device-initiated outbound-ssh "+
			"NETCONF, against a control with the same bits and no deny (spec §15 L59; plan L59 Task 5).", b.String())
	})
}
