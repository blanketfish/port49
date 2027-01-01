package broker

import (
	"bufio"
	"crypto"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// The API's bounds: 10 s for the TLS handshake and for the first header,
// 1024 connections in all, 16 per address that are not yet bound to a
// principal.
func TestTheAPIsBounds(t *testing.T) {
	if DefaultListenerLimits.HandshakeTimeout != 10*time.Second {
		t.Errorf("handshake timeout %v, want 10s: a sign-in key can wait for a touch", DefaultListenerLimits.HandshakeTimeout)
	}
	if DefaultListenerLimits.MaxPendingPerSource != 16 {
		t.Errorf("pending per address %d, want 16", DefaultListenerLimits.MaxPendingPerSource)
	}
	if MaxConns != 1024 {
		t.Errorf("connections in all %d, want 1024", MaxConns)
	}
	f := newFixture(t, 8)
	srv, err := f.b.Server("127.0.0.1:0", f.alice, f.ca.Pool())
	if err != nil {
		t.Fatal(err)
	}
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Errorf("first header %v, want 10s", srv.ReadHeaderTimeout)
	}
}

// Many people behind one address (a NAT, a jump host) are not held to 16:
// the limit counts connections that are not bound to a principal, and an
// agent's connection is bound once its handshake is done. Here the limit is
// 2 and one address holds ten bound connections. The limit does bind what it
// is for: two silent connections fill the address's share, and the next
// connection from it is reset until one of them goes.
func TestManyAgentsBehindOneAddressAreNotHeldToThePendingLimit(t *testing.T) {
	f := newFixture(t, 8)
	lim := DefaultListenerLimits
	lim.MaxPendingPerSource = 2
	lim.MaxPerPrincipal = 16
	addr, _ := serveThrough(t, f, lim, nil)
	for i := 0; i < 10; i++ {
		held(t, f, addr, f.alice) // an agent's session: bound, kept open
	}
	if got := f.gauge("held"); got != 10 {
		t.Fatalf("held %v, want 10 from one address", got)
	}
	if got := f.gauge("pending"); got != 0 {
		t.Fatalf("pending %v with every connection bound", got)
	}
	var silent []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		silent = append(silent, c)
	}
	eventually(t, "two silent connections pending", func() bool { return f.gauge("pending") == 2 })
	refusedAtAdmit(t, &net.Dialer{}, addr)
	silent[0].Close()
	eventually(t, "one pending", func() bool { return f.gauge("pending") == 1 })
	held(t, f, addr, f.alice)
}

// Seventeen addresses each holding sixteen silent connections (272, more than
// the old 256 in all) leave room: a person from another address is served at
// once, and the broker's own count shows every silent connection waiting on
// its handshake, none bound.
func TestSeventeenSilentAddressesDoNotKeepAPersonOut(t *testing.T) {
	f := newFixture(t, 8)
	addr, _ := serveThrough(t, f, DefaultListenerLimits, nil)
	for a := 0; a < 17; a++ {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, byte(10+a), 1)}, Timeout: 5 * time.Second}
		for i := 0; i < 16; i++ {
			c, err := d.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
		}
	}
	eventually(t, "272 silent connections pending", func() bool { return f.gauge("pending") == 272 })
	person := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 99, 1)}, Timeout: 3 * time.Second}
	c, err := tls.DialWithDialer(person, "tcp", addr, &tls.Config{Certificates: []tls.Certificate{f.alice},
		RootCAs: f.ca.Pool(), MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("a person was kept out by silent connections from 17 other addresses: %v", err)
	}
	defer c.Close()
	ask(t, c, bufio.NewReader(c))
}

// slowSigner is a sign-in key that signs once the person has touched it.
type slowSigner struct {
	crypto.Signer
	after time.Duration
}

func (s slowSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	time.Sleep(s.after)
	return s.Signer.Sign(r, d, o)
}

// A sign-in key that needs a touch signs the handshake after 7 s; the
// handshake waits for it, as the key itself waits 15 s.
func TestAHandshakeThatWaitsSevenSecondsForATouchIsServed(t *testing.T) {
	f := newFixture(t, 8)
	var said lockedBuffer
	addr, _ := serveThrough(t, f, DefaultListenerLimits, logTo(&said))
	cert := f.alice
	cert.PrivateKey = slowSigner{cert.PrivateKey.(crypto.Signer), 7 * time.Second}
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.ca.Pool(), MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }}}}
	resp, err := cl.Get("https://" + addr + "/v1/config")
	if err != nil {
		t.Fatalf("a touch after 7 s: %v; the broker said %q", err, said.String())
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

// A link that stalls right after the handshake delays the first request: one
// that comes 7 s later is answered.
func TestAFirstRequestSevenSecondsAfterTheHandshakeIsAnswered(t *testing.T) {
	f := newFixture(t, 8)
	addr, _ := serveThrough(t, f, DefaultListenerLimits, nil)
	c, err := tls.Dial("tcp", addr, &tls.Config{Certificates: []tls.Certificate{f.alice}, RootCAs: f.ca.Pool(), MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(7 * time.Second)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("GET /v1/config HTTP/1.1\r\nHost: b\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("the first request 7 s after the handshake: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
