package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/daemon/authen"
	"github.com/blanketfish/port49/internal/daemon/limits"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/internal/token"
)

// A shutdown never hangs behind a reply write to a peer that stopped reading:
// its send buffer is full, the write holds the connection's write lock, and
// closeTLSAtShutdown breaks it with a write deadline after shutdownWriteBound
// (the 3am case: a dead device must not hold port49d's stop).
func TestShutdownIsNotHeldByAWriteToAPeerThatStoppedReading(t *testing.T) {
	was := shutdownWriteBound
	shutdownWriteBound = 300 * time.Millisecond
	t.Cleanup(func() { shutdownWriteBound = was })
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "write-test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "write-test"}}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peerDone := make(chan struct{})
	t.Cleanup(func() { close(peerDone) })
	go func() { // the peer: handshakes, then never reads
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return
		}
		defer c.Close()
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
		if tc.Handshake() != nil {
			return
		}
		<-peerDone
	}()
	raw, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tc := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	s := &conn{d: Deps{IdleTimeout: time.Hour}, raw: raw, c: tc, tls: &tlsSession{}, lanes: newLanes()}
	writing := make(chan struct{})
	written := make(chan bool, 1)
	go func() { // the real reply write: it holds wmu while it blocks on the full buffer
		close(writing)
		written <- s.write(wire.Header{MajorVersion: 0xc, Type: wire.TypeAuthen}, make([]byte, 64<<20), nil)
	}()
	<-writing
	// conn.write holds the lock for as long as its Write blocks: seen held
	// within 5s (the goroutine may not have started its Write yet).
	for until := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if !s.wmu.TryLock() {
			break
		}
		s.wmu.Unlock()
		if time.Now().After(until) {
			t.Fatal("conn.write does not hold the write lock during a blocked Write")
		}
	}
	time.Sleep(100 * time.Millisecond) // and the Write has filled the buffer and blocked
	began := time.Now()
	closed := make(chan struct{})
	go func() { s.closeTLSAtShutdown(tc); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the shutdown is held behind a write to a peer that stopped reading")
	}
	if d := time.Since(began); d > 2*time.Second {
		t.Fatalf("the shutdown took %v with a 300ms write bound", d)
	}
	if ok := <-written; ok {
		t.Fatal("the blocked write finished without error")
	}
}

// Decision 59 rulings 3 and 4: shutdown cancels a failure delay, so the FAIL
// is owed at once, and a close that is not a drop waits for owed replies. The
// shutdown close (closeTLSAtShutdown) used to take the write lock as soon as
// the context ended, ahead of the lane woken from its delay, and the client
// saw close_notify with no FAIL (issue #100). The FAIL must come first.
func TestShutdownWritesAnOwedFailBeforeCloseNotify(t *testing.T) {
	log := &syncBuffer{}
	f := newTLSFixture(t, log, func(d *Deps, _ *tlsFixture) {
		lim := limits.New(limits.Config{PerNASConnections: 2, IdleTimeout: time.Minute,
			MalformedBackoffBase: time.Second, MalformedBackoffMax: time.Second, MalformedWindow: time.Minute,
			AuthFailureDelayBase: 30 * time.Second, AuthFailureDelayMax: 30 * time.Second,
			AuthFailureWindow: time.Minute}, time.Now)
		d.Limits = lim
		d.Authen = authen.New(memory.New(time.Now), d.Log, lim, d.Metrics, time.Now, func() string { return "ctx1" },
			15*time.Minute, 2*time.Hour, time.Hour, time.Hour, token.NewTagWindow(token.TagKey([]byte("server_test"))))
	})
	cert := f.deviceCert(t, nil, testpki.Leaf{})
	c, err := f.dialTLS(t, &cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.sid, c.seq = 1, 1
	if err := c.send(wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
		Service: wire.AuthenServiceLogin, User: []byte("mallory"), Data: []byte("p49_wrong")}.Encode(),
		wire.FlagUnencrypted|wire.FlagSingleConnect); err != nil {
		t.Fatal(err)
	}
	inDelay(t, f.ts, 1)
	f.ts.cancel()

	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	h, body, err := c.recv()
	if err != nil {
		t.Fatalf("the connection ended with %v before the owed FAIL was written", err)
	}
	r, derr := wire.DecodeAuthenReply(body)
	if derr != nil || h.SessionID != 1 || r.Status != wire.AuthenStatusFail {
		t.Fatalf("first record: session %d, status %d, err %v: want session 1's FAIL", h.SessionID, r.Status, derr)
	}
	if _, _, err := c.recv(); err == nil {
		t.Fatal("a second reply arrived: want the close after the FAIL")
	}
	f.ts.shutdown()
}

// The plain TCP twin of the test above: ruling 4 does not depend on the
// transport. A refused login sits in its failure delay on a single-connect
// connection, the server shuts down, and the FAIL arrives before the close.
func TestShutdownWritesAnOwedFailBeforeClosingPlainTCP(t *testing.T) {
	log := &syncBuffer{}
	ts := newLaneServerWith(t, log, memory.New(time.Now), nil, 30*time.Second, time.Millisecond, nil)
	c := dial(t, ts.addr, []byte("k2"))
	papStart(t, c, 1, "mallory", "p49_wrong")
	inDelay(t, ts, 1)
	ts.cancel()

	h, body := recvWithin(t, c, 5*time.Second)
	r, err := wire.DecodeAuthenReply(body)
	if err != nil || h.SessionID != 1 || r.Status != wire.AuthenStatusFail {
		t.Fatalf("first record: session %d, status %d, err %v: want session 1's FAIL", h.SessionID, r.Status, err)
	}
	ts.shutdown()
}

// Ruling 4 is not limited to single-connect: an inline connection (the START
// carries no single-connect flag) owes its FAIL at shutdown as well.
func TestShutdownWritesAnOwedFailOnAnInlinePlainConnection(t *testing.T) {
	log := &syncBuffer{}
	ts := newLaneServerWith(t, log, memory.New(time.Now), nil, 30*time.Second, time.Millisecond, nil)
	c := dial(t, ts.addr, []byte("k2"))
	c.sid, c.seq = 1, 1
	c.send(t, wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
		Service: wire.AuthenServiceLogin, User: []byte("mallory"), Port: []byte("vty1"),
		Data: []byte("p49_wrong")}.Encode(), 0)
	inDelay(t, ts, 1)
	ts.cancel()

	h, body := recvWithin(t, c, 5*time.Second)
	r, err := wire.DecodeAuthenReply(body)
	if err != nil || h.SessionID != 1 || r.Status != wire.AuthenStatusFail {
		t.Fatalf("first record: session %d, status %d, err %v: want session 1's FAIL", h.SessionID, r.Status, err)
	}
	ts.shutdown()
}

// The same over TLS: an inline connection's FAIL precedes close_notify.
func TestShutdownWritesAnOwedFailOnAnInlineTLSConnection(t *testing.T) {
	log := &syncBuffer{}
	f := newTLSFixture(t, log, func(d *Deps, _ *tlsFixture) {
		lim := limits.New(limits.Config{PerNASConnections: 2, IdleTimeout: time.Minute,
			MalformedBackoffBase: time.Second, MalformedBackoffMax: time.Second, MalformedWindow: time.Minute,
			AuthFailureDelayBase: 30 * time.Second, AuthFailureDelayMax: 30 * time.Second,
			AuthFailureWindow: time.Minute}, time.Now)
		d.Limits = lim
		d.Authen = authen.New(memory.New(time.Now), d.Log, lim, d.Metrics, time.Now, func() string { return "ctx1" },
			15*time.Minute, 2*time.Hour, time.Hour, time.Hour, token.NewTagWindow(token.TagKey([]byte("server_test"))))
	})
	cert := f.deviceCert(t, nil, testpki.Leaf{})
	c, err := f.dialTLS(t, &cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.sid, c.seq = 1, 1
	if err := c.send(wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
		Service: wire.AuthenServiceLogin, User: []byte("mallory"), Data: []byte("p49_wrong")}.Encode(),
		wire.FlagUnencrypted); err != nil {
		t.Fatal(err)
	}
	inDelay(t, f.ts, 1)
	f.ts.cancel()

	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	h, body, err := c.recv()
	if err != nil {
		t.Fatalf("the connection ended with %v before the owed FAIL was written", err)
	}
	r, derr := wire.DecodeAuthenReply(body)
	if derr != nil || h.SessionID != 1 || r.Status != wire.AuthenStatusFail {
		t.Fatalf("first record: session %d, status %d, err %v: want session 1's FAIL", h.SessionID, r.Status, derr)
	}
	f.ts.shutdown()
}

// A lane's abort (a protocol error, a failed write, a panic) always ends in a
// drop, but the drop lands after the lane's slot is freed: abort closes stop
// first, then the slot frees, and only then does the read loop's drop set
// dropped. A shutdown close waking in that gap must not send close_notify.
// The order is made deterministic here by doing the lane's steps by hand: the
// slot is held, the close starts waiting, then stop closes and the slot frees,
// with dropped never set.
func TestShutdownCloseAfterALaneAbortSendsNoCloseNotify(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "abort-test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "abort-test"}}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	readErr := make(chan error, 1)
	go func() { // the peer: handshakes, then reads until the connection ends
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			readErr <- err
			return
		}
		defer c.Close()
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
		if err := tc.Handshake(); err != nil {
			readErr <- err
			return
		}
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = tc.Read(make([]byte, 1))
		readErr <- err
	}()
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	raw := &writtenConn{Conn: accepted}
	tc := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	afterHandshake := raw.n.Load()
	s := &conn{d: Deps{IdleTimeout: time.Hour}, raw: raw, c: tc, tls: &tlsSession{}, lanes: newLanes()}
	s.lanes.slots <- struct{}{} // a lane owes a reply
	closed := make(chan struct{})
	go func() { s.closeTLSAtShutdown(tc); close(closed) }()
	time.Sleep(50 * time.Millisecond) // the close is waiting on the slot
	s.abort(abortion{})               // the lane aborts: stop closes first
	<-s.lanes.slots                   // then its slot frees; dropped is not yet set
	<-closed
	<-readErr
	// A client cannot tell a bare close from close_notify by its read error
	// (both are io.EOF at a record boundary), so count the server's bytes.
	if n := raw.n.Load() - afterHandshake; n != 0 {
		t.Fatalf("%d bytes were written after the abort: want none (close_notify is an alert record)", n)
	}
}

// writtenConn counts the bytes written through it.
type writtenConn struct {
	net.Conn
	n atomic.Int64
}

func (c *writtenConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.n.Add(int64(n))
	return n, err
}
