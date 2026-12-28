package port49d

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/keyfile"
	"github.com/blanketfish/port49/internal/testpki"
)

// clientRig is a TLS server that records the serial of the client certificate of each handshake, and a store client whose
// certificate and key are files the test replaces. Every key is made by the test.
type clientRig struct {
	t      *testing.T
	ca     *testpki.CA
	id     config.EtcdIdentity
	tc     *tls.Config
	lf     *liveFiles
	m      *metrics.Metrics
	out    *bytes.Buffer
	addr   string
	srvTLS *tls.Config
	ln     net.Listener
	mu     sync.Mutex
	serial []string
}

func (r *clientRig) listen(at string) {
	ln, err := tls.Listen("tcp", at, r.srvTLS)
	if err != nil {
		r.t.Fatal(err)
	}
	r.ln, r.addr = ln, ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := c.(*tls.Conn)
				if tc.Handshake() == nil && len(tc.ConnectionState().PeerCertificates) > 0 {
					r.mu.Lock()
					r.serial = append(r.serial, tc.ConnectionState().PeerCertificates[0].SerialNumber.String())
					r.mu.Unlock()
				}
			}()
		}
	}()
}

func (r *clientRig) stopServer()  { r.ln.Close() }
func (r *clientRig) startServer() { r.listen(r.addr) }

func newClientRig(t *testing.T, ref storeRef) *clientRig {
	t.Helper()
	now := time.Now()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca, err := testpki.NewCA("etcd CA", now.Add(-time.Hour), now.Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r := &clientRig{t: t, ca: ca, out: &bytes.Buffer{}, m: metrics.New(prometheus.NewRegistry())}
	r.id = config.EtcdIdentity{CertFile: filepath.Join(dir, "port49d.pem"), KeyFile: filepath.Join(dir, "port49d-key.pem")}
	r.put("port49-daemon", 10)
	pair, err := keyfile.LoadX509KeyPair(r.id.CertFile, r.id.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	r.tc = &tls.Config{RootCAs: ca.Pool(), Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	r.lf = newLiveFiles(r.m)

	srvCert, err := ca.Issue(testpki.Leaf{CommonName: "etcd", IPs: testpki.Loopback(), NoExtKeyUsage: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	r.srvTLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.Pool(),
		MinVersion: tls.VersionTLS12}
	r.listen("127.0.0.1:0")
	t.Cleanup(r.stopServer)
	if ref.cfg.Etcd == nil {
		ref.cfg.Etcd = &config.EtcdConfig{}
	}
	ref.cfg.Etcd.Endpoints, ref.cfg.Etcd.CallTimeout = []string{"https://" + r.addr}, 500*time.Millisecond
	liveStoreClient(r.lf, r.tc, r.id, ref, "daemon", r.m, r.out, "port49d", nil)
	return r
}

// put writes a certificate for cn, valid days from now, and its key.
func (r *clientRig) put(cn string, days int) (serial string) {
	r.t.Helper()
	c, err := r.ca.Issue(testpki.Leaf{CommonName: cn, Client: true, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Duration(days) * 24 * time.Hour)})
	if err != nil {
		r.t.Fatal(err)
	}
	cert, key, err := testpki.PEMs(c)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.id.CertFile, cert, 0o600); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.id.KeyFile, key, 0o600); err != nil {
		r.t.Fatal(err)
	}
	return c.Leaf.SerialNumber.String()
}

// handshake opens one connection as the store does, and returns the serial the server saw.
func (r *clientRig) handshake() string {
	r.t.Helper()
	r.mu.Lock()
	n := len(r.serial)
	r.mu.Unlock()
	c, err := tls.Dial("tcp", r.addr, r.tc)
	if err != nil {
		r.t.Fatal(err)
	}
	c.Close()
	for range 200 {
		r.mu.Lock()
		if len(r.serial) > n {
			s := r.serial[n]
			r.mu.Unlock()
			return s
		}
		r.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	r.t.Fatal("the server saw no client certificate")
	return ""
}

func (r *clientRig) look() { r.lf.look(context.Background()) }

func (r *clientRig) gauge(file string) float64 {
	return testutil.ToFloat64(r.m.ChangedFileNotInUse.WithLabelValues(file))
}

func TestTheStoreReconnectsWithTheRenewedCertificate(t *testing.T) {
	r := newClientRig(t, storeRef{})
	first := r.handshake()
	renewed := r.put("port49-daemon", 20)
	r.look()
	if got := r.handshake(); got != renewed || got == first {
		t.Fatalf("a new connection presented serial %s, want the renewed %s (old %s): %s", got, renewed, first, r.out.String())
	}
	if r.gauge("store_client") != 0 || strings.Count(r.out.String(), "new connections get the new certificate") != 1 {
		t.Fatalf("%s", r.out.String())
	}
	end := testutil.ToFloat64(r.m.StoreCertExpiry.WithLabelValues("daemon"))
	if want := float64(time.Now().Add(20 * 24 * time.Hour).Unix()); end < want-5 || end > want+5 {
		t.Fatalf("the expiry gauge is %v, want about %v", end, want)
	}
}

func TestARootCertificateIsNeverTaken(t *testing.T) {
	r := newClientRig(t, storeRef{})
	first := r.handshake()
	r.put("root", 20)
	r.look()
	r.look()
	if got := r.handshake(); got != first || r.gauge("store_client") != 1 || !strings.Contains(r.out.String(), "administrator") {
		t.Fatalf("a root certificate: gauge %v: %s", r.gauge("store_client"), r.out.String())
	}
}

func TestAnotherUserIsNeverTakenForTheStore(t *testing.T) {
	r := newClientRig(t, storeRef{dir: true})
	first := r.handshake()
	r.put("port49-broker", 20)
	r.look()
	r.look()
	if got := r.handshake(); got != first || r.gauge("directory_store_client") != 1 || !strings.Contains(r.out.String(), "common name") {
		t.Fatalf("another user: gauge %v: %s", r.gauge("directory_store_client"), r.out.String())
	}
	r.put("port49-daemon", 30) // put right
	r.look()
	if r.gauge("directory_store_client") != 0 {
		t.Fatalf("still counted after the repair: %s", r.out.String())
	}
}

func TestAHalfWrittenStoreCertificateKeepsTheOldOne(t *testing.T) {
	r := newClientRig(t, storeRef{})
	first := r.handshake()
	r.put("port49-daemon", 20)
	certNew, err := os.ReadFile(r.id.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	r.put("port49-daemon", 25)
	if err := os.WriteFile(r.id.CertFile, certNew, 0o600); err != nil { // the cert of the second renewal is replaced by the first's: no match
		t.Fatal(err)
	}
	r.look()
	r.look()
	if got := r.handshake(); got != first || r.gauge("store_client") != 1 || strings.Count(r.out.String(), "can't be read again") != 1 {
		t.Fatalf("gauge %v: %s", r.gauge("store_client"), r.out.String())
	}
}

// The store, on an embedded etcd with TLS: a watch that is open when the certificate is renewed goes on, and the store works
// on a connection made after the renewal.
func TestAWatchSurvivesTheChange(t *testing.T) {
	cfgPath, proxy, srv := etcdSplitServer(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.New(prometheus.NewRegistry())
	lf := newLiveFiles(m)
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(withLiveFiles(context.Background(), lf))
	defer cancel()
	s, err := attempt(ctx, cfg, sessionRef(cfg), m, &out, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	srv.ClientFiles(t, "port49-daemon") // renewed: a new certificate and key, under the same CA
	lf.look(ctx)
	if testutil.ToFloat64(m.ChangedFileNotInUse.WithLabelValues("store_client")) != 0 ||
		!strings.Contains(out.String(), "new connections get the new certificate") {
		t.Fatalf("not taken: %s", out.String())
	}
	proxy.Drop() // every connection goes, and the next ones present the renewed certificate
	var last error
	for range 50 {
		pctx, c := context.WithTimeout(ctx, 2*time.Second)
		last = s.Ping(pctx)
		c()
		if last == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the store never answered on the renewed certificate: %v\n%s", last, out.String())
}

// The members' certificates are looked at again, and a member that is down keeps its last date.
func TestTheMembersDatesAreReadAgain(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca, err := testpki.NewCA("etcd CA", now.Add(-time.Hour), now.Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	issue := func(days int) *tls.Certificate {
		c, err := ca.Issue(testpki.Leaf{CommonName: "etcd", IPs: testpki.Loopback(), NoExtKeyUsage: true,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Duration(days) * 24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return &c
	}
	var mu sync.Mutex
	cur := issue(10)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { mu.Lock(); defer mu.Unlock(); return cur, nil }})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	r := newClientRig(t, storeRef{})
	was := serverCertsEvery
	serverCertsEvery = 5 * time.Millisecond
	t.Cleanup(func() { serverCertsEvery = was })
	m := r.m
	r.lf = newLiveFiles(m)
	liveStoreClient(r.lf, r.tc, r.id, storeRef{}, "daemon", m, r.out, "port49d", func(ctx context.Context) {
		recordServerCerts(ctx, []string{"https://" + ln.Addr().String()}, &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12},
			time.Second, m, "daemon")
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			r.lf.look(ctx)
			time.Sleep(10 * time.Millisecond)
		}
	}()
	member := func() float64 { return testutil.ToFloat64(m.StoreMemberCertExpiry.WithLabelValues("daemon", "1")) }
	waitFor := func(days int) {
		t.Helper()
		want := float64(now.Add(time.Duration(days) * 24 * time.Hour).Unix())
		for range 200 {
			if member() == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("the member's date is %v, want %v", member(), want)
	}
	waitFor(10)
	mu.Lock()
	cur = issue(40)
	mu.Unlock()
	waitFor(40)
	ln.Close() // down: the last date stays
	time.Sleep(100 * time.Millisecond)
	if testutil.CollectAndCount(m.StoreMemberCertExpiry) != 1 {
		t.Fatal("the series of a member that is down was dropped")
	}
	waitFor(40)
	cancel()
	<-done
}

// A certificate with the right name from another CA, which etcd would refuse, is not taken, and is said once.
func TestACertificateEtcdRefusesIsNeverTaken(t *testing.T) {
	r := newClientRig(t, storeRef{})
	first := r.handshake()
	now := time.Now()
	other, err := testpki.NewCA("another CA", now.Add(-time.Hour), now.Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	c, err := other.Issue(testpki.Leaf{CommonName: "port49-daemon", Client: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := testpki.PEMs(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.id.CertFile, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.id.KeyFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	r.look()
	r.look()
	r.look()
	if got := r.handshake(); got != first || r.gauge("store_client") != 1 || strings.Count(r.out.String(), "is not used") != 1 {
		t.Fatalf("gauge %v: %s", r.gauge("store_client"), r.out.String())
	}
	r.put("port49-daemon", 30) // the right one
	r.look()
	if r.gauge("store_client") != 0 {
		t.Fatalf("not taken after the repair: %s", r.out.String())
	}
}

// No member answers: no verdict. The old certificate stays, one line is said, and the new one is tried again at each look.
func TestNoAnswerFromEtcdIsNoRefusalAndIsTriedAgain(t *testing.T) {
	r := newClientRig(t, storeRef{})
	first := r.handshake()
	renewed := r.put("port49-daemon", 20)
	r.stopServer()
	r.look()
	r.look()
	if r.gauge("store_client") != 1 || strings.Count(r.out.String(), "tries again") != 1 {
		t.Fatalf("gauge %v: %s", r.gauge("store_client"), r.out.String())
	}
	r.startServer()
	r.look()
	if got := r.handshake(); got != renewed || got == first || r.gauge("store_client") != 0 {
		t.Fatalf("the renewed pair is not taken once a member answers: %s", r.out.String())
	}
}

// A member that accepts the connection and says nothing holds the store client's look for the probe's timeout, and no other look.
func TestASilentEtcdMemberHoldsItsLookForTheProbeTimeoutOnly(t *testing.T) {
	r := newClientRig(t, storeRef{})
	r.stopServer()
	silent := silentListener(t)
	r.mu.Lock()
	r.mu.Unlock()
	cfg := &config.EtcdConfig{Endpoints: []string{"https://" + silent}, CallTimeout: 200 * time.Millisecond}
	r.lf = newLiveFiles(r.m)
	liveStoreClient(r.lf, r.tc, r.id, storeRef{cfg: config.StoreConfig{Etcd: cfg}}, "daemon", r.m, r.out, "port49d", nil)
	other := 0
	r.lf.add("broker_https", func(context.Context) bool { other++; return false })
	r.put("port49-daemon", 20)
	begun := time.Now()
	r.look()
	if time.Since(begun) > 5*time.Second || other != 1 {
		t.Fatalf("held for %v, other looks %d", time.Since(begun), other)
	}
}

// A connection that is reset in the handshake, each time from another local port, is said once, not at every look.
func TestResetsDuringTheEtcdProbeAreSaidOnce(t *testing.T) {
	r := newClientRig(t, storeRef{})
	r.stopServer()
	ln, err := net.Listen("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Read(make([]byte, 1))
			c.(*net.TCPConn).SetLinger(0)
			c.Close()
		}
	}()
	r.put("port49-daemon", 20)
	for range 6 {
		r.look()
	}
	if n := strings.Count(r.out.String(), "\n"); n != 1 || r.gauge("store_client") != 1 {
		t.Fatalf("%d lines, gauge %v:\n%s", n, r.gauge("store_client"), r.out.String())
	}
}

// When etcd's own CA changed and this process doesn't trust the new one, the line says what to do: put that CA in ca_file and
// restart, not that the files are wrong.
func TestAnEtcdCAThatIsNotTrustedSaysToRestartWithTheNewCA(t *testing.T) {
	r := newClientRig(t, storeRef{})
	other, err := testpki.NewCA("another CA", time.Now().Add(-time.Hour), time.Now().Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r.tc.RootCAs = other.Pool() // the members show a certificate of a CA that port49 doesn't hold
	r.put("port49-daemon", 20)
	r.look()
	if !strings.Contains(r.out.String(), "doesn't trust the CA of etcd's own certificate") || !strings.Contains(r.out.String(), "restart") ||
		r.gauge("store_client") != 1 {
		t.Fatalf("gauge %v: %s", r.gauge("store_client"), r.out.String())
	}
}
