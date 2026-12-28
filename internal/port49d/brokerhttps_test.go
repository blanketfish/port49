package port49d

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/testpki"
)

// httpsRig is a broker whose server certificate, bundle and trust anchor are files the test writes, serving on a loopback listener.
// Every key is made by the test; none is printed.
type httpsRig struct {
	t         *testing.T
	dir       string
	ca        *testpki.CA // issues the server's certificates
	cfg       config.Config
	srv       *http.Server
	brk       *broker.Broker
	lf        *liveFiles
	m         *metrics.Metrics
	addr      string
	said      *bytes.Buffer
	certFile  string
	keyFile   string
	bundle    string
	anchor    *testpki.CA
	anchorPEM string
}

func newHTTPSRig(t *testing.T, withBundle bool) *httpsRig {
	return newHTTPSRigWith(t, withBundle, false)
}

// newHTTPSRigWith is newHTTPSRig, whose bundle may hold a CA that did not issue the certificate: the broker refuses it at the start.
func newHTTPSRigWith(t *testing.T, withBundle, wrongBundle bool) *httpsRig {
	t.Helper()
	cfg := brokerConfig(t, minimalPolicy)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r := &httpsRig{t: t, dir: dir, cfg: cfg, said: &bytes.Buffer{}}
	var err error
	if r.ca, err = testpki.NewCA("https CA", now.Add(-time.Hour), now.Add(1000*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r.anchor, err = testpki.NewCA("people CA", now.Add(-time.Hour), now.Add(1000*time.Hour)); err != nil {
		t.Fatal(err)
	}
	r.certFile, r.keyFile = filepath.Join(dir, "https.pem"), filepath.Join(dir, "https-key.pem")
	r.anchorPEM = filepath.Join(dir, "people-ca.pem")
	r.write(r.anchorPEM, r.anchor.PEM())
	r.putCert(r.ca, 10, "a.example")
	cfg.Broker.TLSCertFile, cfg.Broker.TLSKeyFile, cfg.Broker.ClientCAFile = r.certFile, r.keyFile, r.anchorPEM
	if withBundle {
		r.bundle = filepath.Join(dir, "bundle.pem")
		r.write(r.bundle, r.ca.PEM())
		if wrongBundle {
			r.write(r.bundle, r.anchor.PEM())
		}
		cfg.Broker.TLSCABundleFile = r.bundle
	}
	r.cfg = cfg
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = r.said
	r.m = metrics.New(prometheus.NewRegistry())
	r.lf = newLiveFiles(r.m)
	pol, err := loadPolicy(cfg, "inventory_file")
	if err != nil {
		t.Fatal(err)
	}
	files, errs := readBrokerFiles(cfg, false)
	if len(errs) > 0 {
		t.Fatal(errs[0])
	}
	r.srv, r.brk, _, err = buildBrokerFrom(cfg, startInputs{pol: pol, broker: files}, memory.New(time.Now), seedMinter(),
		decision.NewJSONLines(io.Discard), r.m, nil, r.lf)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.addr = ln.Addr().String()
	go r.srv.Serve(tls.NewListener(ln, r.srv.TLSConfig))
	t.Cleanup(func() { r.srv.Close() })
	return r
}

func (r *httpsRig) write(path string, body []byte) {
	r.t.Helper()
	if err := os.WriteFile(path, body, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// issue is a certificate and key, by ca, valid days from now, naming dns and the loopback address.
func (r *httpsRig) issue(ca *testpki.CA, days int, dns ...string) (cert, key []byte) {
	r.t.Helper()
	c, err := ca.Issue(testpki.Leaf{CommonName: "broker", DNSNames: dns, IPs: testpki.Loopback(),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Duration(days) * 24 * time.Hour)})
	if err != nil {
		r.t.Fatal(err)
	}
	if cert, key, err = testpki.PEMs(c); err != nil {
		r.t.Fatal(err)
	}
	return cert, key
}

func (r *httpsRig) putCert(ca *testpki.CA, days int, dns ...string) (cert, key []byte) {
	cert, key = r.issue(ca, days, dns...)
	r.write(r.certFile, cert)
	r.write(r.keyFile, key)
	return cert, key
}

func (r *httpsRig) look() { r.lf.look(context.Background()) }

func (r *httpsRig) gauge() float64 {
	return testutil.ToFloat64(r.m.ChangedFileNotInUse.WithLabelValues("broker_https"))
}

func (r *httpsRig) lines() string { return r.said.String() }

// serial is the serial number of the certificate that a new connection is served.
func (r *httpsRig) serial() string {
	r.t.Helper()
	conn, err := tls.Dial("tcp", r.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		r.t.Fatal(err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

func serialOf(t *testing.T, certPEM []byte) string {
	t.Helper()
	c := mustParsePEM(t, certPEM)
	return c.SerialNumber.String()
}

func mustParsePEM(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("no certificate")
	}
	blk, _ := pemDecode(certPEM)
	c, err := x509.ParseCertificate(blk)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (r *httpsRig) configSent() api.Config {
	r.t.Helper()
	rec := httptest.NewRecorder()
	r.srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/config", nil))
	var c api.Config
	if err := jsonUnmarshal(rec.Body.Bytes(), &c); err != nil {
		r.t.Fatal(err)
	}
	return c
}

func TestTheBrokerServesARenewedCertificate(t *testing.T) {
	r := newHTTPSRig(t, false)
	first := r.serial()
	// A connection held across the renewal goes on.
	held, err := tls.Dial("tcp", r.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	cert, _ := r.putCert(r.ca, 20, "a.example")
	r.look() // what SIGHUP and the minute do
	if got := r.serial(); got != serialOf(t, cert) || got == first {
		t.Fatalf("a new connection is served serial %s, want the renewed one", got)
	}
	if _, err := io.WriteString(held, "GET /v1/config HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("the held connection broke: %v", err)
	}
	reply, err := io.ReadAll(held)
	if err != nil || !strings.Contains(string(reply), "200") {
		t.Fatalf("the held connection: %v %q", err, reply)
	}
	if !strings.Contains(r.lines(), "new connections get the new certificate") || r.gauge() != 0 {
		t.Fatalf("%s (gauge %v)", r.lines(), r.gauge())
	}
}

func TestAMismatchedPairLeavesTheOldOneServed(t *testing.T) {
	r := newHTTPSRig(t, false)
	first := r.serial()
	cert, key := r.issue(r.ca, 20, "a.example")
	r.write(r.certFile, cert) // the key is the old one
	r.look()
	if r.lines() != "" {
		t.Fatalf("a renewal under way is said: %s", r.lines())
	}
	r.look()
	if r.serial() != first || r.gauge() != 1 || strings.Count(r.lines(), "can't be read again") != 1 {
		t.Fatalf("serial changed %v, gauge %v: %s", r.serial() != first, r.gauge(), r.lines())
	}
	r.look()
	if strings.Count(r.lines(), "can't be read again") != 1 {
		t.Fatalf("said twice: %s", r.lines())
	}
	r.write(r.keyFile, key) // the repair
	r.look()
	if r.serial() != serialOf(t, cert) || r.gauge() != 0 {
		t.Fatalf("not taken after the repair (gauge %v): %s", r.gauge(), r.lines())
	}
}

func TestTheExpiryFollowsTheCertificateInUse(t *testing.T) {
	r := newHTTPSRig(t, false)
	end := func() float64 { return testutil.ToFloat64(r.m.BrokerTLSCertExpiry.WithLabelValues()) }
	r.look()
	want := time.Now().Add(10 * 24 * time.Hour).Unix()
	if d := float64(want) - end(); d < -5 || d > 5 {
		t.Fatalf("the gauge is %v, want about %d", end(), want)
	}
	r.putCert(r.ca, 90, "a.example")
	r.look()
	want = time.Now().Add(90 * 24 * time.Hour).Unix()
	if d := float64(want) - end(); d < -5 || d > 5 {
		t.Fatalf("after the renewal the gauge is %v, want about %d", end(), want)
	}
	// A file that isn't taken leaves the gauge on the one in use.
	r.write(r.certFile, []byte("not a certificate"))
	r.look()
	r.look()
	if d := float64(want) - end(); d < -5 || d > 5 {
		t.Fatalf("a refused file moved the gauge to %v", end())
	}
}

func TestALostNameKeepsTheBrokersCertificate(t *testing.T) {
	r := newHTTPSRig(t, false)
	first := r.serial()
	r.putCert(r.ca, 30) // no a.example
	r.look()
	if r.serial() != first || r.gauge() != 1 || !strings.Contains(r.lines(), "a.example") {
		t.Fatalf("gauge %v: %s", r.gauge(), r.lines())
	}
}

func TestABundleIsJudgedAgainstTheCertificateInUse(t *testing.T) {
	r := newHTTPSRig(t, true)
	fp := func() string { c := r.configSent(); return c.BrokerCABundle }
	old := fp()
	if old == "" || !strings.Contains(old, "BEGIN CERTIFICATE") {
		t.Fatalf("no bundle at the start: %q %s", old, r.lines())
	}
	// The certificate is renewed under another CA, and the bundle file still holds only the old one: clients would refuse the new
	// certificate, so it is not served, and the old bundle is kept.
	now := time.Now()
	ca2, err := testpki.NewCA("https CA 2", now.Add(-time.Hour), now.Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	first := r.serial()
	cert, _ := r.putCert(ca2, 20, "a.example")
	r.look()
	r.look()
	if fp() != old || r.gauge() != 1 || strings.Count(r.lines(), "is not used") != 1 || r.serial() != first {
		t.Fatalf("gauge %v: %s", r.gauge(), r.lines())
	}
	// The bundle holds both: the certificate is taken, the bundle is sent, and the count falls.
	r.write(r.bundle, append(r.ca.PEM(), ca2.PEM()...))
	r.look()
	if got := fp(); got == old || strings.Count(got, "BEGIN CERTIFICATE") != 2 || r.gauge() != 0 || r.serial() != serialOf(t, cert) {
		t.Fatalf("gauge %v: %s", r.gauge(), r.lines())
	}
}

// A certificate for clients only is never served, and without a bundle a change of issuer is named in the line.
func TestACertificateForClientsOnlyIsNeverServed(t *testing.T) {
	r := newHTTPSRig(t, false)
	first := r.serial()
	now := time.Now()
	c, err := r.ca.Issue(testpki.Leaf{CommonName: "broker", Client: true, DNSNames: []string{"a.example"}, IPs: testpki.Loopback(),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	cert, key, _ := testpki.PEMs(c)
	r.write(r.certFile, cert)
	r.write(r.keyFile, key)
	r.look()
	if r.serial() != first || r.gauge() != 1 || !strings.Contains(r.lines(), "not for servers") {
		t.Fatalf("gauge %v: %s", r.gauge(), r.lines())
	}
}

func TestAChangeOfIssuerIsNamedWhenThereIsNoBundle(t *testing.T) {
	r := newHTTPSRig(t, false)
	ca2, err := testpki.NewCA("second https CA", time.Now().Add(-time.Hour), time.Now().Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r.putCert(ca2, 20, "a.example")
	r.look()
	if r.gauge() != 0 || !strings.Contains(r.lines(), "second https CA") {
		t.Fatalf("gauge %v: %s", r.gauge(), r.lines())
	}
	r.said.Reset()
	r.putCert(ca2, 30, "a.example") // the same issuer: nothing more to say
	r.look()
	if strings.Contains(r.lines(), "issued by") {
		t.Fatalf("%s", r.lines())
	}
}

func TestAMissingBundleKeepsTheOldBundleAndSaysOnce(t *testing.T) {
	r := newHTTPSRig(t, true)
	old := r.configSent().BrokerCABundle
	if err := os.Remove(r.bundle); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		r.look()
	}
	if r.configSent().BrokerCABundle != old || r.gauge() != 1 || strings.Count(r.lines(), "is not used") != 1 {
		t.Fatalf("gauge %v: %s", r.gauge(), r.lines())
	}
}

// trust_anchor_file is read at the start only: a certificate of a CA that was put in its place afterwards is still refused,
// and one of the CA it held is still accepted.
func TestTheTrustAnchorIsNotReadAgain(t *testing.T) {
	r := newHTTPSRig(t, false)
	now := time.Now()
	other, err := testpki.NewCA("other people CA", now.Add(-time.Hour), now.Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r.write(r.anchorPEM, other.PEM())
	r.look()
	try := func(ca *testpki.CA) error {
		c, err := ca.Issue(testpki.Leaf{CommonName: "alice", Emails: []string{"alice@example.com"}, Client: true,
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := tls.Dial("tcp", r.addr, &tls.Config{InsecureSkipVerify: true,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &c, nil }})
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(conn, "GET /v1/config HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
			return err
		}
		reply, err := io.ReadAll(conn)
		if err == nil && !strings.Contains(string(reply), "200 OK") {
			return fmt.Errorf("no answer: %q", reply)
		}
		return err
	}
	if err := try(other); err == nil {
		t.Fatal("a certificate of the CA that was put in the file afterwards is accepted")
	}
	if err := try(r.anchor); err != nil {
		t.Fatalf("a certificate of the CA read at the start is refused: %v", err)
	}
}

func pemDecode(b []byte) ([]byte, []byte) { blk, rest := pem.Decode(b); return blk.Bytes, rest }

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// A bundle that was refused at the start and is put right is sent from then on, with no restart.
func TestABundleRefusedAtTheStartIsTakenOnceItIsRight(t *testing.T) {
	r := newHTTPSRigWith(t, true, true)
	if got := r.configSent(); got.BrokerCABundle != "" || !got.BrokerCABundleRefused {
		t.Fatalf("a bundle that does not cover the certificate was sent at the start: %+v %s", got, r.lines())
	}
	r.write(r.bundle, r.ca.PEM())
	r.look()
	if got := r.configSent(); !strings.Contains(got.BrokerCABundle, "BEGIN CERTIFICATE") || got.BrokerCABundleRefused || r.gauge() != 0 {
		t.Fatalf("the repaired bundle is not sent: gauge %v: %s", r.gauge(), r.lines())
	}
}

// A routine renewal from the same CA is taken when the bundle was wrong at the start (no bundle was sent); the warning stays.
func TestARenewalIsTakenWhenTheBundleWasWrongAtTheStart(t *testing.T) {
	r := newHTTPSRigWith(t, true, true)
	cert, _ := r.putCert(r.ca, 30, "a.example")
	for range 5 {
		r.look()
	}
	if r.serial() != serialOf(t, cert) {
		t.Fatalf("a routine renewal is refused, gauge %v\n%s", r.gauge(), r.lines())
	}
	if got := r.configSent(); got.BrokerCABundle != "" || !got.BrokerCABundleRefused {
		t.Fatalf("the bundle is still wrong, and clients are not told so: %+v", got)
	}
}

// Every order of a rotation of the CA is taken and ends clear.
func TestEveryOrderOfARotationOfTheCAIsTaken(t *testing.T) {
	now := time.Now()
	for name, f := range map[string]func(r *httpsRig, n *testpki.CA) []byte{
		"both at once, bundle holds only the new CA": func(r *httpsRig, n *testpki.CA) []byte {
			r.write(r.bundle, n.PEM())
			c, _ := r.putCert(n, 30, "a.example")
			return c
		},
		"both at once, bundle holds both": func(r *httpsRig, n *testpki.CA) []byte {
			r.write(r.bundle, append(r.ca.PEM(), n.PEM()...))
			c, _ := r.putCert(n, 30, "a.example")
			return c
		},
		"bundle first, both CAs, then the certificate": func(r *httpsRig, n *testpki.CA) []byte {
			r.write(r.bundle, append(r.ca.PEM(), n.PEM()...))
			r.look()
			r.look()
			c, _ := r.putCert(n, 30, "a.example")
			return c
		},
		"certificate first, then the bundle": func(r *httpsRig, n *testpki.CA) []byte {
			c, _ := r.putCert(n, 30, "a.example")
			r.look()
			r.look()
			r.write(r.bundle, append(r.ca.PEM(), n.PEM()...))
			return c
		},
	} {
		r := newHTTPSRig(t, true)
		n, err := testpki.NewCA("new CA", now.Add(-time.Hour), now.Add(1000*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		cert := f(r, n)
		r.look()
		r.look()
		if r.serial() != serialOf(t, cert) || r.gauge() != 0 || !strings.Contains(r.configSent().BrokerCABundle, "BEGIN") {
			t.Errorf("%s: gauge %v\n%s", name, r.gauge(), r.lines())
		}
	}
}

// A bundle that was wrong at the start sends no CA to anyone, so a change of issuer is named in the line as with no bundle.
func TestAChangeOfIssuerIsNamedWhenTheBundleWasWrongAtTheStart(t *testing.T) {
	r := newHTTPSRigWith(t, true, true)
	ca2, err := testpki.NewCA("second https CA", time.Now().Add(-time.Hour), time.Now().Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r.putCert(ca2, 20, "a.example")
	r.look()
	if !strings.Contains(r.lines(), "second https CA") {
		t.Fatalf("%s", r.lines())
	}
}
