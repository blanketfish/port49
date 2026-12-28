package port49d

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/testpki"
)

// fakeLDAP is an LDAPS server with one service account: it accepts the password it is told to, answers every search with nothing, and
// remembers a hash of each password it was offered, never the password.
type fakeLDAP struct {
	t     *testing.T
	ln    net.Listener
	mu    sync.Mutex
	right string
	seen  map[string]int // sha256 of a password, to how many binds
	conns []net.Conn
}

func hashOf(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func newFakeLDAP(t *testing.T, ca *testpki.CA, right string) *fakeLDAP {
	t.Helper()
	now := time.Now()
	cert, err := ca.Issue(testpki.Leaf{CommonName: "ldap", IPs: testpki.Loopback(), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeLDAP{t: t, ln: ln, right: right, seen: map[string]int{}}
	t.Cleanup(func() { f.stop() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns = append(f.conns, c)
			f.mu.Unlock()
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeLDAP) serve(c net.Conn) {
	defer c.Close()
	for {
		p, err := ber.ReadPacket(c)
		if err != nil {
			return
		}
		env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
		env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, p.Children[0].Value, "MessageID"))
		op := p.Children[1]
		var resp *ber.Packet
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			pw := op.Children[2].Data.String()
			f.mu.Lock()
			f.seen[hashOf(pw)]++
			ok := pw == f.right
			f.mu.Unlock()
			code := int64(ldap.LDAPResultSuccess)
			if !ok {
				code = ldap.LDAPResultInvalidCredentials
			}
			resp = ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindResponse, nil, "Bind Response")
			resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
		case ldap.ApplicationSearchRequest:
			resp = ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "Search Done")
			resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(ldap.LDAPResultSuccess), "resultCode"))
		default:
			return
		}
		resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
		resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
		env.AppendChild(resp)
		if _, err := c.Write(env.Bytes()); err != nil {
			return
		}
	}
}

func (f *fakeLDAP) set(right string) { f.mu.Lock(); f.right = right; f.mu.Unlock() }

// binds is how many binds were made with pw.
func (f *fakeLDAP) binds(pw string) int { f.mu.Lock(); defer f.mu.Unlock(); return f.seen[hashOf(pw)] }

func (f *fakeLDAP) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.seen {
		n += c
	}
	return n
}

// drop closes every connection, as a directory restart does.
func (f *fakeLDAP) drop() {
	f.mu.Lock()
	cs := f.conns
	f.conns = nil
	f.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
}

func (f *fakeLDAP) stop() { f.ln.Close(); f.drop() }

// loginRig is the broker's directory bind on a password file, a real pool over a real dialer, and the fake server.
type loginRig struct {
	t      *testing.T
	pwFile string
	srv    *fakeLDAP
	pool   *directory.Pool
	dcfg   *directory.Config
	dl     *directoryLogin
	m      *metrics.Metrics
	said   *bytes.Buffer
	ctx    context.Context
	clock  time.Time // the pool's clock
	cmu    sync.Mutex
}

func (r *loginRig) now() time.Time { r.cmu.Lock(); defer r.cmu.Unlock(); return r.clock }
func (r *loginRig) advance(d time.Duration) {
	r.cmu.Lock()
	r.clock = r.clock.Add(d)
	r.cmu.Unlock()
}

func (r *loginRig) secret() string {
	r.t.Helper()
	s, err := testpki.RandomSecret(16)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *loginRig) write(pw string) {
	r.t.Helper()
	if err := os.WriteFile(r.pwFile, []byte(pw), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func newLoginRig(t *testing.T) (*loginRig, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca, err := testpki.NewCA("ldap CA", now.Add(-time.Hour), now.Add(100*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, ca.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &loginRig{t: t, pwFile: filepath.Join(dir, "bind-password"), said: &bytes.Buffer{}, ctx: context.Background(), clock: time.Now()}
	first := r.secret()
	r.write(first)
	r.srv = newFakeLDAP(t, ca, first)
	dcfg := directory.Config{
		Servers:      []directory.Server{{URI: "ldaps://" + r.srv.ln.Addr().String(), Priority: 1}},
		CAFile:       caFile,
		QueryTimeout: 2 * time.Second, HealthInterval: 30 * time.Second, HealthTimeout: 2 * time.Second,
		FailureThreshold: 3, ProbeInterval: time.Minute, StabilityWindow: 5 * time.Minute,
		Bind: directory.Bind{Mechanism: "simple", BindDN: "CN=svc,DC=corp", PasswordRef: "file:" + r.pwFile},
	}
	cfg := config.Config{Broker: &config.BrokerConfig{Directory: &dcfg}}
	r.m = metrics.New(prometheus.NewRegistry())
	say := func(format string, args ...any) {
		r.said.WriteString(strings.TrimSpace(sprintf(format, args...)) + "\n")
	}
	cr, err := directory.LoadCredentials(dcfg.Bind, func(ref string) ([]byte, error) { return []byte(first), nil })
	if err != nil {
		t.Fatal(err)
	}
	dial, err := directory.NewDialer(dcfg, cr)
	if err != nil {
		t.Fatal(err)
	}
	r.dcfg = &dcfg
	r.pool = directory.NewPool(dcfg, dial, directory.RootDSE, r.now, r.m, say)
	r.dl = newDirectoryLogin(cfg, r.pool, r.m, say)
	if r.dl == nil {
		t.Fatal("no login")
	}
	return r, first
}

func (r *loginRig) query() error {
	_, err := r.pool.Do(r.ctx, func(s directory.Searcher) error {
		_, err := s.Search(&ldap.SearchRequest{Filter: "(objectClass=*)"})
		return err
	})
	return err
}

// reconnect is a query after every connection went: the first finds its connection closed, and the second binds a new one.
func (r *loginRig) reconnect() error { r.srv.drop(); _ = r.query(); return r.query() }

func (r *loginRig) dlConfig() *directory.Config { return r.dcfg }
func (r *loginRig) srvLabel() string            { return r.dcfg.Servers[0].Label() }

func (r *loginRig) look() bool { return r.dl.look(r.ctx) }

func (r *loginRig) clean(secrets ...string) {
	r.t.Helper()
	for _, s := range secrets {
		if strings.Contains(r.said.String(), s) {
			r.t.Fatal("a log line holds a password")
		}
	}
}

func TestAChangedPasswordIsUsedWithoutARestartInTheBroker(t *testing.T) {
	r, first := newLoginRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	next := r.secret()
	r.srv.set(next) // directory first
	r.write(next)
	if !r.look() { // the first look: it may still be being written
		t.Fatal("the first look at a changed password said it was in use")
	}
	if r.srv.binds(next) != 0 {
		t.Fatal("offered at the first look")
	}
	if r.look() {
		t.Fatalf("not in use after the second look: %s", r.said.String())
	}
	if err := r.reconnect(); err != nil {
		t.Fatalf("%v: %s", err, r.said.String())
	}
	if r.srv.binds(first) != 1 || !strings.Contains(r.said.String(), "is in use") {
		t.Fatalf("binds with the old password %d: %s", r.srv.binds(first), r.said.String())
	}
	if r.look() || r.look() { // nothing more to do
		t.Fatal("an unchanged file counts as changed")
	}
	r.clean(first, next)
}

func TestAHalfWrittenPasswordIsNeverSentToTheDirectory(t *testing.T) {
	r, _ := newLoginRig(t)
	next := r.secret()
	r.srv.set(next)
	r.write(next[:7]) // the writer is part way through
	r.look()
	r.write(next)
	r.look()
	if r.srv.binds(next[:7]) != 0 {
		t.Fatal("a half written password was sent")
	}
	if r.look() {
		t.Fatalf("the whole password was not taken: %s", r.said.String())
	}
	if r.srv.binds(next) != 1 {
		t.Fatalf("%d binds with the new password", r.srv.binds(next))
	}
}

func TestFileFirstThenDirectoryInTheBroker(t *testing.T) {
	r, first := newLoginRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	next := r.secret()
	r.write(next) // the directory still has the old password
	r.look()
	if !r.look() {
		t.Fatal("a password the directory refused counts as in use")
	}
	if r.srv.binds(next) != 1 || !strings.Contains(r.said.String(), "refused the new password") {
		t.Fatalf("%d binds: %s", r.srv.binds(next), r.said.String())
	}
	for range 5 {
		r.look()
	}
	if r.srv.binds(next) != 1 || strings.Count(r.said.String(), "refused the new password") != 1 {
		t.Fatalf("more than one bind for one change, or said twice (%d binds): %s", r.srv.binds(next), r.said.String())
	}
	if got := testutil.ToFloat64(r.m.DirectoryServerUp.WithLabelValues(r.pool.Ranked()[0].Label())); got != 1 {
		t.Fatalf("server_up %v after a refused offer", got)
	}
	// The directory changes: the old password is refused, then the new one is tried in its place.
	r.srv.set(next)
	_ = r.reconnect()
	if r.srv.binds(first) < 2 {
		t.Fatal("the old password was not tried")
	}
	if err := r.reconnect(); !errors.Is(err, directory.ErrUnavailable) {
		t.Fatalf("the old password after the directory changed: %v", err)
	}
	if got := testutil.ToFloat64(r.m.DirectoryServerUp.WithLabelValues(r.pool.Ranked()[0].Label())); got != 0 {
		t.Fatalf("server_up %v after a refused login", got)
	}
	if !r.look() {
		t.Fatal("in use before the directory took it")
	}
	r.advance(2 * time.Minute)
	if err := r.query(); err != nil {
		t.Fatalf("the new password should be tried in the old one's place: %v: %s", err, r.said.String())
	}
	if r.look() {
		t.Fatalf("not in use after the pool took it: %s", r.said.String())
	}
	if !strings.Contains(r.said.String(), "is in use") {
		t.Fatalf("%s", r.said.String())
	}
	r.clean(first, next)
}

func TestAMissingPasswordFileKeepsTheOldOneInTheBroker(t *testing.T) {
	r, first := newLoginRig(t)
	if err := os.Remove(r.pwFile); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if !r.look() {
			t.Fatal("a missing file counts as in use")
		}
	}
	if strings.Count(r.said.String(), "can't be used") != 1 {
		t.Fatalf("%s", r.said.String())
	}
	r.write(first) // restored
	if r.look() || !strings.Contains(r.said.String(), "can be read again") {
		t.Fatalf("%s", r.said.String())
	}
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	r.clean(first)
}

func TestAnUnreachableDirectoryIsNoVerdictInTheBroker(t *testing.T) {
	r, _ := newLoginRig(t)
	next := r.secret()
	r.write(next)
	r.srv.set(next)
	r.srv.ln.Close() // the directory is down
	r.srv.drop()
	r.look()
	r.look()
	for range 3 {
		if !r.look() {
			t.Fatal("no answer counts as in use")
		}
	}
	if strings.Count(r.said.String(), "no server answered") != 1 || strings.Contains(r.said.String(), "refused") {
		t.Fatalf("%s", r.said.String())
	}
}

func sprintf(format string, args ...any) string { return fmt.Sprintf(format, args...) }

// A wrong new password in the file costs one failed bind, however many looks find it there.
func TestAWrongNewPasswordCostsOneBindInTheBroker(t *testing.T) {
	r, first := newLoginRig(t)
	if err := r.query(); err != nil {
		t.Fatal(err)
	}
	wrong := r.secret()
	r.write(wrong)
	for range 20 {
		r.look()
		r.advance(time.Minute)
		if err := r.query(); err != nil {
			t.Fatal(err)
		}
	}
	if r.srv.binds(wrong) != 1 {
		t.Fatalf("%d binds with the wrong password", r.srv.binds(wrong))
	}
	r.write(first) // put right: back to what is in use
	if r.look() {
		t.Fatal("the file is the password in use, and it counts as changed")
	}
	r.clean(first, wrong)
}

// A certificate for the directory bind: never offered with another name or when it has ended, offered when it is a renewal.
func TestADirectoryCertificateIsOfferedOnlyWhenItIsTheSameUserAndValid(t *testing.T) {
	now := time.Now()
	ca, err := testpki.NewCA("bind CA", now.Add(-time.Hour), now.Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "bind.pem"), filepath.Join(dir, "bind-key.pem")
	put := func(cn string, from, till time.Duration) []byte {
		c, err := ca.Issue(testpki.Leaf{CommonName: cn, Client: true, NotBefore: now.Add(from), NotAfter: now.Add(till)})
		if err != nil {
			t.Fatal(err)
		}
		cert, key, err := testpki.PEMs(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(certFile, cert, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyFile, key, 0o600); err != nil {
			t.Fatal(err)
		}
		return c.Certificate[0]
	}
	first := put("port49-broker", -time.Hour, 48*time.Hour)
	var offered [][]byte
	var said bytes.Buffer
	m := metrics.New(prometheus.NewRegistry())
	cfg := directory.Config{QueryTimeout: time.Second, HealthTimeout: time.Second, FailureThreshold: 3, ProbeInterval: time.Minute,
		StabilityWindow: time.Minute, HealthInterval: time.Minute, Servers: []directory.Server{{URI: "ldaps://127.0.0.1:1"}}}
	var current []byte
	pool := directory.NewPool(cfg, func(context.Context, directory.Server) (directory.Client, error) { return nil, errors.New("down") },
		directory.RootDSE, time.Now, m, func(string, ...any) {})
	l := &directoryLogin{what: "certificate", file: certFile, pool: pool, now: time.Now, inUse: first,
		say:  func(f string, a ...any) { said.WriteString(sprintf(f, a...) + "\n") },
		read: func() ([]byte, error) { return readPairLeaf(certFile, keyFile) },
		dialer: func(raw []byte) (directory.Dialer, func(), error) {
			current = raw
			return func(context.Context, directory.Server) (directory.Client, error) {
				offered = append(offered, current)
				return nil, errors.New("down")
			}, nil, nil
		},
	}
	l.accept = func(old, next []byte) error { return acceptDirectoryCert(old, next, time.Now()) }
	for name, c := range map[string]struct {
		cn         string
		from, till time.Duration
		want       string
	}{
		"another name": {"someone-else", -time.Hour, 48 * time.Hour, "common name"},
		"ended":        {"port49-broker", -48 * time.Hour, -time.Hour, "has ended"},
		"not yet":      {"port49-broker", time.Hour, 48 * time.Hour, "isn't valid yet"},
	} {
		said.Reset()
		offered = nil
		put(c.cn, c.from, c.till)
		l.look(context.Background())
		l.look(context.Background())
		if len(offered) != 0 || !strings.Contains(said.String(), c.want) {
			t.Errorf("%s: offered %d times: %s", name, len(offered), said.String())
		}
	}
	said.Reset()
	put("port49-broker", -time.Hour, 96*time.Hour)
	l.look(context.Background())
	if len(offered) != 1 {
		t.Fatalf("a renewal was offered %d times: %s", len(offered), said.String())
	}
}

func readPairLeaf(certFile, keyFile string) ([]byte, error) {
	pair, err := loadPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return pair, nil
}

// The expiry gauge of the directory client certificate follows the certificate in use: the one at the start, then the one taken.
func TestTheDirectoryClientCertificateExpiryFollowsTheCertificateInUse(t *testing.T) {
	now := time.Now()
	ca, err := testpki.NewCA("bind CA", now.Add(-time.Hour), now.Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "bind.pem"), filepath.Join(dir, "bind-key.pem")
	put := func(days int) *x509.Certificate {
		c, err := ca.Issue(testpki.Leaf{CommonName: "port49-broker", Client: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Duration(days) * 24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		cert, key, _ := testpki.PEMs(c)
		os.WriteFile(certFile, cert, 0o600)
		os.WriteFile(keyFile, key, 0o600)
		return c.Leaf
	}
	first := put(10)
	d := directory.Config{Servers: []directory.Server{{URI: "ldaps://127.0.0.1:1"}}, HealthInterval: time.Minute, HealthTimeout: time.Second,
		Bind: directory.Bind{Mechanism: "external", TLSCertFile: certFile, TLSKeyFile: keyFile}}
	m := metrics.New(prometheus.NewRegistry())
	pool := directory.NewPool(d, nil, directory.RootDSE, time.Now, m, func(string, ...any) {})
	l := newDirectoryLogin(config.Config{Broker: &config.BrokerConfig{Directory: &d}}, pool, m, func(string, ...any) {})
	g := func() float64 { return testutil.ToFloat64(m.DirectoryClientCertExpiry.WithLabelValues()) }
	if g() != float64(first.NotAfter.Unix()) {
		t.Fatalf("at the start: %v", g())
	}
	next := put(30)
	l.adopt(next.Raw)
	if g() != float64(next.NotAfter.Unix()) {
		t.Fatalf("after the change: %v, want %v", g(), next.NotAfter.Unix())
	}
}
