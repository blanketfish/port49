package livecert

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/keyfile"
	"github.com/blanketfish/port49/internal/testpki"
)

// rig is a CA, a folder of mode 0700 for the files, and the lines that a Cert says. Every key is made by the test.
type rig struct {
	t                 *testing.T
	ca                *testpki.CA
	now               time.Time // the Cert's clock
	certFile, keyFile string
	said              []string
	mu                sync.Mutex
}

func newRig(t *testing.T) *rig {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	ca, err := testpki.NewCA("CA", now.Add(-1000*time.Hour), now.Add(100000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &rig{t: t, ca: ca, now: now, certFile: filepath.Join(dir, "server.pem"), keyFile: filepath.Join(dir, "server-key.pem")}
}

// spec is one certificate: its common name, its names, and when it is valid, in days from the rig's clock.
type spec struct {
	cn         string
	dns        []string
	from, till int
}

func (r *rig) issue(s spec) (cert, key []byte) {
	r.t.Helper()
	if s.cn == "" {
		s.cn = "svc"
	}
	c, err := r.ca.Issue(testpki.Leaf{CommonName: s.cn, DNSNames: s.dns, IPs: testpki.Loopback(),
		NotBefore: r.now.Add(time.Duration(s.from) * 24 * time.Hour), NotAfter: r.now.Add(time.Duration(s.till) * 24 * time.Hour)})
	if err != nil {
		r.t.Fatal(err)
	}
	if cert, key, err = testpki.PEMs(c); err != nil {
		r.t.Fatal(err)
	}
	return cert, key
}

func (r *rig) write(path string, body []byte) {
	r.t.Helper()
	if err := os.WriteFile(path, body, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// put writes a whole pair, the certificate first.
func (r *rig) put(s spec) (cert, key []byte) {
	cert, key = r.issue(s)
	r.write(r.certFile, cert)
	r.write(r.keyFile, key)
	return cert, key
}

func (r *rig) cert(accept func(old, new *x509.Certificate) error) *Cert {
	r.t.Helper()
	first, err := keyfile.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		r.t.Fatal(err)
	}
	return New(first, Options{CertFile: r.certFile, KeyFile: r.keyFile, What: "the test certificate",
		Now: func() time.Time { return r.now }, Accept: accept,
		Say: func(format string, args ...any) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.said = append(r.said, strings.TrimSpace(fmt.Sprintf(format, args...)))
		}})
}

func (r *rig) lines() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.said, "\n")
}

func (r *rig) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.said = nil
}

func both(old, new *x509.Certificate) error {
	if err := KeepsNames(old, new); err != nil {
		return err
	}
	return KeepsUser(old, new)
}

// until fails unless c serves a certificate that ends days after the rig's clock.
func (r *rig) until(c *Cert, days int) {
	r.t.Helper()
	got, err := c.Get(nil)
	if err != nil || got == nil || !c.NotAfter().Equal(r.now.Add(time.Duration(days)*24*time.Hour)) {
		r.t.Fatalf("serves a certificate valid until %s, want %d days from now: %s", c.NotAfter(), days, r.lines())
	}
}

func TestARenewedCertificateIsUsedWithoutARestart(t *testing.T) {
	r := newRig(t)
	cert, key := r.put(spec{till: 10})
	c := r.cert(nil)
	c.Look()
	r.until(c, 10)
	if c.Refused() {
		t.Fatal("an unchanged file counts as refused")
	}
	// A renewal writes one file after the other, and a look in between says nothing.
	cert, key = r.issue(spec{till: 20})
	r.write(r.certFile, cert)
	c.Look()
	if r.until(c, 10); r.lines() != "" {
		t.Fatalf("a renewal under way is said: %s", r.lines())
	}
	r.write(r.keyFile, key)
	if !c.Look() {
		t.Fatal("Look didn't say that it took the new pair")
	}
	if r.until(c, 20); strings.Count(r.lines(), "\n") != 0 || !strings.Contains(r.lines(), "new connections get the new certificate") {
		t.Fatal(r.lines())
	}
	if c.Refused() {
		t.Fatal("a pair in use counts as refused")
	}
	// The same pair again is nothing.
	r.clear()
	if c.Look() || r.lines() != "" {
		t.Fatalf("an unchanged pair: %s", r.lines())
	}
	// A CA certificate below the service's own is replaced alone.
	for _, days := range []int{2, 15} {
		mid, err := testpki.NewCA("middle", r.now.Add(-time.Hour), r.now.Add(time.Duration(days)*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		r.clear()
		r.write(r.certFile, append(bytes.Clone(cert), mid.PEM()...))
		c.Look()
		if r.until(c, days); strings.Count(r.lines(), "new connections get the new certificate") != 1 {
			t.Fatal(r.lines())
		}
	}
	r.write(r.certFile, cert)
	c.Look()
	r.until(c, 20)
	// A pair that stays broken is said once, and the one in use stays.
	r.clear()
	r.write(r.certFile, []byte("not a certificate"))
	for range 4 {
		c.Look()
	}
	if r.until(c, 20); strings.Count(r.lines(), "can't be read again") != 1 || strings.Contains(r.lines(), "not a certificate") {
		t.Fatal(r.lines())
	}
	if !c.Refused() {
		t.Fatal("a changed file that doesn't load isn't counted")
	}
	r.write(r.certFile, cert)
	c.Look()
	if r.until(c, 20); !strings.Contains(r.lines(), "can be read again") || c.Refused() {
		t.Fatal(r.lines())
	}
}

func TestAnEndedCertificateIsNotTaken(t *testing.T) {
	r := newRig(t)
	r.put(spec{till: 10})
	c := r.cert(nil)
	r.put(spec{from: -5, till: -1})
	c.Look()
	if r.until(c, 10); !c.Refused() || !strings.Contains(r.lines(), "has ended") || !strings.Contains(r.lines(), "goes on with the one it has") {
		t.Fatalf("an ended certificate: %s", r.lines())
	}
	// A repair is taken, and the refusal ends.
	r.put(spec{till: 30})
	c.Look()
	if r.until(c, 30); c.Refused() {
		t.Fatal("still refused after a repair")
	}
}

func TestACertificateFromTheFutureIsNotTaken(t *testing.T) {
	r := newRig(t)
	r.put(spec{till: 10})
	c := r.cert(nil)
	r.put(spec{from: 1, till: 40})
	c.Look()
	if r.until(c, 10); !c.Refused() || !strings.Contains(r.lines(), "isn't valid yet") {
		t.Fatalf("a certificate from the future: %s", r.lines())
	}
	// The clock reaches it, and the next look takes it.
	r.now = r.now.Add(36 * time.Hour)
	c.Look()
	if r.now = r.now.Add(-36 * time.Hour); c.Refused() {
		t.Fatal("not taken when its time came")
	}
	if c.NotAfter().IsZero() || !c.NotAfter().Equal(r.now.Add(40*24*time.Hour)) {
		t.Fatalf("not taken when its time came: valid until %s", c.NotAfter())
	}
}

func TestAnEndedOneIsReplacedByAnyValidOne(t *testing.T) {
	r := newRig(t)
	r.put(spec{dns: []string{"a.example", "b.example"}, till: 10})
	c := r.cert(both)
	// The old one ends. A new one with fewer names is taken, since nothing is worse than an ended certificate.
	r.now = r.now.Add(11 * 24 * time.Hour)
	r.put(spec{dns: []string{"a.example"}, from: -1, till: 29})
	c.Look()
	if got := c.NotAfter(); !got.Equal(r.now.Add(29 * 24 * time.Hour)) {
		t.Fatalf("an ended certificate was not replaced by a valid one: valid until %s: %s", got, r.lines())
	}
	if c.Refused() {
		t.Fatal(r.lines())
	}
	// But an ended one doesn't replace an ended one.
	r2 := newRig(t)
	r2.put(spec{till: 10})
	c2 := r2.cert(both)
	r2.now = r2.now.Add(20 * 24 * time.Hour)
	r2.put(spec{from: -30, till: -21})
	c2.Look()
	if !c2.Refused() || !strings.Contains(r2.lines(), "has ended") {
		t.Fatalf("%s", r2.lines())
	}
}

func TestALostNameKeepsTheOldOne(t *testing.T) {
	r := newRig(t)
	r.put(spec{dns: []string{"a.example", "b.example"}, till: 10})
	c := r.cert(both)
	r.put(spec{dns: []string{"a.example"}, till: 30})
	c.Look()
	if r.until(c, 10); !c.Refused() || !strings.Contains(r.lines(), "b.example") {
		t.Fatalf("a lost name: %s", r.lines())
	}
	// More names than before are fine.
	r.put(spec{dns: []string{"a.example", "b.example", "c.example"}, till: 30})
	c.Look()
	if r.until(c, 30); c.Refused() {
		t.Fatal(r.lines())
	}
}

func TestAnotherUserIsNeverTaken(t *testing.T) {
	for _, ended := range []bool{false, true} {
		r := newRig(t)
		r.put(spec{cn: "port49d", till: 10})
		c := r.cert(both)
		if ended {
			r.now = r.now.Add(11 * 24 * time.Hour)
		}
		r.put(spec{cn: "root", from: -1, till: 40})
		c.Look()
		if !c.Refused() || !strings.Contains(r.lines(), "common name") {
			t.Fatalf("another common name, the old one ended=%v: %s", ended, r.lines())
		}
		if got := mustCN(t, c); got != "port49d" {
			t.Fatalf("serves %q, the old one ended=%v", got, ended)
		}
	}
}

func mustCN(t *testing.T, c *Cert) string {
	t.Helper()
	cur := c.Current()
	leaf, err := x509.ParseCertificate(cur.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.Subject.CommonName
}

func TestHalfARenewalIsQuietAtTheFirstLook(t *testing.T) {
	r := newRig(t)
	r.put(spec{till: 10})
	c := r.cert(nil)
	cert, key := r.issue(spec{till: 20})
	r.write(r.certFile, cert) // the key of the old pair is still there
	c.Look()
	if r.lines() != "" {
		t.Fatalf("the first look: %s", r.lines())
	}
	c.Look()
	if strings.Count(r.lines(), "can't be read again") != 1 {
		t.Fatalf("the second look: %s", r.lines())
	}
	r.write(r.keyFile, key)
	c.Look()
	r.until(c, 20)
}

func TestAMissingFileKeepsTheOldOne(t *testing.T) {
	r := newRig(t)
	r.put(spec{till: 10})
	c := r.cert(nil)
	if err := os.Remove(r.keyFile); err != nil {
		t.Fatal(err)
	}
	c.Look()
	c.Look()
	if r.until(c, 10); !c.Refused() || strings.Count(r.lines(), "can't be read again") != 1 {
		t.Fatal(r.lines())
	}
}

func TestTheSameFaultIsSaidOnce(t *testing.T) {
	r := newRig(t)
	r.put(spec{till: 10})
	c := r.cert(nil)
	r.write(r.certFile, []byte("x"))
	for range 10 {
		c.Look()
	}
	if strings.Count(r.lines(), "\n") != 0 || r.lines() == "" {
		t.Fatalf("a fault said more than once: %s", r.lines())
	}
	// A refusal of a good file is said once as well, at the first look.
	r.clear()
	r.put(spec{from: -5, till: -1})
	for range 10 {
		c.Look()
	}
	if strings.Count(r.lines(), "\n") != 0 || r.lines() == "" {
		t.Fatalf("a refusal said more than once: %s", r.lines())
	}
}

func TestGetAndLookDoNotRace(t *testing.T) {
	r := newRig(t)
	r.put(spec{till: 10})
	c := r.cert(nil)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if got, err := c.Get(&tls.ClientHelloInfo{}); err != nil || got == nil {
					t.Error("no certificate")
					return
				}
				if got, err := c.GetClient(&tls.CertificateRequestInfo{}); err != nil || got == nil {
					t.Error("no client certificate")
					return
				}
				c.NotAfter()
				c.Refused()
			}
		}()
	}
	for i := 1; i <= 20; i++ {
		r.put(spec{till: 10 + i})
		c.Look()
	}
	close(stop)
	wg.Wait()
	r.until(c, 30)
}

func TestKeepsNamesIgnoresCaseAndOrder(t *testing.T) {
	old := &x509.Certificate{DNSNames: []string{"B.example", "a.example"}}
	if err := KeepsNames(old, &x509.Certificate{DNSNames: []string{"a.EXAMPLE", "b.example", "c.example"}}); err != nil {
		t.Fatal(err)
	}
	err := KeepsNames(old, &x509.Certificate{DNSNames: []string{"a.example"}})
	if err == nil || !strings.Contains(err.Error(), "B.example") {
		t.Fatalf("%v", err)
	}
	if err := KeepsNames(&x509.Certificate{}, &x509.Certificate{}); err != nil {
		t.Fatal(err)
	}
	if err := KeepsUser(&x509.Certificate{}, &x509.Certificate{}); err != nil {
		t.Fatal(err)
	}
	if err := KeepsUser(old, old); err != nil {
		t.Fatal(err)
	}
}
