package certstatus

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/crypto/ocsp"

	"github.com/blanketfish/port49/internal/testpki"
)

// told records OnOCSPRevoked's calls.
type told struct {
	mu    sync.Mutex
	calls []string
}

func (w *told) record(cert *x509.Certificate, res Result) {
	w.mu.Lock()
	w.calls = append(w.calls, cert.SerialNumber.Text(16)+"|"+res.Name)
	w.mu.Unlock()
}

func (w *told) all() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.calls...)
}

func (w *told) waitFor(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(w.all()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("told %v, want %d calls", w.all(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func revokedAnswer(r *responder) {
	r.ans.status, r.ans.revokedAt, r.ans.reason = ocsp.Revoked, t0.Add(-time.Minute), ocsp.KeyCompromise
}

func TestRecheck(t *testing.T) {
	ctx := context.Background()
	ca := newCA(t, "issuing CA")
	user := leaf(t, ca, 100)

	// The kept answer is fresh and good; the responder has since revoked.
	t.Run("asks although a kept answer is fresh, and tells the revocation", func(t *testing.T) {
		resp := newResponder(t, ca)
		c, _ := ocspChecker(t, OCSPConfig{Responder: resp.URL})
		w := &told{}
		c.OnOCSPRevoked(w.record)
		if r := check(t, c, user, ca.Cert); r.Verdict != Good {
			t.Fatalf("%+v, want good", r)
		}
		resp.set(func(r *responder) { revokedAnswer(r) })
		r := c.Recheck(ctx, user, ca.Cert)
		if r.Verdict != Revoked || r.Hold || r.Source != "ocsp" {
			t.Fatalf("Recheck = %+v, want revoked by ocsp", r)
		}
		if got := w.all(); len(got) != 0 {
			t.Errorf("told %v, want nothing: the pass queues what it finds", got)
		}
		if r := check(t, c, user, ca.Cert); r.Verdict != Revoked {
			t.Errorf("a later bind: %+v, want the kept revoked answer", r)
		}
		if resp.count() != 2 {
			t.Errorf("calls = %d, want 2 (the check, the recheck)", resp.count())
		}
	})

	// A recheck that is good keeps serving binds and refreshes the answer.
	t.Run("a good answer renews the kept one", func(t *testing.T) {
		resp := newResponder(t, ca)
		c, clk := ocspChecker(t, OCSPConfig{Responder: resp.URL})
		check(t, c, user, ca.Cert)
		clk.advance(25 * time.Minute)
		resp.set(func(r *responder) { r.ans.this, r.ans.next = clk.now(), clk.now().Add(30*time.Minute) })
		if r := c.Recheck(ctx, user, ca.Cert); r.Verdict != Good {
			t.Fatalf("Recheck = %+v, want good", r)
		}
		clk.advance(10 * time.Minute) // the first answer's life is over; the renewed one's is not
		if check(t, c, user, ca.Cert); resp.count() != 2 {
			t.Errorf("calls = %d, want 2: the renewed answer serves the bind", resp.count())
		}
	})

	// Only a verified revoked ends anything: every other answer leaves the
	// kept one in place and tells nobody, with a responder that answers
	// nothing, too slowly, wrongly, with an old answer, or "unknown".
	for _, tc := range []struct {
		name string
		set  func(r *responder)
		want string
	}{
		{"down", func(r *responder) { r.status = http.StatusServiceUnavailable }, "503"},
		{"an error page", func(r *responder) { r.status = http.StatusInternalServerError }, "500"},
		{"garbage", func(r *responder) { r.ans.garbage = true }, "does not parse"},
		{"unauthorized", func(r *responder) { r.ans.unauth = true }, "unauthorized"},
		{"try later", func(r *responder) {
			r.raw = "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: 5\r\n\r\n" + string(ocsp.TryLaterErrorResponse)
		}, "try later"},
		{"unknown", func(r *responder) { r.ans.status = ocsp.Unknown }, "unknown"},
		{"a replayed old answer", func(r *responder) {
			revokedAnswer(r)
			r.ans.this, r.ans.next = t0.Add(-2*time.Hour), t0.Add(-time.Hour)
		}, "past its next update"},
		{"an answer dated in the future", func(r *responder) {
			revokedAnswer(r)
			r.ans.this, r.ans.next = t0.Add(time.Hour), t0.Add(2*time.Hour)
		}, "in the future"},
		{"another certificate's", func(r *responder) {
			revokedAnswer(r)
			r.ans.serial = new(big.Int).Add(user.SerialNumber, big.NewInt(1))
		}, "another certificate"},
		{"signed by a stranger", func(r *responder) {
			stranger := newCA(t, "issuing CA")
			revokedAnswer(r)
			r.ans.signerCert, r.ans.signerKey = stranger.Cert, stranger.Key
		}, "does not verify"},
	} {
		t.Run("does not end a session when the responder is "+tc.name, func(t *testing.T) {
			resp := newResponder(t, ca)
			c, _ := ocspChecker(t, OCSPConfig{Responder: resp.URL})
			w := &told{}
			c.OnOCSPRevoked(w.record)
			check(t, c, user, ca.Cert)
			resp.set(tc.set)
			r := c.Recheck(ctx, user, ca.Cert)
			if r.Verdict != Unknown || !strings.Contains(r.Detail, tc.want) {
				t.Fatalf("Recheck = %+v, want unknown mentioning %q", r, tc.want)
			}
			if got := w.all(); len(got) != 0 {
				t.Errorf("told %v, want nothing", got)
			}
			if got := testutil.ToFloat64(c.m.CertStatusUnavailable.WithLabelValues("broker")); (got > 0) != r.Failed {
				t.Errorf("port49_cert_status_unavailable_total = %v for Failed = %v: only a failed question counts", got, r.Failed)
			}
			if want := tc.name != "unknown" && tc.name != "unauthorized"; r.Failed != want {
				t.Errorf("Failed = %v, want %v: only an answer that says this responder does not know the certificate is not a failure", r.Failed, want)
			}
			if r := check(t, c, user, ca.Cert); r.Verdict != Good {
				t.Errorf("the kept answer after it: %+v, want good", r)
			}
		})
	}

	t.Run("does not end a session when the responder is slow", func(t *testing.T) {
		resp := newResponder(t, ca)
		c, _ := ocspChecker(t, OCSPConfig{Responder: resp.URL, Timeout: 100 * time.Millisecond})
		w := &told{}
		c.OnOCSPRevoked(w.record)
		check(t, c, user, ca.Cert)
		gate := make(chan struct{})
		defer close(gate)
		resp.set(func(r *responder) { revokedAnswer(r); r.gate = gate })
		if r := c.Recheck(ctx, user, ca.Cert); r.Verdict != Unknown {
			t.Fatalf("Recheck = %+v, want unknown", r)
		}
		if got := w.all(); len(got) != 0 {
			t.Errorf("told %v, want nothing", got)
		}
	})

	t.Run("a hold is not told", func(t *testing.T) {
		resp := newResponder(t, ca)
		c, _ := ocspChecker(t, OCSPConfig{Responder: resp.URL})
		w := &told{}
		c.OnOCSPRevoked(w.record)
		resp.set(func(r *responder) { revokedAnswer(r); r.ans.reason = ocsp.CertificateHold })
		r := c.Recheck(ctx, user, ca.Cert)
		if r.Verdict != Revoked || !r.Hold {
			t.Fatalf("Recheck = %+v, want a hold", r)
		}
		if got := w.all(); len(got) != 0 {
			t.Errorf("told %v, want nothing for a hold", got)
		}
		// Then the CA revokes for good: told.
		resp.set(func(r *responder) { r.ans.reason = ocsp.KeyCompromise })
		if r := c.Recheck(ctx, user, ca.Cert); r.Verdict != Revoked || r.Hold {
			t.Fatalf("Recheck = %+v, want revoked", r)
		}
	})

	// A request waits on its question and gets the refusal first; the
	// revocation is queued by the caller after it (decision 33).
	t.Run("a question a request waits on is not told", func(t *testing.T) {
		resp := newResponder(t, ca)
		c, _ := ocspChecker(t, OCSPConfig{Responder: resp.URL})
		w := &told{}
		c.OnOCSPRevoked(w.record)
		resp.set(func(r *responder) { revokedAnswer(r) })
		if r := check(t, c, user, ca.Cert); r.Verdict != Revoked {
			t.Fatalf("%+v, want revoked", r)
		}
		time.Sleep(50 * time.Millisecond)
		if got := w.all(); len(got) != 0 {
			t.Errorf("told %v, want nothing for a question a request waited on", got)
		}
	})

	// The only request that waited hung up: nobody is answering first, so the
	// question's "revoked" is told after all.
	t.Run("a question whose only waiter gave up is told", func(t *testing.T) {
		resp := newResponder(t, ca)
		c, _ := ocspChecker(t, OCSPConfig{Responder: resp.URL, Timeout: 5 * time.Second})
		w := &told{}
		c.OnOCSPRevoked(w.record)
		gate := make(chan struct{})
		resp.set(func(r *responder) { revokedAnswer(r); r.gate = gate })
		cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		c.Check(cctx, []*x509.Certificate{user, ca.Cert})
		close(gate)
		w.waitFor(t, 1)
	})

	t.Run("a question cut off by the end of the pass is no failure", func(t *testing.T) {
		resp := newResponder(t, ca)
		c, _ := ocspChecker(t, OCSPConfig{Responder: resp.URL})
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		before := testutil.ToFloat64(c.m.CertStatusUnavailable.WithLabelValues(c.component()))
		if r := c.Recheck(cctx, user, ca.Cert); r.Failed {
			t.Errorf("Recheck = %+v, want not failed", r)
		}
		if after := testutil.ToFloat64(c.m.CertStatusUnavailable.WithLabelValues(c.component())); after != before {
			t.Errorf("unavailable counted %v -> %v", before, after)
		}
	})

	t.Run("a certificate a list covers is answered by the list alone", func(t *testing.T) {
		resp := newResponder(t, ca)
		srv := newCRLServer(t)
		c, _, _ := newChecker(t, Config{OCSP: &OCSPConfig{Responder: resp.URL, Timeout: 2 * time.Second},
			CRLs: []CRLSource{{Name: "issuing", URL: srv.URL + "/crl", Issuer: ca.Cert}}, RefreshInterval: 10 * time.Minute,
			StateDir: stateDir(t)}, newClock())
		if _, ok := c.CoveredByCRL(user, ca.Cert); ok {
			t.Fatal("covered before any list is loaded")
		}
		srv.serve(signCRL(t, ca, crlSpec{number: 1}), 200)
		if errs := c.LoadAll(ctx); len(errs) > 0 {
			t.Fatal(errs)
		}
		if r, ok := c.CoveredByCRL(user, ca.Cert); !ok || r.Verdict != Good || r.Source != "crl" {
			t.Errorf("CoveredByCRL = %+v, %v", r, ok)
		}
		if resp.count() != 0 {
			t.Errorf("the responder was asked %d times", resp.count())
		}
	})

	// Finding 2: a "revoked" that arrives from the checker's own background
	// question is passed on, not only held in memory.
	t.Run("a revoked answer that arrives in the background is told", func(t *testing.T) {
		resp := newResponder(t, ca)
		c, clk := ocspChecker(t, OCSPConfig{Responder: resp.URL})
		w := &told{}
		c.OnOCSPRevoked(w.record)
		check(t, c, user, ca.Cert)
		resp.set(func(r *responder) { revokedAnswer(r) })
		clk.advance(16 * time.Minute) // past half of the answer's life
		resp.set(func(r *responder) { r.ans.this, r.ans.next = clk.now(), clk.now().Add(30*time.Minute) })
		if r := c.CheckCached([]*x509.Certificate{user, ca.Cert}); r.Verdict != Good {
			t.Fatalf("the cached read: %+v, want the kept good", r)
		}
		w.waitFor(t, 1)
	})

	t.Run("a certificate a fresh CRL covers is not asked", func(t *testing.T) {
		resp := newResponder(t, ca)
		srv := newCRLServer(t)
		clk := newClock()
		c, _, _ := newChecker(t, Config{OCSP: &OCSPConfig{Responder: resp.URL, Timeout: 2 * time.Second},
			CRLs: []CRLSource{{Name: "issuing", URL: srv.URL + "/crl", Issuer: ca.Cert}}, RefreshInterval: 10 * time.Minute,
			StateDir: stateDir(t)}, clk)
		srv.serve(signCRL(t, ca, crlSpec{number: 1}), 200)
		if errs := c.LoadAll(ctx); len(errs) > 0 {
			t.Fatal(errs)
		}
		if r := c.Recheck(ctx, user, ca.Cert); r.Verdict != Good || r.Source != "crl" {
			t.Fatalf("Recheck = %+v, want good from the crl", r)
		}
		if resp.count() != 0 {
			t.Errorf("the responder was asked %d times, want 0", resp.count())
		}
	})

	t.Run("no responder is asked that the configuration does not name", func(t *testing.T) {
		resp := newResponder(t, ca)
		other := newResponder(t, ca)
		withAIA := leafWithOCSP(t, ca, 101, other.URL)
		c, _ := ocspChecker(t, OCSPConfig{Responder: resp.URL, UseAIA: true})
		c.Recheck(ctx, withAIA, ca.Cert)
		if other.count() != 0 || resp.count() != 1 {
			t.Errorf("asked the configured %d times and the certificate's %d times, want 1 and 0", resp.count(), other.count())
		}
		c2, _ := ocspChecker(t, OCSPConfig{UseAIA: false})
		if r := c2.Recheck(ctx, withAIA, ca.Cert); r.Verdict != Unknown || r.Failed || other.count() != 0 {
			t.Errorf("no configured responder and no use_aia: %+v, asked %d", r, other.count())
		}
	})
}

func TestTryLaterWording(t *testing.T) {
	ca := newCA(t, "issuing CA")
	user := leaf(t, ca, 100)
	resp := newResponder(t, ca)
	resp.set(func(r *responder) {
		r.raw = "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: 5\r\n\r\n" + string(ocsp.TryLaterErrorResponse)
	})
	c, _ := ocspChecker(t, OCSPConfig{Responder: resp.URL})
	r := check(t, c, user, ca.Cert)
	if r.Verdict != Unknown || !strings.Contains(r.Detail, "answered try later") || strings.Contains(r.Detail, "does not parse") {
		t.Errorf("%+v, want unknown saying the responder answered try later", r)
	}
}

// leafWithOCSP is a certificate of ca whose AIA names url.
func leafWithOCSP(t *testing.T, ca *testpki.CA, serial int64, url string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return sign(t, ca, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "aia user"},
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour), OCSPServer: []string{url}}, key)
}

// The question goes where the configuration or the certificate says and
// nowhere else, and keeps today's limits: no redirect, 1 MiB.
func TestRecheckKeepsTheLimitsOfAnyOtherQuestion(t *testing.T) {
	ctx := context.Background()
	ca := newCA(t, "issuing CA")
	user := leaf(t, ca, 100)
	elsewhere := newResponder(t, ca)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	c, _ := ocspChecker(t, OCSPConfig{Responder: redirect.URL})
	if r := c.Recheck(ctx, user, ca.Cert); r.Verdict != Unknown || !r.Failed || elsewhere.count() != 0 {
		t.Errorf("a redirect: %+v, the other responder was asked %d times", r, elsewhere.count())
	}
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(bytes.Repeat([]byte{0x30}, 2<<20))
	}))
	defer big.Close()
	c2, _ := ocspChecker(t, OCSPConfig{Responder: big.URL})
	if r := c2.Recheck(ctx, user, ca.Cert); r.Verdict != Unknown || !r.Failed {
		t.Errorf("an oversized answer: %+v", r)
	}
}
