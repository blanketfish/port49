// Package ocsptest is an OCSP responder for a CA of testpki, listening in the
// test's own process: it signs a good, revoked or unknown answer for a serial,
// and can be made to fail in each way a real responder does. It is a test
// helper; nothing shipping imports it.
package ocsptest

import (
	"bytes"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/blanketfish/port49/internal/testpki"
)

// Mode is how the responder answers.
type Mode int

const (
	Up        Mode = iota // signed answers
	Down                  // HTTP 503
	Hang                  // never answers, until Release or the caller gives up
	Garbage               // 200 with a body that is no OCSP response
	TryLater              // the RFC 6960 tryLater response
	Unauth                // the RFC 6960 unauthorized response
	Unknown               // a signed answer of "unknown" for every serial
	Replay                // the first signed answer it gave for each serial, again
	WrongSign             // answers signed by another key
)

// Responder answers for one CA.
type Responder struct {
	URL string
	ca  *testpki.CA

	mu       sync.Mutex
	mode     Mode
	revoked  map[string]ocsp.Response // by serial text
	kept     map[string][]byte        // the answers Replay gives
	calls    int
	open     int
	maxOpen  int
	validity time.Duration
	gate     chan struct{}
	stranger *testpki.CA
	srv      *httptest.Server
}

// New starts a responder for ca that closes with the test. Its answers are
// valid for validity (30 minutes when zero).
func New(t testing.TB, ca *testpki.CA, validity time.Duration) *Responder {
	t.Helper()
	if validity == 0 {
		validity = 30 * time.Minute
	}
	r := &Responder{ca: ca, revoked: map[string]ocsp.Response{}, kept: map[string][]byte{}, validity: validity,
		gate: make(chan struct{})}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	r.URL = r.srv.URL
	t.Cleanup(func() { r.Release(); r.srv.Close() })
	return r
}

// SetMode changes how the responder answers from the next question on.
func (r *Responder) SetMode(m Mode) {
	r.mu.Lock()
	r.mode = m
	r.mu.Unlock()
}

// Revoke makes the responder answer revoked for serial, at instant at; hold
// makes it a certificateHold rather than a key compromise.
func (r *Responder) Revoke(serial *big.Int, at time.Time, hold bool) {
	reason := ocsp.KeyCompromise
	if hold {
		reason = ocsp.CertificateHold
	}
	r.mu.Lock()
	r.revoked[serial.Text(16)] = ocsp.Response{Status: ocsp.Revoked, RevokedAt: at, RevocationReason: reason}
	r.mu.Unlock()
}

// Unrevoke makes the responder answer good for serial again.
func (r *Responder) Unrevoke(serial *big.Int) {
	r.mu.Lock()
	delete(r.revoked, serial.Text(16))
	r.mu.Unlock()
}

// Calls is how many questions came in, and MaxOpen the most that were open at once.
func (r *Responder) Calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *Responder) MaxOpen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.maxOpen
}

// Release lets every hanging question go.
func (r *Responder) Release() {
	r.mu.Lock()
	select {
	case <-r.gate:
	default:
		close(r.gate)
	}
	r.mu.Unlock()
}

func (r *Responder) serve(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	q, err := ocsp.ParseRequest(body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	r.calls++
	r.open++
	r.maxOpen = max(r.maxOpen, r.open)
	mode, gate := r.mode, r.gate
	r.mu.Unlock()
	defer func() { r.mu.Lock(); r.open--; r.mu.Unlock() }()
	ser := q.SerialNumber.Text(16)
	w.Header().Set("Content-Type", "application/ocsp-response")
	switch mode {
	case Down:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	case Hang:
		select {
		case <-gate:
		case <-req.Context().Done():
		}
		return
	case Garbage:
		_, _ = w.Write([]byte("not an OCSP response"))
		return
	case TryLater:
		_, _ = w.Write(ocsp.TryLaterErrorResponse)
		return
	case Unauth:
		_, _ = w.Write(ocsp.UnauthorizedErrorResponse)
		return
	case Replay:
		r.mu.Lock()
		old, ok := r.kept[ser]
		r.mu.Unlock()
		if ok {
			_, _ = w.Write(old)
			return
		}
	}
	tmpl := ocsp.Response{Status: ocsp.Good, SerialNumber: q.SerialNumber, ThisUpdate: time.Now().Add(-time.Minute).Truncate(time.Second),
		NextUpdate: time.Now().Add(r.validity).Truncate(time.Second), IssuerHash: q.HashAlgorithm}
	r.mu.Lock()
	if rv, ok := r.revoked[ser]; ok {
		tmpl.Status, tmpl.RevokedAt, tmpl.RevocationReason = ocsp.Revoked, rv.RevokedAt, rv.RevocationReason
	}
	r.mu.Unlock()
	if mode == Unknown {
		tmpl.Status = ocsp.Unknown
	}
	signer, key := r.ca, r.ca.Key
	if mode == WrongSign {
		r.mu.Lock()
		if r.stranger == nil {
			r.stranger, _ = testpki.NewCA("a stranger", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		}
		signer, key = r.stranger, r.stranger.Key
		r.mu.Unlock()
	}
	der, err := ocsp.CreateResponse(r.ca.Cert, signer.Cert, tmpl, key)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if mode == Up {
		r.mu.Lock()
		if _, ok := r.kept[ser]; !ok {
			r.kept[ser] = bytes.Clone(der)
		}
		r.mu.Unlock()
	}
	_, _ = w.Write(der)
}
