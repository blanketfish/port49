// Package mfatouch is what a hardware_key_touch proof is made of, shared by the
// agent and the agentless workload client (plan 9c, decision 45 rulings 12–14):
// the attestation chain read off the token, the signature over the challenge
// and the connection's exporter value, and the one POST /v1/mfa that is sent
// on the connection that value came from or not at all.
package mfatouch

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"

	"github.com/blanketfish/port49/internal/broker/api"
)

// ErrConnectionChanged is a touch made over a connection that was replaced
// before the post.
var ErrConnectionChanged = errors.New("the connection changed during the touch; run it again")

// Certificates is a key whose token lists its certificate objects
// (pkcs11.Signer): the attestations among them.
type Certificates interface {
	Certificates() ([]*x509.Certificate, error)
}

// ErrNoAttestation is a token that does not show the attestations the proof
// carries. Provisional on L60: what a YubiKey lists through libykcs11 is
// measured there.
var ErrNoAttestation = errors.New("your token does not show its attestation certificates")

// Chain is the proof's attestation chain, base64url DER, in the order the
// broker reads: the slot attestation whose key is the touch key's, the device
// (f9) certificate that signed it, and the slot attestation whose key is the
// session key's. Any missing is ErrNoAttestation. A slot attestation is a
// certificate with the slot's key that a device certificate on the token
// signed, never just the first with that key: a slot can hold its own
// certificate beside its attestation, with the same key (final review I1).
// The certificates are the token's own statement; the broker verifies them
// against the operator's roots, and nothing here trusts them.
func Chain(certs []*x509.Certificate, touch, session crypto.PublicKey) ([]string, error) {
	for _, device := range certs {
		touchAtt := issuedBy(certs, device, touch)
		sessionAtt := issuedBy(certs, device, session)
		if touchAtt == nil || sessionAtt == nil {
			continue
		}
		enc := base64.RawURLEncoding
		return []string{enc.EncodeToString(touchAtt.Raw), enc.EncodeToString(device.Raw), enc.EncodeToString(sessionAtt.Raw)}, nil
	}
	return nil, ErrNoAttestation
}

// issuedBy is the certificate in certs, other than device, whose key is key and
// whose signature device made. The signature is checked directly, as
// pivattest.Verify does: some f9 certificates carry no basic constraints.
func issuedBy(certs []*x509.Certificate, device *x509.Certificate, key crypto.PublicKey) *x509.Certificate {
	for _, c := range certs {
		if c == device || !sameKey(c.PublicKey, key) || !bytes.Equal(c.RawIssuer, device.RawSubject) {
			continue
		}
		if device.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil {
			return c
		}
	}
	return nil
}

func sameKey(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// Challenge decodes a challenge as the broker issues it: base64url, 32 bytes.
func Challenge(s string) ([]byte, error) {
	ch, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(ch) != api.MFAChallengeLen {
		return nil, errors.New("the challenge is not one this broker issues")
	}
	return ch, nil
}

// Exporter is the connection's exporter value for a touch proof.
func Exporter(cs tls.ConnectionState) ([]byte, error) {
	return exporter(cs, api.MFAExporterLabel)
}

// AdminExporter is the connection's exporter value for an admin proof.
func AdminExporter(cs tls.ConnectionState) ([]byte, error) {
	return exporter(cs, api.AdminExporterLabel)
}

// IssueExporter is the connection's exporter value for the touch that a
// certificate's request carries (spec §13 decision 77).
func IssueExporter(cs tls.ConnectionState) ([]byte, error) {
	return exporter(cs, api.IssueExporterLabel)
}

func exporter(cs tls.ConnectionState, label string) ([]byte, error) {
	ekm, err := cs.ExportKeyingMaterial(label, nil, 32)
	if err != nil {
		return nil, fmt.Errorf("the connection's exporter value: %w", err)
	}
	return ekm, nil
}

// Sign is the touch key's signature over api.MFAMessage(challenge, ekm), as
// the broker verifies it: the key's touch, up to the token's timeout, happens
// inside. The caller holds no connection across it.
func Sign(touch crypto.Signer, challenge, ekm []byte) ([]byte, error) {
	return api.SignRefresh(touch, api.MFAMessage(challenge, ekm))
}

// SignAdmin is the touch key's signature over api.AdminMessage for one admin
// request, as the broker verifies it: the challenge, the request's own hash
// (api.AdminRequestSHA256) and the connection's admin exporter value. The
// touch happens inside; the caller holds no connection across it.
func SignAdmin(touch crypto.Signer, challenge []byte, request [32]byte, ekm []byte) ([]byte, error) {
	return api.SignRefresh(touch, api.AdminMessage(challenge, request, ekm))
}

// SignIssue is the touch key's signature over api.IssueMessage for one
// certificate request, as the broker verifies it: the SHA-256 of the request's
// CSR and the connection's issue exporter value. The touch happens inside; the
// caller holds no connection across it other than the one ekm came from.
func SignIssue(touch crypto.Signer, csrSHA256 [32]byte, ekm []byte) ([]byte, error) {
	return api.SignRefresh(touch, api.IssueMessage(csrSHA256, ekm))
}

// AdminHeader is the Port49-Admin-Proof header's value for a signed
// challenge: base64url of the proof's JSON.
func AdminHeader(challenge string, sig []byte, chain []string) (string, error) {
	raw, err := json.Marshal(api.AdminProof{Challenge: challenge, Signature: base64.RawURLEncoding.EncodeToString(sig),
		Attestation: chain})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// Request is POST /v1/mfa's body for a touch proof.
func Request(challenge string, sig []byte, chain []string) ([]byte, error) {
	return json.Marshal(api.MFAProofRequest{Challenge: challenge, Method: "hardware_key_touch",
		Signature: base64.RawURLEncoding.EncodeToString(sig), Attestation: chain})
}

// Post sends body to url on client's connection, and only if that connection's
// exporter value is ekm, the one the signature covers: the exporter value is
// read as the connection is taken, and a request whose connection is not the
// one signed over is cut before its body is written and answered with
// ErrConnectionChanged, so the broker records no refused proof for a
// signature that could never verify (re-review R6). do sends the request: the
// agent's own (which adds its session header) or a workload's client.Do. It
// must refuse redirects (NoRedirect): a proof is posted to the broker named
// and nowhere else. state reads a TLS state off a connection the client
// dialed.
func Post(ctx context.Context, do func(*http.Request) (*http.Response, error), url string, body, ekm []byte,
	state func(net.Conn) (tls.ConnectionState, bool)) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return post(ctx, do, req, Exporter, body, ekm, state)
}

// PostRequest is Post for a request the caller built: its method, URL and
// headers are sent as they are, under Post's connection rule. A request that
// carries api.AdminProofHeader is an admin call, and ekm is then the
// connection's exporter value under api.AdminExporterLabel; any other is held
// to the per-login value, as Post is. So a value of the other label is a
// connection that changed, and nothing is sent. req's own body is replaced by
// body.
func PostRequest(ctx context.Context, do func(*http.Request) (*http.Response, error), req *http.Request, body, ekm []byte,
	state func(net.Conn) (tls.ConnectionState, bool)) (*http.Response, error) {
	of := Exporter
	if req.Header.Get(api.AdminProofHeader) != "" {
		of = AdminExporter
	}
	return post(ctx, do, req, of, body, ekm, state)
}

// PostIssue is PostRequest for a certificate request: req's method, URL and
// headers are sent as they are, and body goes only on a connection whose
// exporter value under api.IssueExporterLabel is ekm, the one the touch signed.
// Any other connection, and a value of another label, sends nothing and answers
// ErrConnectionChanged.
func PostIssue(ctx context.Context, do func(*http.Request) (*http.Response, error), req *http.Request, body, ekm []byte,
	state func(net.Conn) (tls.ConnectionState, bool)) (*http.Response, error) {
	return post(ctx, do, req, IssueExporter, body, ekm, state)
}

func post(ctx context.Context, do func(*http.Request) (*http.Response, error), req *http.Request,
	of func(tls.ConnectionState) ([]byte, error), body, ekm []byte,
	state func(net.Conn) (tls.ConnectionState, bool)) (*http.Response, error) {
	var changed, ok atomic.Bool
	// The last connection the transport took is the one the body goes on.
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		match := false
		if cs, has := state(i.Conn); has {
			now, err := of(cs)
			match = err == nil && bytes.Equal(now, ekm)
		}
		ok.Store(match)
		changed.Store(!match)
	}}
	req = req.Clone(httptrace.WithClientTrace(ctx, trace))
	req.Body = io.NopCloser(&gatedBody{r: bytes.NewReader(body), ok: &ok})
	req.GetBody = nil
	req.ContentLength = int64(len(body))
	resp, err := do(req)
	if changed.Load() {
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		return nil, ErrConnectionChanged
	}
	return resp, err
}

// NoRedirect is an http.Client's CheckRedirect that refuses to follow one: the
// 3xx is the answer, and it is not a 200.
func NoRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// gatedBody gives no byte of the proof until the connection it will travel on
// is known to be the one signed over.
type gatedBody struct {
	r  io.Reader
	ok *atomic.Bool
}

func (g *gatedBody) Read(p []byte) (int, error) {
	if !g.ok.Load() {
		return 0, ErrConnectionChanged
	}
	return g.r.Read(p)
}
