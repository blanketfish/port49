package broker

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/issuer"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/printsafe"
)

// issueFresh is how long after the provider authenticated the person a
// sign-in may be exchanged for a certificate: the sign-in's own wait
// (oidcclient.SignInWait), so a login is a fresh authentication (decision 43
// ruling 8; R3).
const issueFresh = api.IssueTokenFresh

// issueKey is a sign-in's once-only key: the SHA-256 of what its ID token
// signs, so the store never holds a token. The signature is not part of it.
func issueKey(raw string) string {
	signed := raw
	if i := strings.LastIndexByte(raw, '.'); i >= 0 {
		signed = raw[:i]
	}
	sum := sha256.Sum256([]byte(signed))
	return "issue_token " + hex.EncodeToString(sum[:])
}

// errIssuanceHeld is why a broker answers issuance_unavailable while its
// issuing CA has not been held to the store's record (decision 53 ruling 10).
var errIssuanceHeld = errors.New("issuance is held until the issuing CA is checked against the store's record")

// HoldIssuance makes the broker issue nothing until ReleaseIssuance: a split
// broker whose directory store has not answered cannot check its CA against
// the record there, and a CA nobody has checked issues nothing.
func (b *Broker) HoldIssuance() { b.issueHeld.Store(true) }

// ReleaseIssuance ends HoldIssuance, once the CA has passed the check.
func (b *Broker) ReleaseIssuance() { b.issueHeld.Store(false) }

// canIssue is b.Issuer.CanIssue unless issuance is held.
func (b *Broker) canIssue(sign issuer.SignIn, now time.Time) error {
	if b.issueHeld.Load() {
		return errIssuanceHeld
	}
	return b.Issuer.CanIssue(sign, now, b.certificateLifetime())
}

// issuanceUnavailable answers 503 issuance_unavailable, unrecorded, for the
// CA's fault or the hold. The hold is said once at its start, never here.
func (b *Broker) issuanceUnavailable(w http.ResponseWriter, principal string, err error) {
	b.Metrics.CertificatesIssued.WithLabelValues("unavailable").Inc()
	w.Header().Set("Retry-After", "60")
	if errors.Is(err, errIssuanceHeld) {
		writeError(w, http.StatusServiceUnavailable, "issuance_unavailable", "this broker cannot issue certificates "+
			"yet: it is waiting for its directory store, where its issuing CA is checked; retry shortly")
		return
	}
	b.sayOnce("issuance_unavailable", sayEvery, "issuance: a sign-in of %s was not issued a certificate: %s",
		printsafe.Line(principal, 300), printsafe.Line(err.Error(), 300))
	writeError(w, http.StatusServiceUnavailable, "issuance_unavailable", "this broker cannot issue certificates "+
		"now: its issuing CA is not usable; tell its operator (the broker's log says why)")
}

// certificateLifetime is broker.identity.issuance.certificate_lifetime,
// issuer.DefaultLifetime when unset.
func (b *Broker) certificateLifetime() time.Duration {
	if b.CertificateLifetime > 0 {
		return b.CertificateLifetime
	}
	return issuer.DefaultLifetime
}

// issue is POST /v1/certificate (plan 9b; spec §13 decision 43 rulings
// 8–10): a person's sign-in, its ID token the bearer, exchanged for a
// short-lived client certificate for the key the request's CSR proves and
// the token's nonce names. Each refusal is one issue deny record. A broker
// whose CA cannot issue says so and records nothing: the fault is its own,
// and its start said which.
func (b *Broker) issue(w http.ResponseWriter, r *http.Request) {
	if b.Issuer == nil {
		writeError(w, http.StatusNotFound, "not_issuing", "this broker issues no certificates "+
			"(broker.identity.issuance is not configured); log in with a certificate")
		return
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		b.Metrics.CertificatesIssued.WithLabelValues("refused").Inc()
		b.emit(decision.Record{TS: b.Now(), Event: decision.EventIssue, Verdict: decision.VerdictDeny,
			Reason: decision.TrustDomainUnresolved, Auth: &decision.Auth{Method: "certificate"}})
		writeError(w, http.StatusBadRequest, "bad_request", "a sign-in is exchanged with no client certificate: its "+
			"ID token is the one credential")
		return
	}
	raw, has, berr := bearerOf(r)
	if !has || berr != nil {
		b.Metrics.CertificatesIssued.WithLabelValues("refused").Inc()
		b.emit(decision.Record{TS: b.Now(), Event: decision.EventIssue, Verdict: decision.VerdictDeny,
			Reason: decision.TrustDomainUnresolved, Auth: &decision.Auth{Method: "oidc"}})
		writeError(w, http.StatusUnauthorized, string(decision.TrustDomainUnresolved),
			"a certificate is issued for a sign-in: send its ID token as the bearer (Authorization: Bearer)")
		return
	}
	// The token as any person's (decision 39 rulings 2–6), the marks and the
	// logouts; each refusal is recorded under issue.
	c, ok := b.bearerCaller(w, r, decision.EventIssue, "issued nothing", raw)
	if !ok {
		b.Metrics.CertificatesIssued.WithLabelValues("refused").Inc()
		return
	}
	now := b.Now()
	refuse := func(status int, code, detail string) {
		b.Metrics.CertificatesIssued.WithLabelValues("refused").Inc()
		b.emit(decision.Record{TS: now, Event: decision.EventIssue, Verdict: decision.VerdictDeny,
			Reason: decision.TrustDomainUnresolved, Principal: c.principal, Auth: c.auth()})
		writeError(w, status, code, detail)
	}
	if c.oidc.Domain != oidc.Humans {
		refuse(http.StatusBadRequest, "bad_request", "a workload is issued nothing: a workload presents its own "+
			"certificate or token")
		return
	}
	// Freshness on two clocks (R3): iat − auth_time is the provider's own, so
	// only it can say prompt=login was not honoured; now − iat is the
	// broker's against the provider's, a sign-in that took too long or two
	// clocks that differ, never blamed on the provider's prompt.
	skew, at := b.Identity.Timing.ClockSkew, c.oidc.AuthTime.UTC().Format(time.RFC3339)
	iat := c.oidc.IssuedAt.UTC().Format(time.RFC3339)
	switch {
	case c.oidc.AuthTime.After(c.oidc.IssuedAt.Add(skew)):
		refuse(http.StatusUnauthorized, "sign_in_not_fresh", fmt.Sprintf("your identity provider's token says you "+
			"authenticated at %s, after it issued the token at %s; such a token is no sign-in; run `port49 login` "+
			"again, and if it recurs tell the provider's operator", at, iat))
		return
	case c.oidc.IssuedAt.Sub(c.oidc.AuthTime) > issueFresh+skew:
		refuse(http.StatusUnauthorized, "sign_in_not_fresh", fmt.Sprintf("your identity provider last authenticated "+
			"you at %s, over %s before it issued this sign-in's token at %s: it did not ask you to sign in again "+
			"(prompt=login was not honoured); run `port49 login` again", at, issueFresh, iat))
		return
	case now.Sub(c.oidc.IssuedAt) > issueFresh+skew:
		refuse(http.StatusUnauthorized, "sign_in_not_fresh", fmt.Sprintf("your identity provider issued this "+
			"sign-in's token at %s, over %s before the broker's now (%s): the sign-in took too long, or the "+
			"provider's clock and the broker's differ by more than that; run `port49 login` again, and if it "+
			"recurs tell the broker's operator to check both clocks", iat, issueFresh, now.UTC().Format(time.RFC3339)))
		return
	}
	var req api.IssueRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if derr := decodeOne(dec, &req); derr != nil {
		if b.bodyAbandoned(derr) {
			// The sign-in verified and no touch came with it: the record says that, never a bad credential. Whoever holds the
			// token leaves a trace, so a stolen one can't be tried unseen. The token is unspent.
			b.Metrics.CertificatesIssued.WithLabelValues("refused").Inc()
			b.emit(decision.Record{TS: now, Event: decision.EventIssue, Verdict: decision.VerdictDeny,
				Reason: decision.IssueTouchRequired, Principal: c.principal, Auth: c.auth()})
			writeError(w, http.StatusBadRequest, "bad_request", "the request's body did not arrive")
			return
		}
		refuse(http.StatusBadRequest, "bad_request", `the body is not a certificate request: {"csr": base64url DER}`+trailingNote(derr))
		return
	}
	der, err := base64.RawURLEncoding.DecodeString(req.CSR)
	var csr *x509.CertificateRequest
	if err == nil {
		csr, err = x509.ParseCertificateRequest(der)
	}
	if err == nil {
		err = csr.CheckSignature()
	}
	if err != nil {
		refuse(http.StatusBadRequest, "bad_request", "the CSR does not parse, or its signature is not its key's")
		return
	}
	if why := issuableKey(csr.PublicKey); why != "" {
		refuse(http.StatusBadRequest, "bad_request", why)
		return
	}
	// The touch, before the token is spent or anything else is looked at: a
	// caller with a stolen ID token and no key gets nothing from the store
	// (decision 77 ruling 3).
	touched := false
	switch out, cause, why := b.issueTouch(r, der, csr.PublicKey, req.Touch, now); out {
	case touchNoRoots:
		b.touchUnavailable(w)
		return
	case touchMissing, touchRefused:
		reason, code := decision.IssueTouchRefused, string(decision.IssueTouchRefused)
		var ct *decision.IssueTouch
		if out == touchMissing {
			reason, code = decision.IssueTouchRequired, string(decision.IssueTouchRequired)
		} else {
			ct = &decision.IssueTouch{Why: why}
		}
		b.Metrics.CertificatesIssued.WithLabelValues("refused").Inc()
		b.emit(decision.Record{TS: now, Event: decision.EventIssue, Verdict: decision.VerdictDeny, Reason: reason,
			Principal: c.principal, Auth: c.auth(), IssueTouch: ct})
		writeError(w, http.StatusUnauthorized, code, cause)
		return
	case touchProved:
		touched = true
	}
	if want, err := api.IssuanceNonce(csr.PublicKey); err != nil || c.oidc.Nonce != want {
		refuse(http.StatusUnauthorized, "sign_in_not_bound", "the sign-in's nonce does not name this request's key: "+
			"sign in again with the key you send (`port49 login`)")
		return
	}
	// Whether a certificate can be made, before the sign-in is spent: the
	// person's claims it cannot carry are the person's (a recorded refusal),
	// the CA's own faults the broker's (unrecorded), and either way the token
	// stays unspent.
	sign := issuer.SignIn{Principal: c.principal, Issuer: c.oidc.Issuer, Subject: c.oidc.Subject, Sid: c.oidc.Sid,
		AMR: c.oidc.AMR, ACR: c.oidc.ACR, AuthTime: c.oidc.AuthTime, IssuedAt: c.oidc.IssuedAt}
	if err := b.canIssue(sign, now); err != nil {
		if errors.Is(err, issuer.ErrNotCertifiable) {
			refuse(http.StatusUnauthorized, "sign_in_not_certifiable", "your sign-in's principal or claims cannot be "+
				"carried in a certificate; tell the operator")
			return
		}
		b.issuanceUnavailable(w, c.principal, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), holdTimeout)
	defer cancel()
	storeError := func() {
		b.Metrics.CertificatesIssued.WithLabelValues("refused").Inc()
		b.emit(decision.Record{TS: now, Event: decision.EventIssue, Verdict: decision.VerdictDeny,
			Reason: decision.StoreUnavailable, Principal: c.principal, Auth: c.auth()})
		writeError(w, http.StatusServiceUnavailable, string(decision.StoreUnavailable),
			"the broker could not record your sign-in, so it issued nothing; run `port49 login` again")
	}
	// The hash of the whole token is recorded and checked too, and that of the
	// token with the other form of its ECDSA signature.
	keys := []string{issueKey(raw), legacyIssueKey(raw)}
	if other := otherSignature(raw); other != "" {
		keys = append(keys, legacyIssueKey(other))
	}
	for _, key := range keys {
		switch first, err := b.Store.PutOnce(ctx, key, nil, b.Identity.Timing.MaxTokenAge); {
		case err != nil:
			storeError()
			return
		case !first:
			refuse(http.StatusUnauthorized, "sign_in_spent", "this sign-in was exchanged for a certificate already; run "+
				"`port49 login` to sign in again")
			return
		}
	}
	// The owner record first, as a mint writes it (decision 39 ruling 11): a
	// logout that lands before the certificate's first mint finds the
	// principal by it.
	if err := b.noteOwner(ctx, *c.oidc); err != nil {
		storeError()
		return
	}
	b.issueTouched(w, now, csr.PublicKey, sign, c.auth(), nil, touched)
}

// bodyAbandoned says, and counts, that a request's body never arrived: with require_hardware_key_touch on, a
// missed touch, a cancelled login or a dropped connection ends the body after the headers. It is not a bad
// credential: with an OIDC sign-in, whose bearer verified, the caller records issue_touch_required; with a directory password nobody
// is named yet and there is no record. A body that arrived and is wrong is not this.
func (b *Broker) bodyAbandoned(err error) bool {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	var big *http.MaxBytesError
	var ne net.Error
	if !b.RequireHardwareKeyTouch || errors.As(err, &syn) || errors.As(err, &typ) || errors.As(err, &big) ||
		errors.Is(err, errTrailingData) {
		return false
	}
	if !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne)) {
		return false
	}
	b.Metrics.IssueTouch.WithLabelValues("abandoned", "none").Inc()
	return true
}

// touchOutcome is what judging a certificate request's touch came to (spec §13
// decision 77).
type touchOutcome int

const (
	// touchNotNeeded: the setting is off; any proof sent is ignored.
	touchNotNeeded touchOutcome = iota
	// touchProved: the proof verified for this request on this connection.
	touchProved
	// touchMissing: a proof is needed and none came (issue_touch_required).
	touchMissing
	// touchRefused: a proof came and does not verify (issue_touch_refused).
	touchRefused
	// touchNoRoots: no attestation roots are in force, so none can be judged:
	// the broker issues nothing.
	touchNoRoots
)

const touchNeededWords = "this broker issues a certificate only with a touch of your security key: plug the key in and " +
	"run `port49 login` again; if it is not set up for port49 yet, run `port49 hwkey setup` first; if you have done " +
	"that, update port49, because an older one cannot send the touch"

// issueTouch judges the touch a certificate request carries, before anything
// is spent, counted or asked of the directory (decision 77 rulings 2 and 3).
// csrDER is the request's CSR as sent, pub its key. The touch key signed
// IssueMessage over the SHA-256 of that CSR and this connection's exporter
// value under IssueExporterLabel, and the sign-in slot holds pub: the
// certificate's key lives on the key that was touched. The roots are the
// operator's alone. cause is for the API answer and may quote the caller; why
// is the fixed word the record carries instead (issue_touch.why).
func (b *Broker) issueTouch(r *http.Request, csrDER []byte, pub crypto.PublicKey, touch *api.IssueTouch,
	now time.Time) (out touchOutcome, cause, why string) {
	out, cause, why = b.judgeTouch(r, csrDER, pub, touch, now)
	switch out {
	case touchProved:
		b.Metrics.IssueTouch.WithLabelValues("proved", "none").Inc()
	case touchMissing:
		b.Metrics.IssueTouch.WithLabelValues("required", "none").Inc()
	case touchRefused:
		b.Metrics.IssueTouch.WithLabelValues("refused", why).Inc()
	case touchNoRoots:
		b.Metrics.IssueTouch.WithLabelValues("unavailable", "none").Inc()
	}
	return out, cause, why
}

// judgeTouch is issueTouch's judgement, before it is counted.
func (b *Broker) judgeTouch(r *http.Request, csrDER []byte, pub crypto.PublicKey, touch *api.IssueTouch,
	now time.Time) (out touchOutcome, cause, why string) {
	if !b.RequireHardwareKeyTouch {
		return touchNotNeeded, "", ""
	}
	if !b.mfaTouch() {
		return touchNoRoots, "", ""
	}
	if touch == nil {
		return touchMissing, touchNeededWords, ""
	}
	p, cause := parseTouch(api.MFAProofRequest{Signature: touch.Signature, Attestation: touch.Attestation})
	if cause != "" {
		return touchRefused, cause, "malformed_proof"
	}
	sha := sha256.Sum256(csrDER)
	if cause, why := b.verifyTouchFor(r, p, api.IssueExporterLabel, func(ekm []byte) []byte {
		return api.IssueMessage(sha, ekm)
	}, now, pub, touchWords{
		key: "the sign-in slot's key is not the key of this request's CSR: the certificate is for the key on your security key",
		sig: "the signature is not the touch key's over this request's CSR and this connection's exporter value",
	}); cause != "" {
		return touchRefused, cause, why
	}
	return touchProved, "", ""
}

// touchRootsGone says once that a broker that requires a touch has no roots to
// judge it by, and so issues nothing.
func (b *Broker) touchRootsGone() {
	b.sayOnce("issue_touch_roots", sayEvery, "issuance: no certificate is issued: require_hardware_key_touch is on and "+
		"no attestation roots are loaded. Set broker.identity.per_login_mfa.hardware_key_touch.attestation_roots_file "+
		"to Yubico's roots file and reload, or fix the file it names (the broker's log from its start says what is wrong)")
}

// touchUnavailable answers 503 issuance_unavailable, unrecorded, when a
// touch is required and there are no roots to judge it by: the fault is the
// broker's, never the person's, and nothing is spent.
func (b *Broker) touchUnavailable(w http.ResponseWriter) {
	b.touchRootsGone()
	b.Metrics.CertificatesIssued.WithLabelValues("unavailable").Inc()
	w.Header().Set("Retry-After", "60")
	writeError(w, http.StatusServiceUnavailable, "issuance_unavailable", "this broker cannot issue certificates "+
		"now: it cannot check security keys; tell its operator (the broker's log says why)")
}

// issueTo signs pub a certificate over sign, records the issue permit with
// auth and extra (a directory sign-in's source), and answers it. On the CA's
// signing fault it answers 503 issuance_unavailable, unrecorded. The caller
// has called CanIssue, and spent whatever the sign-in spends.
func (b *Broker) issueTo(w http.ResponseWriter, now time.Time, pub crypto.PublicKey, sign issuer.SignIn,
	auth *decision.Auth, extra *decision.SignIn) bool {
	return b.issueTouched(w, now, pub, sign, auth, extra, false)
}

// issueTouched is issueTo, naming in the issue record whether the certificate
// was issued on a security key's touch.
func (b *Broker) issueTouched(w http.ResponseWriter, now time.Time, pub crypto.PublicKey, sign issuer.SignIn,
	auth *decision.Auth, extra *decision.SignIn, touched bool) bool {
	// A caller that skipped canIssue still issues nothing while held.
	if b.issueHeld.Load() {
		b.issuanceUnavailable(w, sign.Principal, errIssuanceHeld)
		return false
	}
	cert, err := b.Issuer.Issue(pub, sign, now, b.certificateLifetime())
	if err != nil {
		b.Metrics.CertificatesIssued.WithLabelValues("unavailable").Inc()
		b.say("issuance: a certificate for %s could not be signed: %s", printsafe.Line(sign.Principal, 300),
			printsafe.Line(err.Error(), 300))
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusServiceUnavailable, "issuance_unavailable", "this broker could not sign your "+
			"certificate; tell its operator (the broker's log says why)")
		return false
	}
	serial, notAfter := cert.SerialNumber.Text(16), cert.NotAfter.UTC().Format(time.RFC3339)
	b.Metrics.CertificatesIssued.WithLabelValues("issued").Inc()
	b.emit(decision.Record{TS: now, Event: decision.EventIssue, Verdict: decision.VerdictPermit,
		Reason: decision.CertificateIssued, Principal: sign.Principal, Auth: auth, SignIn: extra,
		Certificate: &decision.Certificate{Serial: serial, Issuer: cert.Issuer.String(),
			Fingerprint: issuer.Fingerprint(cert), NotAfter: notAfter, TouchProved: touched}})
	writeJSON(w, http.StatusOK, api.IssueResponse{Certificate: string(b.Issuer.PEM(cert)), Principal: sign.Principal,
		Serial: serial, NotAfter: notAfter})
	return true
}

// issuableKey is why pub cannot be issued a certificate, "" when it can: a
// key a refresh signature is made with (api.RefreshAlgorithm), at a strength
// the broker takes.
func issuableKey(pub any) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() || k.Curve == elliptic.P384() {
			return ""
		}
	case ed25519.PublicKey:
		return ""
	case *rsa.PublicKey:
		if n := k.N.BitLen(); n >= 2048 && n <= 8192 {
			return ""
		}
	}
	return "the key must be ECDSA P-256 or P-384, Ed25519, or RSA of 2048 to 8192 bits"
}

// otherSignature is raw with the other form of its ECDSA signature, and "" for
// a signature that has one form.
func otherSignature(raw string) string {
	head, _, _ := strings.Cut(raw, ".")
	h, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return ""
	}
	var is struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(h, &is) != nil {
		return ""
	}
	var n *big.Int
	switch is.Alg {
	case "ES256":
		n = elliptic.P256().Params().N
	case "ES384":
		n = elliptic.P384().Params().N
	default:
		return ""
	}
	i := strings.LastIndexByte(raw, '.')
	sig, err := base64.RawURLEncoding.DecodeString(raw[i+1:])
	size := (n.BitLen() + 7) / 8
	if err != nil || len(sig) != 2*size {
		return ""
	}
	s := new(big.Int).SetBytes(sig[size:])
	if s.Sign() == 0 || s.Cmp(n) >= 0 {
		return ""
	}
	s.Sub(n, s).FillBytes(sig[size:])
	return raw[:i+1] + base64.RawURLEncoding.EncodeToString(sig)
}

// legacyIssueKey is the key that is the SHA-256 of the whole token.
func legacyIssueKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return "issue_token " + hex.EncodeToString(sum[:])
}
