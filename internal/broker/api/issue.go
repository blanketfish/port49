package api

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
)

// issuanceNonceLabel prefixes the key a sign-in's nonce names, so the hash
// is one no other use of the key's bytes makes.
const issuanceNonceLabel = "port49 issue v1\x00"

// IssuanceNonce is the nonce a sign-in for a port49-issued certificate sends
// (spec §13 decision 43 ruling 3): the base64url SHA-256 of a label and the
// key's PKIX DER. The broker issues a certificate only for the key the ID
// token's nonce names, so a token taken in flight certifies no other key.
func IssuanceNonce(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(issuanceNonceLabel))
	h.Write(der)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}

// IssueExporterLabel is the TLS exporter label a touch proof for a certificate
// covers (RFC 8446 §7.5). It is neither the per-login label nor the admin one,
// so a proof made for either is never an issue proof (spec §13 decision 77
// ruling 2).
const IssueExporterLabel = "EXPORTER-port49-issue"

const issueContext = "port49 issue touch v1\x00"

// IssueMessage is what the touch key signs to be issued a certificate: a fixed
// context of its own, then the SHA-256 of the request's CSR (its DER), then this
// TLS connection's exporter value under IssueExporterLabel. There is no
// challenge: the exporter value is new for each connection, so a signature
// made for another connection, request or purpose does not verify.
func IssueMessage(csrSHA256 [32]byte, ekm []byte) []byte {
	m := make([]byte, 0, len(issueContext)+len(csrSHA256)+len(ekm))
	m = append(m, issueContext...)
	m = append(m, csrSHA256[:]...)
	return append(m, ekm...)
}

// IssueTouch is the optional touch proof on a certificate request (POST
// /v1/certificate, /v1/sign-in, /v1/sign-in/confirm): the touch key's
// signature over IssueMessage, base64url, and the attestations [touch slot,
// f9 device, session slot], each base64url DER. The broker asks for it when
// /v1/config says issuance.hardware_key_touch_required, and ignores it when it
// does not.
type IssueTouch struct {
	Signature   string   `json:"signature"`
	Attestation []string `json:"attestation"`
}

// IssueRequest is POST /v1/certificate's body: the key's PKCS #10 request,
// base64url DER. Its subject is not read; its signature proves the key.
type IssueRequest struct {
	CSR   string      `json:"csr"`
	Touch *IssueTouch `json:"touch,omitempty"`
}

// IssueResponse is POST /v1/certificate's answer (decision 43 ruling 8).
type IssueResponse struct {
	// Certificate is PEM: the certificate, then the issuing CA's.
	Certificate string `json:"certificate"`
	Principal   string `json:"principal"`
	// Serial is as `port49 revoke --cert-serial` takes it.
	Serial   string `json:"serial"`
	NotAfter string `json:"not_after"`
}

// Issuance is /v1/config's word that the broker issues certificates over an
// OIDC sign-in (decision 43 ruling 18).
type Issuance struct {
	CertificateLifetimeSeconds int `json:"certificate_lifetime_seconds"`
	// Available is false when the broker's issuing CA is unusable, so a client
	// says so before a sign-in that would end in a 503. A pointer, so a
	// config without the field (an older broker) reads as available.
	Available *bool `json:"available,omitempty"`
	// HardwareKeyTouchRequired is true when every certificate needs a security
	// key's touch proof (spec §13 decision 77). Absent when it does not, so an
	// older client and a broker without the setting read alike.
	HardwareKeyTouchRequired bool `json:"hardware_key_touch_required,omitempty"`
}

// Unavailable is whether the broker said it cannot issue now.
func (i Issuance) Unavailable() bool { return i.Available != nil && !*i.Available }
