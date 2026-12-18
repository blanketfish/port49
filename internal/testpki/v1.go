package testpki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// V1Certificate is a self-signed X.509 version 1 certificate, which has no
// extensions and so cannot say whether it is a CA. x509.CreateCertificate
// writes version 3 alone, so this one is put together from its parts.
func V1Certificate(cn string, notBefore, notAfter time.Time) (*x509.Certificate, ed25519.PrivateKey, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	var errs []error
	marshal := func(b []byte, err error) asn1.RawValue {
		errs = append(errs, err)
		return asn1.RawValue{FullBytes: b}
	}
	alg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112}} // Ed25519
	name := marshal(asn1.Marshal(pkix.Name{CommonName: cn}.ToRDNSequence()))
	spki := marshal(x509.MarshalPKIXPublicKey(pub))
	type validity struct{ NotBefore, NotAfter time.Time }
	tbs := marshal(asn1.Marshal(struct {
		Serial   *big.Int
		Alg      pkix.AlgorithmIdentifier
		Issuer   asn1.RawValue
		Validity validity
		Subject  asn1.RawValue
		Key      asn1.RawValue
	}{big.NewInt(1), alg, name, validity{notBefore.UTC().Truncate(time.Second), notAfter.UTC().Truncate(time.Second)},
		name, spki}))
	der := marshal(asn1.Marshal(struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}{tbs, alg, asn1.BitString{Bytes: ed25519.Sign(key, tbs.FullBytes), BitLength: 8 * ed25519.SignatureSize}}))
	if err := errors.Join(errs...); err != nil {
		return nil, nil, err
	}
	c, err := x509.ParseCertificate(der.FullBytes)
	if err != nil {
		return nil, nil, err
	}
	if c.Version != 1 {
		return nil, nil, fmt.Errorf("testpki: version %d, want 1", c.Version)
	}
	return c, key, nil
}
