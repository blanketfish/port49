package keyfile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
)

// PairError names the file at fault and the fix for each way two files fail to make a pair, from
// crypto/tls's own errors, so a change in its text is seen here.
func TestPairErrorNamesTheFileAtFault(t *testing.T) {
	pair := func() (certPEM, keyPEM []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}}
		cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		key, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	}
	cert, key := pair()
	_, otherKey := pair()
	junk := []byte("junk\n")
	for _, tc := range []struct {
		name      string
		cert, key []byte
		want      string
	}{
		{"another pair's key", cert, otherKey, "the certificate in /c.pem was issued for a different key than the one in /k.pem; " +
			"put a certificate and key that belong together in place"},
		{"a key in the certificate file", key, key, "/c.pem must hold a PEM certificate; check that"},
		{"junk in the certificate file", junk, key, "/c.pem must hold a PEM certificate; check that"},
		{"a certificate in the key file", cert, cert, "/k.pem must hold a PEM private key; check that"},
		{"junk in the key file", cert, junk, "/k.pem must hold a PEM private key; check that"},
	} {
		_, err := tls.X509KeyPair(tc.cert, tc.key)
		if err == nil {
			t.Fatalf("%s: the pair loaded", tc.name)
		}
		got := PairError("/c.pem", "/k.pem", err)
		if !errors.Is(got, err) || !strings.HasPrefix(got.Error(), err.Error()+": ") || !strings.Contains(got.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", tc.name, got, tc.want)
		}
	}
	if PairError("/c.pem", "/k.pem", nil) != nil {
		t.Error("nil is not nil")
	}
	other := errors.New("something else")
	if got := PairError("/c.pem", "/k.pem", other); got != other {
		t.Errorf("an unforeseen fault: %v", got)
	}
}
