package broker

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

// The anchor says who may vouch for a person. A certificate that is not a CA
// is refused there: a version 1 one would otherwise act as a CA, so whoever
// held its key could sign in as anyone in the policy.
func TestAnAnchorMustBeACA(t *testing.T) {
	old, key, err := testpki.V1Certificate("old server", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	// What the refusal prevents: Go verifies a chain that ends at it.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject: pkix.Name{CommonName: "bob"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, old, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(old)
	if _, err := signed.Verify(x509.VerifyOptions{Roots: pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("a version 1 anchor no longer vouches for others (%v); this test's reason is gone", err)
	}

	ca, err := testpki.NewCA("port49 test CA", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.Issue(testpki.Leaf{CommonName: "broker.example.com", NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	block := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ca.pem")
	read := func(b []byte) error {
		t.Helper()
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ReadAnchor(path)
		return err
	}
	if err := read(ca.PEM()); err != nil {
		t.Fatalf("a CA was refused: %v", err)
	}
	for name, b := range map[string][]byte{"a server certificate": block(leaf.Certificate[0]), "a version 1 certificate": block(old.Raw)} {
		err := read(b)
		if err == nil {
			t.Errorf("%s was taken as a trust anchor", name)
			continue
		}
		for _, want := range []string{path, "is not a CA certificate", "the CA that issues"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q does not say %q", name, err, want)
			}
		}
	}
}
