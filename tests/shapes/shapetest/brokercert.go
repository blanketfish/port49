package shapetest

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/testpki"
)

// BrokerCABundle is what a client's login reads from GET /v1/config: the CA bundle the broker sends (broker.tls_ca_bundle_file), empty when it sends none.
// The request is made with the lab client certificate and trusts what brokerDir's CA file holds.
func BrokerCABundle(t *testing.T, brokerDir, brokerAddr string) string {
	t.Helper()
	resp, err := brokerClient(t, brokerDir, testpki.LabClientCert, testpki.LabClientKey).Get("https://" + brokerAddr + "/v1/config")
	if err != nil {
		t.Fatalf("GET /v1/config: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var c api.Config
	if resp.StatusCode != 200 || json.Unmarshal(raw, &c) != nil {
		t.Fatalf("GET /v1/config: status %d", resp.StatusCode)
	}
	return c.BrokerCABundle
}

// TrustDir is a copy of brokerDir's client files whose CA file holds trust, for a client that trusts those CAs and no others. brokerDir is not changed.
func TrustDir(t *testing.T, brokerDir string, trust []byte) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{testpki.LabClientCert, testpki.LabClientKey} {
		b, err := os.ReadFile(filepath.Join(brokerDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, testpki.LabCA), trust, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// BrokerShows is the leaf certificate that the broker at addr serves, read without checking it, and whether a client that trusts only caPEM accepts it.
func BrokerShows(t *testing.T, addr string, caPEM []byte) (leaf *x509.Certificate, trusted bool) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
		if err == nil {
			leaf = c.ConnectionState().PeerCertificates[0]
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the broker at %s did not answer a handshake: %v", addr, err)
		}
	}
	roots := x509.NewCertPool()
	for rest := caPEM; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			roots.AddCert(c)
		}
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return leaf, err == nil
}
