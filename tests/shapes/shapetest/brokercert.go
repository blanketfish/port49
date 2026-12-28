package shapetest

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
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
	client := brokerClient(t, brokerDir, testpki.LabClientCert, testpki.LabClientKey)
	resp, err := client.Get("https://" + brokerAddr + "/v1/config")
	for deadline := time.Now().Add(time.Minute); err != nil && time.Now().Before(deadline); { // a broker that has just restarted doesn't listen yet
		time.Sleep(time.Second)
		resp, err = client.Get("https://" + brokerAddr + "/v1/config")
	}
	if err != nil {
		t.Fatalf("GET /v1/config, for a minute: %v", err)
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

// KeptConn is one connection to the broker that stays open, with the lab client certificate: a connection made before a certificate is replaced.
type KeptConn struct {
	t  *testing.T
	c  *tls.Conn
	rd *bufio.Reader
}

// OpenConn connects to the broker at addr, trusting nothing (the question is the connection, not the certificate), and returns it open.
func OpenConn(t *testing.T, brokerDir, addr string) *KeptConn {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(brokerDir, testpki.LabClientCert), filepath.Join(brokerDir, testpki.LabClientKey))
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr,
		&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatalf("opening a connection to the broker: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return &KeptConn{t: t, c: c, rd: bufio.NewReader(c)}
}

// Status asks GET /v1/config on the open connection and returns the status. A connection that was closed fails the test.
func (k *KeptConn) Status() int {
	k.t.Helper()
	k.c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := k.c.Write([]byte("GET /v1/config HTTP/1.1\r\nHost: broker\r\nConnection: keep-alive\r\n\r\n")); err != nil {
		k.t.Fatalf("the connection opened before is closed: %v", err)
	}
	resp, err := http.ReadResponse(k.rd, nil)
	if err != nil {
		k.t.Fatalf("the connection opened before gives no answer: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}
