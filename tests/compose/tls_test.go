//go:build compose

package compose

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// tlsMount is where the docs' Containers tab of "Turn the listener on" (docs/site/operate/tls.md) mounts
// the TLS files in port49d's container.
const tlsMount = "/run/port49/tls"

// TestComposeTLSListener does what the docs tell a Compose operator to do for TACACS+ over TLS, and what
// the install's step 4 tells them to do before the first start:
//
//   - local/tls/ holds server.pem and device-ca.pem (0644) and server-key.pem (0400, uid 65532);
//   - the port49d service mounts that directory read-only at /run/port49/tls and publishes 300;
//   - config/port49d.yaml has a tls_listener block naming those paths;
//   - `docker compose run --rm setup`, then check-config for both, then `up -d`.
//
// It then checks that port49d answers a TLS 1.3 handshake on 300 with that server certificate. The PKI is
// made here, at run time.
func TestComposeTLSListener(t *testing.T) {
	s := newStack(t)
	now := time.Now()

	// The files, as the page's three commands leave them.
	serverCA, err := testpki.NewCA("compose tls server CA", now.Add(-time.Hour), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	deviceCA, err := testpki.NewCA("compose tls device CA", now.Add(-time.Hour), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	server, err := serverCA.Issue(testpki.Leaf{CommonName: "port49d", IPs: testpki.Loopback(),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	device, err := deviceCA.Issue(testpki.Leaf{CommonName: "device1", IPs: testpki.Loopback(), Client: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := testpki.PEMs(server)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.local, "tls")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"server.pem": certPEM, "device-ca.pem": deviceCA.PEM()} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "server-key.pem"), keyPEM, 0o400); err != nil {
		t.Fatal(err)
	}
	// `sudo install -o 65532 -g 65532 -m 0400`: the test is not root, so a container changes the owner. The
	// file stays in a directory the test owns, so the cleanup can still remove it.
	s.run("build")
	if out, err := exec.Command("docker", "run", "--rm", "-v", dir+":/t", "--entrypoint", "chown",
		"port49-setup:dev", "65532:65532", "/t/server-key.pem").CombinedOutput(); err != nil {
		t.Fatalf("giving server-key.pem to uid 65532: %v\n%s", err, out)
	}

	// The two lines the page adds to compose.yaml, as an override file so the shipped file stays as it is.
	override := filepath.Join(t.TempDir(), "compose.tls.yaml")
	if err := os.WriteFile(override, []byte(fmt.Sprintf(`services:
  port49d:
    volumes:
      - %s:%s:ro
    ports:
      - 127.0.0.1:300:300
`, dir, tlsMount)), 0o644); err != nil {
		t.Fatal(err)
	}
	s.extra = []string{override}

	// The tls_listener block, with the paths under the mount.
	cfg := filepath.Join(s.config, "port49d.yaml")
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("\ntls_listener:")) {
		t.Fatal("the shipped config/port49d.yaml has a tls_listener block already: the page says the stack ships with port 49 only, so one of the two is out of date")
	}
	block := fmt.Sprintf(`
tls_listener:
  listen: ":300"
  cert_file: %[1]s/server.pem
  key_file: %[1]s/server-key.pem
  client_ca_file: %[1]s/device-ca.pem
  certificate_status: {disabled: true}
`, tlsMount)
	if err := os.WriteFile(cfg, append(b, block...), 0o644); err != nil {
		t.Fatal(err)
	}

	// Install step 4: setup copies the configs, and both checks pass before anything serves.
	s.run("run", "--rm", "setup")
	for _, svc := range []string{"port49d", "port49-broker"} {
		out := s.run("run", "--rm", "--no-deps", svc, "check-config")
		if !strings.Contains(out, "the offline checks pass") {
			t.Fatalf("%s check-config before the first up does not end with \"the offline checks pass\":\n%s",
				svc, shapetest.Filtered(filepath.Dir(filepath.Dir(filepath.Dir(s.file))), out))
		}
	}
	s.run("up", "-d")
	s.ready("127.0.0.1:9049")

	// port49d listens on 300 and serves a TLS 1.3 handshake with the certificate from local/tls.
	var conn *tls.Conn
	shapetest.WaitFor(t, "a TLS handshake on 127.0.0.1:300", time.Minute, func() bool {
		conn, err = tls.Dial("tcp", "127.0.0.1:300", &tls.Config{
			RootCAs:      serverCA.Pool(),
			Certificates: []tls.Certificate{device},
			MinVersion:   tls.VersionTLS13,
		})
		return err == nil
	})
	defer conn.Close()
	st := conn.ConnectionState()
	if st.Version != tls.VersionTLS13 {
		t.Errorf("the listener on 300 negotiated TLS version %#x, want TLS 1.3", st.Version)
	}
	if len(st.PeerCertificates) == 0 || !bytes.Equal(st.PeerCertificates[0].Raw, server.Certificate[0]) {
		t.Error("the listener on 300 did not present the certificate in local/tls/server.pem")
	}
}
