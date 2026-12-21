//go:build compose

package compose

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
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

// The shipped inventory's one device: whatever connects through a published port from this host.
const (
	tlsDevice     = "smoke1"
	tlsDeviceAddr = "172.30.49.1"
)

// TestComposeTLSListener does what the docs tell a Compose operator to do for TACACS+ over TLS, and what
// the install's step 4 tells them to do before the first start:
//
//   - local/tls/ (root, 0755) holds server.pem and device-ca.pem (root, 0644) and server-key.pem
//     (uid 65532, 0400);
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
	// The device's certificate names it as the inventory does: by its name and by the address port49d sees,
	// which for a connection from this host is the stack network's gateway.
	device, err := deviceCA.Issue(testpki.Leaf{CommonName: tlsDevice, DNSNames: []string{tlsDevice},
		IPs: []net.IP{net.ParseIP(tlsDeviceAddr)}, Client: true,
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
	// The page's three `sudo install` lines give the directory and the two certificates to root and the key
	// to uid 65532. The test is not root, so a container changes the owners, and gives everything back to
	// the test's user at the end so the temporary directory can be removed.
	s.run("build")
	chown := func(script string) {
		t.Helper()
		if out, err := exec.Command("docker", "run", "--rm", "-v", dir+":/t", "--entrypoint", "sh",
			"port49-setup:dev", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("setting the owners in local/tls (%s): %v\n%s", script, err, out)
		}
	}
	// Give everything back to the test's user at the end, writable, so the temporary directory can be removed.
	t.Cleanup(func() {
		chown(fmt.Sprintf("chown -R %d:%d /t && chmod 0700 /t && chmod 0600 /t/*", os.Getuid(), os.Getgid()))
	})
	// The modes are set here too, not only in Mkdir and WriteFile above: those obey the umask, so under
	// umask 077 the directory would be 0700 and the certificates 0600, and uid 65532 could not read them.
	// The page's `install -m` sets the mode whatever the umask is, and so does this.
	chown("chown 0:0 /t /t/server.pem /t/device-ca.pem && chown 65532:65532 /t/server-key.pem && " +
		"chmod 0755 /t && chmod 0644 /t/server.pem /t/device-ca.pem && chmod 0400 /t/server-key.pem")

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

	// The device is a TLS device in the inventory, as "Migrating a device from tcp to tls" on the same page
	// says: port49d declines a `transport: tcp` device on the RFC 9887 listener before any handshake. Nothing
	// in this case logs in over port 49.
	inv := filepath.Join(s.config, "inventory.yaml")
	b, err = os.ReadFile(inv)
	if err != nil {
		t.Fatal(err)
	}
	shippedLine := fmt.Sprintf("{name: %s, platform: arista_eos, addresses: [%s]}", tlsDevice, tlsDeviceAddr)
	if !bytes.Contains(b, []byte(shippedLine)) {
		t.Fatalf("the shipped config/inventory.yaml no longer has the line %s: update this test's device", shippedLine)
	}
	b = bytes.Replace(b, []byte(shippedLine), []byte(fmt.Sprintf(
		"{name: %s, platform: arista_eos, addresses: [%s], transport: tls}", tlsDevice, tlsDeviceAddr)), 1)
	if err := os.WriteFile(inv, b, 0o644); err != nil {
		t.Fatal(err)
	}

	// Install step 4: setup copies the configs, and both checks pass before anything serves.
	s.run("run", "--rm", "setup")
	for _, svc := range []string{"port49d", "port49-broker"} {
		out := s.run("run", "--rm", "--no-deps", svc, "check-config")
		// The verdict line is "<binary> check-config: 0 refusals, ..." and ends differently with a warning.
		// It is looked for in the whole output, because compose may print a line of its own after it.
		if !strings.Contains(out, "check-config: 0 refusals") {
			t.Fatalf("%s check-config before the first up: no line says \"check-config: 0 refusals\":\n%s",
				svc, shapetest.Filtered(filepath.Dir(filepath.Dir(filepath.Dir(s.file))), out))
		}
	}
	s.run("up", "-d")
	s.ready("127.0.0.1:9049")

	// port49d listens on 300 and serves a TLS 1.3 handshake with the certificate from local/tls.
	dial := func(c tls.Certificate) (*tls.Conn, error) {
		return tls.Dial("tcp", "127.0.0.1:300", &tls.Config{
			RootCAs:      serverCA.Pool(),
			Certificates: []tls.Certificate{c},
			MinVersion:   tls.VersionTLS13,
		})
	}
	var conn *tls.Conn
	shapetest.WaitFor(t, "a TLS handshake on 127.0.0.1:300", time.Minute, func() bool {
		conn, err = dial(device)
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
	// In TLS 1.3 the dial returns before port49d has judged the device's certificate. An accepted device
	// is then waited on for its first packet, and a refused one gets an alert or a closed connection.
	if refusal := refusedAfterHandshake(conn); refusal != "" {
		t.Fatalf("port49d refused the device after the handshake, though its certificate names %s and %s as the "+
			"inventory does: %s", tlsDevice, tlsDeviceAddr, refusal)
	}

	// The same check must see a refusal, or it proves nothing: a certificate from the device CA that names
	// another device. This is last, because a refusal may count against the address.
	stranger, err := deviceCA.Issue(testpki.Leaf{CommonName: "not-" + tlsDevice, DNSNames: []string{"not-" + tlsDevice},
		Client: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	sc, err := dial(stranger)
	if err != nil {
		return // refused within the handshake
	}
	defer sc.Close()
	if refusedAfterHandshake(sc) == "" {
		t.Error("port49d went on waiting for a packet from a device whose certificate names another device; " +
			"it must refuse it, and this test's check for a refusal must see that")
	}
}

// refusedAfterHandshake waits 2 seconds for the listener's answer to an open TLS connection on which the
// device has sent nothing. No answer means port49d accepted the device and waits for a packet: "". An
// alert or a closed connection is a refusal, returned as the error's text. Nothing read is kept or printed.
func refusedAfterHandshake(c *tls.Conn) string {
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err.Error()
	}
	n, err := c.Read(make([]byte, 1))
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return ""
	case err != nil:
		return err.Error()
	default:
		return fmt.Sprintf("port49d sent %d byte(s) before the device sent any", n)
	}
}
