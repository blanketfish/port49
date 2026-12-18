//go:build compose

package compose

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// port49-inventory with compose.inventory.yaml, from the steps of the page "First sync": a new install with no inventory yet, and
// a running one that moves from its file.
func TestComposeInventory(t *testing.T) {
	const (
		gateway        = "172.30.49.1" // the stack's network presents this host as it
		daemon, broker = "127.0.0.1:9049", "127.0.0.1:9050"
	)
	s := newStack(t)
	write := func(dir, name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(dir, name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	must := func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	filtered := func(out string) string { return shapetest.Filtered("../..", out) }
	dev := shapetest.Device{T: t, Addr: "127.0.0.1:49", Key: []byte(read(s.local, "keys/tacacs_v1"))}
	login := func(when, device string) {
		t.Helper()
		loginOnceTheStoreAnswers(t, dev, func() string { return shapetest.Mint(t, filepath.Join(s.local, "broker"), "127.0.0.1:8443", device) })
		t.Logf("%s: a login on %s", when, device)
	}
	sync := func(args ...string) (string, error) {
		return s.try(append([]string{"exec", "-T", "port49-inventory", "port49-inventory", "sync"}, args...)...)
	}
	write(s.config, "policy.yaml", must(shapetest.WithKeyGroup(read(s.config, "policy.yaml"), shapetest.FleetCIDR, "k")))
	write(s.config, "inventory.yaml", shapetest.FleetFile(gateway))
	nb := shapetest.NewNetBox(t, gateway, "18443")
	write(s.config, "port49-inventory.yaml", must(shapetest.WithNetBox(read(s.config, "port49-inventory.yaml"), nb.URL)))

	// Without the token, setup says what is missing, and nothing starts.
	s.inventory = true
	s.run("build")
	if out, err := s.try("up", "-d"); err == nil {
		t.Fatalf("up without a token succeeded: %s", filtered(out))
	}
	if out := s.run("logs", "--no-color", "setup"); !strings.Contains(out, "inventory is missing or empty: the directory with the token for NetBox or Nautobot") {
		t.Fatalf("setup doesn't say that the token is missing: %s", filtered(out))
	}
	write(s.local, "inventory/netbox-ca.pem", string(nb.CA))
	write(s.local, "inventory/netbox-token", shapetest.NetBoxToken)

	// 1. A new install, with a NetBox that doesn't answer yet: port49d and the broker wait, and need no restart.
	s.run("up", "-d")
	for _, svc := range []string{"port49d", "port49-broker"} {
		shapetest.WaitFor(t, svc+" to say that it waits for an inventory", 2*time.Minute, func() bool {
			return strings.Contains(s.run("logs", "--no-color", svc), svc+": inventory: there is no inventory yet")
		})
	}
	if resp, err := http.Get("http://" + daemon + "/readyz"); err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("port49d without an inventory: /readyz %v %v", resp, err)
	}
	nb.Serve(12, gateway)
	if out, err := sync(); err != nil {
		t.Fatalf("sync: %v: %s", err, filtered(out))
	}
	s.ready(broker)
	s.ready(daemon)
	login("on a new install", "leaf-01")
	s.run("down", "-v")

	// 2. A running install with a file, and then the switch, with a NetBox whose token sees two devices only.
	s.inventory = false
	s.run("up", "-d")
	s.ready(broker)
	s.ready(daemon)
	login("with the file", "smoke1")
	nb.Serve(2, gateway)
	s.inventory = true
	before := volumeSHA256(t, "port49d-etc", "port49d.yaml")
	s.run("run", "--rm", "setup", "/usr/local/bin/setup.sh", "inventory")
	s.run("run", "--rm", "--no-deps", "port49-inventory", "check-config")
	s.run("up", "-d", "--no-deps", "port49-inventory")
	shapetest.WaitFor(t, "the first sync", 2*time.Minute, func() bool {
		_, err := s.try("exec", "-T", "port49-inventory", "port49-inventory", "healthcheck", "--ready")
		return err == nil
	})
	if volumeSHA256(t, "port49d-etc", "port49d.yaml") != before {
		t.Fatal("port49d's config changed before the switch")
	}

	// Step 5 of the page: an edited policy is in port49d's copy before the comparison.
	policy := read(s.config, "policy.yaml") + "# edited\n"
	write(s.config, "policy.yaml", policy)
	s.run("run", "--rm", "setup", "/usr/local/bin/setup.sh", "inventory")
	if got := volumeSHA256(t, "port49d-etc", "policy.yaml"); got != fmt.Sprintf("%x", sha256.Sum256([]byte(policy))) {
		t.Fatal("port49d doesn't have the edited policy")
	}

	// The comparison of the file with NetBox's two devices, which port49d would refuse.
	list := filepath.Join(t.TempDir(), "netbox.yaml")
	export, err := s.compose("exec", "-T", "port49d", "port49", "inventory", "export", "--service", "https://port49-inventory:8443",
		"--ca", "/etc/port49/etcd/ca.pem", "--cert", "/etc/port49/etcd/port49d.pem", "--key", "/etc/port49/etcd/port49d-key.pem",
		"--verify-key", "/etc/port49/inventory-signing.pub").Output()
	if err != nil {
		t.Fatalf("the export: %v", err)
	}
	if err := os.WriteFile(list, export, 0o600); err != nil {
		t.Fatal(err)
	}
	diff := s.compose("exec", "-T", "port49d", "port49", "inventory", "diff", "--policy", "/etc/port49/policy.yaml",
		"--config", "/etc/port49/port49d.yaml", "/etc/port49/inventory.yaml", "/dev/stdin")
	in, err := os.Open(list)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	diff.Stdin = in
	if out, err := diff.CombinedOutput(); err == nil || !strings.Contains(string(out), "device removed smoke1") || !strings.Contains(string(out), "refused") {
		t.Fatalf("the diff must name smoke1 and refuse the move (%v): %s", err, filtered(string(out)))
	}
	s.run("up", "-d")
	m := shapetest.Move{NetBox: nb, Self: gateway, Daemon: daemon, Broker: broker, Login: login, Sync: sync}
	seq := m.Held(t, m.Run(t, filtered), filtered)

	// 3. The service may be down while the two restart. Another up keeps the signing key.
	s.run("stop", "port49-inventory")
	s.run("restart", "port49d", "port49-broker")
	s.ready(broker)
	s.ready(daemon)
	login("after a restart without the service", "leaf-01")
	key := volumeSHA256(t, "inventory-etc", "signing/signing.pub")
	s.run("up", "-d")
	if got := volumeSHA256(t, "inventory-etc", "signing/signing.pub"); got != key {
		t.Fatal("another up made another signing key")
	}

	// 4. Another signing key. The broker's copy is from the old one until the service has signed with the new one.
	setup := func(step string) { s.run("run", "--rm", "setup", "/usr/local/bin/setup.sh", step) }
	s.run("stop", "port49-inventory")
	setup("new-signing-key")
	s.run("kill", "-s", "HUP", "port49d", "port49-broker")
	s.run("up", "-d", "--no-deps", "--force-recreate", "port49-inventory")
	shapetest.WaitFor(t, "the service to sign with the new key", 2*time.Minute, func() bool {
		return strings.Contains(s.run("logs", "--no-color", "port49-inventory"), "is the first one signed with the signing key")
	})
	m.Taken(t, seq)
	setup("forget-old-signing-key")
	s.run("kill", "-s", "HUP", "port49d", "port49-broker")
	s.run("restart", "port49d", "port49-broker")
	s.ready(broker)
	s.ready(daemon)
	login("after a new signing key", "leaf-01")

	// The key is lost, and comes back from the backup that the page makes.
	backup, err := s.compose("cp", "port49-inventory:/etc/port49-inventory/signing", "-").Output()
	if err != nil {
		t.Fatalf("the backup of the signing key: %v", err)
	}
	key = volumeSHA256(t, "inventory-etc", "signing/signing.pub")
	s.run("run", "--rm", "setup", "-c", "rm -r /vol/inventory-etc/signing")
	if out, err := s.try("run", "--rm", "setup"); err == nil || !strings.Contains(out, "Restore the key from your backup") {
		t.Fatalf("setup with a lost key (%v): %s", err, filtered(out))
	}
	restore := s.compose("run", "--rm", "-T", "setup", "-c", "tar x -C /vol/inventory-etc")
	restore.Stdin = bytes.NewReader(backup)
	if err := restore.Run(); err != nil {
		t.Fatalf("restoring the signing key: %v", err)
	}
	s.run("up", "-d")
	s.run("run", "--rm", "--no-deps", "port49-inventory", "check-config")
	if volumeSHA256(t, "inventory-etc", "signing/signing.pub") != key {
		t.Fatal("the restored signing key is another one")
	}

	// 5. The way back.
	s.inventory = false
	s.run("up", "-d", "--remove-orphans")
	s.ready(broker)
	s.ready(daemon)
	login("back on the file", "smoke1")
}
