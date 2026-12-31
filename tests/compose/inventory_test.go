//go:build compose

package compose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/testpki"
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
	write(s.local, "inventory/source-ca.pem", string(nb.CA))
	write(s.local, "inventory/source-token", shapetest.NetBoxToken)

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
	export, err := s.compose("exec", "-T", "port49d", "port49", "inventory", "export", "--service", "https://port49-inventory:8445",
		"--ca", "/etc/port49/etcd/ca.pem", "--cert", "/etc/port49/etcd/port49d.pem", "--key", "/etc/port49/etcd/port49d-key.pem",
		"--verify-key", "/etc/port49/inventory-signing.pub").Output()
	if err != nil {
		t.Fatalf("the export: %v", err)
	}
	if err := os.WriteFile(list, export, 0o600); err != nil {
		t.Fatal(err)
	}
	diff := s.compose("exec", "-T", "port49d", "port49", "inventory", "diff", "--policy", "/etc/port49/policy.yaml",
		"--port49d-config", "/etc/port49/port49d.yaml", "--old", "/etc/port49/inventory.yaml", "--new", "/dev/stdin")
	in, err := os.Open(list)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	diff.Stdin = in
	if out, err := diff.CombinedOutput(); err == nil || !strings.Contains(string(out), "device removed smoke1") || !strings.Contains(string(out), "refused") {
		t.Fatalf("the diff must name smoke1 and refuse the move (%v): %s", err, filtered(string(out)))
	}
	// The page's own command for the same question.
	if out, err := s.compose("exec", "-T", "port49d", "port49d", "inventory", "compare", "https://port49-inventory:8445").CombinedOutput(); err == nil ||
		!strings.Contains(string(out), "smoke1") || (!strings.Contains(string(out), "Don't switch yet") && !strings.Contains(string(out), "would refuse this list")) {
		t.Fatalf("compare must name smoke1 and not call the move safe (%v): %s", err, filtered(string(out)))
	}
	s.run("up", "-d")
	s.ready(broker)
	s.ready(daemon)
	m := shapetest.Move{NetBox: nb, Self: gateway, Daemon: daemon, Broker: broker, Login: login, Sync: sync}
	m.Removed(t, m.Held(t, m.Run(t, filtered), filtered), filtered)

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

	// 4. The commands of "A lost or leaked signing key" and "If port49-inventory doesn't start", as the page has them.
	page := newPageCommands(t, s)
	const (
		makeBackup = "umask 077"
		newKey     = "setup.sh new-signing-key"
		forgetOld  = "setup.sh forget-old-signing-key"
		putBack    = "tar x -C /vol/inventory-etc"
		publicOnly = "tar xO signing/signing.pub"
		emptyState = "find /vol/inventory-state -mindepth"
		afresh     = "find /vol/inventory-state /vol/broker-inventory"
	)
	inSetup := func(script string) []byte {
		t.Helper()
		out, err := s.compose("run", "--rm", "-T", "setup", "-c", script).Output()
		if err != nil {
			t.Fatalf("%s: %v", script, err)
		}
		return out
	}
	current := func() string {
		t.Helper()
		return signingKeyID(t, inSetup("cat /vol/inventory-etc/signing/signing.pub"))
	}
	// taken waits until the service has signed with key, and port49d and the broker have kept an inventory signed with it.
	taken := func(key string) {
		t.Helper()
		for _, at := range [][2]string{{"inventory-state", "published.json"}, {"port49d-spool", "inventory/bundle.json"}, {"broker-inventory", "bundle.json"}} {
			shapetest.WaitFor(t, at[0]+" to hold an inventory signed with the key in use", 3*time.Minute, func() bool {
				return volumeHolds(t, at[0], at[1], `"key_id":"`+key+`"`)
			})
		}
		// The same number and key can be another inventory, if the service's state came back from a backup. So compare the files.
		shapetest.WaitFor(t, "port49d and the broker to have the service's inventory", 2*time.Minute, func() bool {
			published := volumeSHA256(t, "inventory-state", "published.json")
			if volumeSHA256(t, "port49d-spool", "inventory/bundle.json") != published || volumeSHA256(t, "broker-inventory", "bundle.json") != published {
				return false
			}
			seq := shapetest.Gauge(t, "127.0.0.1:9051", "port49_inventory_published_sequence")
			for _, at := range []string{daemon, broker} {
				if shapetest.Gauge(t, at, "port49_inventory_bundle_sequence") != seq || shapetest.Gauge(t, at, "port49_inventory_bundle_refused") != 0 {
					return false
				}
			}
			return seq > 0
		})
		s.ready(broker)
		s.ready(daemon)
	}
	// onlyAccept checks that port49d and the broker accept key and no other one.
	onlyAccept := func(key string) {
		t.Helper()
		for _, volume := range []string{"port49d-etc", "broker-etc"} {
			for _, file := range []string{"inventory-signing.pub", "inventory-signing-old.pub"} {
				if got := signingKeyID(t, []byte(volumeFile(t, volume, file))); got != key {
					t.Errorf("%s in %s is %s, and only %s is in use", file, volume, got, key)
				}
			}
		}
		lines := func(svc string) []string {
			return regexp.MustCompile(`inventory verify key\(s\) in force: .*`).FindAllString(s.run("logs", "--no-color", svc), -1)
		}
		had := map[string]int{"port49d": len(lines("port49d")), "port49-broker": len(lines("port49-broker"))}
		s.run("kill", "-s", "HUP", "port49d", "port49-broker")
		for svc, n := range had {
			var got []string
			shapetest.WaitFor(t, svc+" to read its keys again", time.Minute, func() bool { got = lines(svc); return len(got) > n })
			if last := strings.TrimSpace(got[len(got)-1]); last != "inventory verify key(s) in force: "+key {
				t.Errorf("%s accepts more than the key in use, %s: %s", svc, key, last)
			}
		}
	}
	page.run(makeBackup)
	first := current()
	oldState := inSetup("cd /vol/inventory-state && tar c $(ls -A | grep -v control.sock)")

	// The key leaked: the old one goes before the service has signed with the new one.
	page.run(newKey)
	page.run(forgetOld)
	second := current()
	if second == first {
		t.Fatal("new-signing-key made no new key")
	}
	taken(second)
	onlyAccept(second)
	login("after a leaked signing key", "leaf-01")

	// The service's state comes back from a backup that the first key signed, and that key is gone here: the service doesn't
	// start. With the old public key it does, and nobody accepts the old key again.
	s.run("stop", "port49-inventory")
	restore := s.compose("run", "--rm", "-T", "setup", "-c",
		"rm -f /vol/inventory-etc/signing-old.pub /vol/inventory-etc/old-*.pub && rm -rf /vol/inventory-state/* && tar x -C /vol/inventory-state")
	restore.Stdin = bytes.NewReader(oldState)
	if out, err := restore.CombinedOutput(); err != nil {
		t.Fatalf("restoring the service's state: %v: %s", err, filtered(string(out)))
	}
	if out := s.run("run", "--rm", "setup"); !strings.Contains(out, "is signed with "+first+", and that key isn't here") {
		t.Fatalf("setup doesn't name the missing key: %s", filtered(out))
	}
	s.run("up", "-d")
	shapetest.WaitFor(t, "the service to say that it can't open its inventory", time.Minute, func() bool {
		return strings.Contains(s.run("logs", "--no-color", "port49-inventory"), "holds a bundle the service cannot open")
	})
	page.run(publicOnly)
	taken(second)
	onlyAccept(second)
	login("after the old public key came back", "leaf-01")

	// The saved inventory is damaged. The two commands stop, until the state is emptied. Then they run again.
	inSetup("echo damaged > /vol/inventory-state/published.json")
	for _, command := range []string{newKey, forgetOld} {
		if out, err := page.try(command); err == nil || !strings.Contains(out, "Nothing was changed") {
			t.Fatalf("%s with a damaged inventory (%v): %s", command, err, filtered(out))
		}
	}
	if current() != second {
		t.Fatal("a command that stopped has made a key")
	}
	page.run(emptyState)
	page.run(newKey)
	page.run(forgetOld)
	third := current()
	if third == second {
		t.Fatal("new-signing-key made no new key after the state was emptied")
	}
	taken(third)
	onlyAccept(third)
	login("after the state was emptied", "leaf-01")

	// The key is lost, and comes back from the backup.
	page.run(makeBackup)
	inSetup("rm -r /vol/inventory-etc/signing")
	if out, err := s.try("run", "--rm", "setup"); err == nil || !strings.Contains(out, "Restore the key from your backup") {
		t.Fatalf("setup with a lost key (%v): %s", err, filtered(out))
	}
	page.run(putBack)
	if current() != third {
		t.Fatal("the restored signing key is another one")
	}
	s.run("run", "--rm", "--no-deps", "port49-inventory", "check-config")

	// The three volumes with the keys are lost, and there is no backup.
	inSetup("find /vol/port49d-etc /vol/broker-etc /vol/inventory-etc -mindepth 1 -maxdepth 1 -exec rm -rf {} +")
	page.run(afresh)
	fourth := current()
	if fourth == third {
		t.Fatal("a start without the old volumes has the old key")
	}
	taken(fourth)
	onlyAccept(fourth)
	login("after a start afresh", "leaf-01")

	inventoryCertificate(t, s, login)

	// 5. The way back.
	s.inventory = false
	s.run("up", "-d", "--remove-orphans")
	s.ready(broker)
	s.ready(daemon)
	login("back on the file", "smoke1")
}

// pageCommands runs the shell commands of the container tabs of First sync, "Start a sync by hand" and "A lost or leaked inventory key" on the test's stack.
type pageCommands struct {
	t      *testing.T
	s      stack
	dir    string // has local/, as deploy/compose has for an operator
	blocks []string
}

func newPageCommands(t *testing.T, s stack) pageCommands {
	t.Helper()
	var raw []byte
	for _, name := range []string{"install/devices/netbox-nautobot.md", "operate/devices/start-a-sync.md", "install/devices/move-from-a-file.md",
		"troubleshoot/inventory-key.md"} {
		b, err := os.ReadFile(filepath.Join("../../docs/site", name))
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, b...)
	}
	p := pageCommands{t: t, s: s, dir: t.TempDir()}
	if err := os.Symlink(s.local, filepath.Join(p.dir, "local")); err != nil {
		t.Fatal(err)
	}
	for _, b := range docblocks.Lang(string(raw), "sh") {
		p.blocks = append(p.blocks, b.Body)
	}
	if len(p.blocks) == 0 {
		t.Fatal("the first-sync and inventory-key pages have no shell block: the check no longer reads its commands")
	}
	return p
}

// try runs the one block of the page that contains text, as it is there.
func (p pageCommands) try(text string) (string, error) {
	p.t.Helper()
	var found []string
	for _, b := range p.blocks {
		if strings.Contains(b, text) {
			found = append(found, b)
		}
	}
	if len(found) != 1 {
		p.t.Fatalf("the two pages have %d blocks of commands with %q, want one", len(found), text)
	}
	cmd := exec.Command("sh", "-ec", found[0])
	cmd.Dir = p.dir
	cmd.Env = append(p.s.compose().Env, "COMPOSE_PROJECT_NAME="+project,
		"COMPOSE_FILE="+p.s.file+":"+filepath.Join(filepath.Dir(p.s.file), "compose.inventory.yaml"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (p pageCommands) run(text string) {
	p.t.Helper()
	if out, err := p.try(text); err != nil {
		p.t.Fatalf("the page's commands with %q: %v: %s", text, err, shapetest.Filtered("../..", out))
	}
}

// signingKeyID is the id of the public key in a PEM file.
func signingKeyID(t *testing.T, raw []byte) string {
	t.Helper()
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("a public key isn't PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("a signing key of type %T", key)
	}
	return edkey.Ed25519KeyID(pub)
}

// volumeFile is a public file of a volume.
func volumeFile(t *testing.T, volume, path string) string {
	t.Helper()
	out, err := exec.Command("docker", "run", "--rm", "-v", project+"_"+volume+":/v:ro", "--entrypoint", "cat",
		"port49-setup:dev", "/v/"+path).Output()
	if err != nil {
		t.Fatalf("%s in %s: %v", path, volume, err)
	}
	return string(out)
}

// inventoryCertificate is the last paragraph of operate/keys/etcd-certificates.md for containers: a new certificate from the same CA for port49-inventory goes in
// local/etcd/ with its key, and the page's `docker compose up -d` (step 2 of "Renew the certificates") copies it into the volume. The service reads it within a minute
// without a restart: its log says so, with the new end date; port49d still fetches the inventory from it over TLS; and a login works.
func inventoryCertificate(t *testing.T, s stack, login func(when, device string)) {
	t.Helper()
	renew, _, ok := containerBlocks(t, etcdCertsPageC, "## Renew the certificates {#renew}")
	if !ok || len(renew) != 3 {
		t.Fatalf("the Containers tab of \"Renew the certificates\" has %d blocks (found: %t), want 3", len(renew), ok)
	}
	r := newRestoreRun(t, s)
	r.s.file = s.file + ":" + filepath.Join(filepath.Dir(s.file), "compose.inventory.yaml") // the page's `docker compose` reads COMPOSE_FILE: the reader's .env has the overlay in it
	const reads = "new connections get the new certificate in"
	started := func() string {
		id, err := exec.Command("docker", "compose", "-p", project, "-f", s.file, "-f", filepath.Join(filepath.Dir(s.file), "compose.inventory.yaml"), "ps", "-q", "port49-inventory").Output()
		if err != nil || strings.TrimSpace(string(id)) == "" {
			t.Fatalf("no port49-inventory container: %v", err)
		}
		out, err := exec.Command("docker", "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}}", strings.TrimSpace(string(id))).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	was, lines := started(), strings.Count(s.run("logs", "--no-color", "port49-inventory"), reads)
	end := time.Now().Add(30 * time.Hour).UTC().Truncate(time.Second)
	leaf, err := s.cas.Etcd.Issue(testpki.Leaf{CommonName: "port49-inventory", DNSNames: []string{"port49-inventory", "localhost"}, IPs: testpki.Loopback(),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: end})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := testpki.PEMs(leaf)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"port49-inventory.pem": certPEM, "port49-inventory-key.pem": keyPEM} {
		if err := os.WriteFile(filepath.Join(s.local, "etcd", name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := r.sh(renew[0]); err != nil {
		t.Fatalf("the page's docker compose up -d: %v: %s", err, shapetest.Filtered("../..", out))
	}
	shapetest.WaitFor(t, "port49-inventory to read the new certificate", 3*time.Minute, func() bool {
		log := s.run("logs", "--no-color", "port49-inventory")
		return strings.Count(log, reads) > lines && strings.Contains(log, "valid until "+end.Format(time.RFC3339))
	})
	if got := started(); got != was {
		t.Fatalf("port49-inventory restarted while it read the new certificate: %s, then %s", was, got)
	}
	// port49d still asks the service over TLS, with the CA that signed the new certificate.
	if out, err := s.compose("exec", "-T", "port49d", "port49", "inventory", "export", "--service", "https://port49-inventory:8445",
		"--ca", "/etc/port49/etcd/ca.pem", "--cert", "/etc/port49/etcd/port49d.pem", "--key", "/etc/port49/etcd/port49d-key.pem",
		"--verify-key", "/etc/port49/inventory-signing.pub").CombinedOutput(); err != nil {
		t.Fatalf("an export through the new certificate: %v: %s", err, shapetest.Filtered("../..", string(out)))
	}
	login("after port49-inventory's certificate was replaced", "leaf-01")
}
