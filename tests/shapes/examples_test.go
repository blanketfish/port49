package shapes

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// The systemd roots the shipped files name, each moved under a temporary
// directory by a plain string replacement, as the lab's unit tests do
// (tests/lab/directory_e2e_unit_test.go).
var roots = []string{"/etc/port49", "/var/spool/port49d", "/var/lib/port49-broker", "/var/lib/port49-inventory", "/usr/share/port49"}

// yubicoRoots is where every shipped broker config looks for Yubico's attestation roots.
const yubicoRoots = "/usr/share/port49/yubico-piv-attestation-roots.pem"

// tree is a temporary filesystem the shipped files can be loaded against: the
// files the loaders insist on reading, made with obviously fake content, in
// directories at the modes the fence wants.
type tree struct {
	t    *testing.T
	dir  string
	move func(string) string
}

func newTree(t *testing.T) *tree {
	t.Helper()
	dir := t.TempDir()
	// t.TempDir is 0777 under the umask; the fence refuses a group-writable ancestor.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	tr := &tree{t: t, dir: dir}
	// The files a shipped config leaves out are looked for where the package puts them, here under the tree.
	t.Cleanup(config.UseLayout(config.FileLayout{Etc: filepath.Join(dir, "/etc/port49"),
		BrokerState: filepath.Join(dir, "/var/lib/port49-broker"), InventoryEtc: filepath.Join(dir, "/etc/port49-inventory"),
		InventoryState: filepath.Join(dir, "/var/lib/port49-inventory"), Spool: filepath.Join(dir, "/var/spool/port49d"),
		Share: filepath.Join(dir, "/usr/share/port49")}))
	tr.move = func(s string) string {
		for _, r := range roots {
			s = strings.ReplaceAll(s, r, filepath.Join(dir, r))
		}
		return s
	}
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{"/etc/port49", 0o755}, {"/etc/port49/keys", 0o750}, {"/etc/port49/secrets", 0o755},
		{"/etc/port49/etcd", 0o755}, {"/etc/port49/broker", 0o755},
		{"/var/spool/port49d", 0o700}, {"/var/lib/port49-broker", 0o700},
	} {
		tr.mkdir(d.path, d.mode)
	}
	for _, f := range []string{
		"/etc/port49/etcd/ca.pem", "/etc/port49/etcd/port49d.pem", "/etc/port49/etcd/port49d-key.pem",
		"/etc/port49/etcd/port49-broker.pem", "/etc/port49/etcd/port49-broker-key.pem",
		"/etc/port49/broker/broker.pem", "/etc/port49/broker/broker-key.pem", "/etc/port49/broker/client-ca.pem",
		"/etc/port49/broker/broker-ca.pem",
		"/etc/port49/tls/server.pem", "/etc/port49/tls/server-key.pem", "/etc/port49/tls/device-ca.pem",
	} {
		tr.write(f, "not-a-real-pem\n", 0o600)
	}
	// The package and the image put the real file here, root-owned and 0644.
	tr.write(yubicoRoots, read(t, "packaging/yubico/yubico-piv-attestation-roots.pem"), 0o644)
	tr.write("/etc/port49/secrets/encryption.key", "not-a-real-key-v1-not-a-real-key", 0o400)
	tr.write("/etc/port49/secrets/broker-encryption.key", "not-a-real-key-v1-not-a-real-key", 0o400)
	tr.write("/etc/port49/keys/example-v1", "not-a-real-key-v1\n", 0o440)
	return tr
}

func (tr *tree) mkdir(abs string, mode os.FileMode) {
	tr.t.Helper()
	p := filepath.Join(tr.dir, abs)
	if err := os.MkdirAll(p, mode); err != nil {
		tr.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		tr.t.Fatal(err)
	}
}

func (tr *tree) write(abs, body string, mode os.FileMode) {
	tr.t.Helper()
	p := filepath.Join(tr.dir, abs)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		tr.t.Fatal(err)
	}
	// a file made 0400 cannot be opened for writing again
	_ = os.Remove(p)
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		tr.t.Fatal(err)
	}
}

// install writes a shipped config, moved, as abs under the tree.
func (tr *tree) install(rel, abs string) string {
	tr.t.Helper()
	tr.write(abs, tr.move(read(tr.t, rel)), 0o644)
	return filepath.Join(tr.dir, abs)
}

// load installs the four files of a shipped set and loads both configs.
func (tr *tree) load(dir string) (d, b config.Config) {
	tr.t.Helper()
	tr.install(dir+"/policy.yaml", "/etc/port49/policy.yaml")
	tr.install(dir+"/inventory.yaml", "/etc/port49/inventory.yaml")
	dp := tr.install(dir+"/port49d.yaml", "/etc/port49/port49d.yaml")
	bp := tr.install(dir+"/port49-broker.yaml", "/etc/port49/port49-broker.yaml")
	d, err := config.Load(dp)
	if err != nil {
		tr.t.Fatalf("port49d.yaml does not load: %v", err)
	}
	b, err = config.LoadBroker(bp)
	if err != nil {
		tr.t.Fatalf("port49-broker.yaml does not load: %v", err)
	}
	return d, b
}

func TestTheSystemdConfigsLoad(t *testing.T) {
	tr := newTree(t)
	d, b := tr.load("deploy/systemd/config")
	// Left out, it is the default: /etc/port49/keys, where `port49d key device` writes.
	if want := "/etc/port49/keys"; d.KeySecretRefs.FileDir != want {
		t.Errorf("key_secret_refs.file_dir is %q, want %s", d.KeySecretRefs.FileDir, want)
	}
	for _, name := range []string{"port49d.yaml", "port49-broker.yaml"} {
		if strings.Contains(read(t, "deploy/systemd/config/"+name), "admin_socket") {
			t.Errorf("%s names admin_socket, which was removed", name)
		}
	}
	if got := len(d.Stores.Directory.Etcd.Endpoints); got != 3 {
		t.Errorf("port49d names %d etcd endpoints, want 3", got)
	}
	if got := len(b.Stores.Directory.Etcd.Endpoints); got != 3 {
		t.Errorf("the broker names %d etcd endpoints, want 3", got)
	}
	if d.Limits.MaxConnections != 0 {
		t.Errorf("limits.max_connections is %d: leave it unset, so it is sized from LimitNOFILE", d.Limits.MaxConnections)
	}
	if d.TLSListener != nil {
		t.Error("tls_listener is on in the shipped file; it ships commented out")
	}
}

// The switch to port49-inventory: the shipped service config loads, and the two others load with their commented block in
// place of inventory_file, and with nothing else to fill in but the URL.
func TestTheInventoryServiceConfigsLoad(t *testing.T) {
	tr := newTree(t)
	tr.load("deploy/systemd/config") // the files the three name
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, pub, err := edkey.EncodeEd25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	tr.mkdir("/etc/port49-inventory", 0o755)
	tr.mkdir("/etc/port49-inventory/signing", 0o700)
	tr.write("/etc/port49-inventory/signing/signing.key", string(key), 0o600)
	tr.write("/etc/port49/inventory-signing.pub", string(pub), 0o644)
	tr.write("/etc/port49-inventory/source-token", "not-a-real-token", 0o400)
	svc, err := inventory.Load(tr.install("deploy/systemd/config/port49-inventory.yaml", "/etc/port49-inventory/port49-inventory.yaml"))
	if err != nil {
		t.Fatalf("port49-inventory.yaml does not load: %v", err)
	}
	for name, load := range map[string]func(string) (config.Config, error){"port49d.yaml": config.Load, "port49-broker.yaml": config.LoadBroker} {
		body, err := shapetest.UseInventoryService(read(t, "deploy/systemd/config/"+name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		tr.write("/etc/port49/"+name, tr.move(body), 0o644)
		c, err := load(filepath.Join(tr.dir, "/etc/port49", name))
		if err != nil {
			t.Fatalf("%s with inventory.service: %v", name, err)
		}
		// A SIGHUP reads the service block again, from the same bytes: with the shipped configs, which leave etcd's CA out, it must
		// get what the start got, or a removed signing key stays trusted until a restart.
		role := config.RoleDaemon
		if name == "port49-broker.yaml" {
			role = config.RoleBroker
		}
		again, err := config.InventoryServiceOf([]byte(tr.move(body)), role)
		if err != nil || again == nil || !reflect.DeepEqual(again.VerifyKeyFiles, c.InventoryService.VerifyKeyFiles) || again.CAFile != c.InventoryService.CAFile {
			t.Errorf("%s: a reload reads %+v (%v), the start read %+v", name, again, err, c.InventoryService)
		}
		is := c.InventoryService
		if c.InventoryFile != "" || is == nil {
			t.Fatalf("%s: inventory_file %q, service %v", name, c.InventoryFile, is)
		}
		if is.CAFile != svc.ClientCAFile {
			t.Errorf("%s trusts %s for the service, which trusts %s for it: the page says both are etcd's CA", name, is.CAFile, svc.ClientCAFile)
		}
		// The service listens where the two ask, on a port the broker does not have.
		if _, port, _ := net.SplitHostPort(svc.Listen); !strings.HasSuffix(is.URL, ":"+port) || c.Broker != nil && c.Broker.Listen == svc.Listen {
			t.Errorf("%s: url %s, and the service listens on %s", name, is.URL, svc.Listen)
		}
		// Each directory is one that tmpfiles.d makes, or port49d's own in its spool.
		want := map[string]string{"port49d.yaml": "/var/spool/port49d/inventory", "port49-broker.yaml": "/var/lib/port49-broker-inventory"}[name]
		if is.StateDir != filepath.Join(tr.dir, want) {
			t.Errorf("%s: state_dir %s, want %s", name, is.StateDir, want)
		}
	}
}

// The compose stack's service config loads with the files that setup.sh writes beside it.
func TestTheComposeInventoryConfigLoads(t *testing.T) {
	tr := newTree(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := edkey.EncodeEd25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	tr.mkdir("/etc/port49-inventory/signing", 0o700)
	tr.write("/etc/port49-inventory/signing/signing.key", string(key), 0o600)
	tr.write("/etc/port49-inventory/source-token", "not-a-real-token", 0o600)
	tr.install("deploy/compose/config/policy.yaml", "/etc/port49-inventory/policy.yaml")
	svc, err := inventory.Load(tr.install("deploy/compose/config/port49-inventory.yaml", "/etc/port49-inventory/port49-inventory.yaml"))
	if err != nil {
		t.Fatalf("port49-inventory.yaml does not load: %v", err)
	}
	setup := read(t, "deploy/compose/setup.sh")
	for _, f := range []string{svc.TLSCertFile, svc.TLSKeyFile, svc.ClientCAFile, svc.PolicyFile} {
		if name := filepath.Base(f); !strings.Contains(setup, `"$I/`+name+`"`) {
			t.Errorf("setup.sh doesn't write %s", name)
		}
	}
	// The address that inventory-switch writes into the two other configs.
	if _, port, _ := net.SplitHostPort(svc.Listen); !strings.Contains(read(t, "deploy/compose/inventory-switch/main.go"), `"https://port49-inventory:`+port+`"`) ||
		!strings.Contains(read(t, "deploy/compose/compose.inventory.yaml"), "\n  port49-inventory:\n") {
		t.Errorf("port49d and the broker don't ask where the service listens, %s", svc.Listen)
	}
}

// The TLS listener ships commented out, with its port. Uncommented, the file
// still loads.
func TestTheTLSListenerIsCommentedOut(t *testing.T) {
	raw := read(t, "deploy/systemd/config/port49d.yaml")
	block := regexp.MustCompile(`(?m)^# tls_listener:\n(?:#[^\n]*\n)+`).FindString(raw)
	if block == "" || !strings.Contains(block, `listen: ":300"`) {
		t.Fatalf("no commented # tls_listener: block with listen: \":300\"")
	}
	var live []string
	for _, ln := range strings.Split(strings.TrimSuffix(block, "\n"), "\n") {
		live = append(live, strings.TrimPrefix(strings.TrimPrefix(ln, "#"), " "))
	}
	tr := newTree(t)
	tr.install("deploy/systemd/config/policy.yaml", "/etc/port49/policy.yaml")
	tr.install("deploy/systemd/config/inventory.yaml", "/etc/port49/inventory.yaml")
	tr.write("/etc/port49/port49d.yaml", tr.move(strings.Replace(raw, block, strings.Join(live, "\n")+"\n", 1)), 0o644)
	c, err := config.Load(filepath.Join(tr.dir, "/etc/port49/port49d.yaml"))
	if err != nil {
		t.Fatalf("with tls_listener uncommented: %v", err)
	}
	if c.TLSListener == nil || c.TLSListener.Listen != ":300" {
		t.Errorf("tls_listener resolved to %+v", c.TLSListener)
	}
}

func TestTheStoreExamplesLoad(t *testing.T) {
	for _, set := range []string{"single-site", "multi-region"} {
		t.Run(set, func(t *testing.T) {
			tr := newTree(t)
			// the fragments are the stores: blocks of the systemd shape's files, so
			// the rest comes from it
			tr.install("deploy/systemd/config/policy.yaml", "/etc/port49/policy.yaml")
			tr.install("deploy/systemd/config/inventory.yaml", "/etc/port49/inventory.yaml")
			dp := tr.install("deploy/examples/stores/"+set+"/port49d.yaml", "/etc/port49/port49d.yaml")
			bp := tr.install("deploy/examples/stores/"+set+"/port49-broker.yaml", "/etc/port49/port49-broker.yaml")
			d, err := config.Load(dp)
			if err != nil {
				t.Fatalf("port49d.yaml: %v", err)
			}
			if _, err := config.LoadBroker(bp); err != nil {
				t.Fatalf("port49-broker.yaml: %v", err)
			}
			if set != "multi-region" {
				return
			}
			if got := len(d.Stores.Directory.Etcd.Endpoints); got != 3 {
				t.Errorf("stores.directory has %d members, want 3 (one per region)", got)
			}
			hosts := map[string]bool{}
			for _, e := range d.Stores.Directory.Etcd.Endpoints {
				hosts[e] = true
			}
			if len(hosts) != 3 {
				t.Errorf("stores.directory repeats a member: %v", d.Stores.Directory.Etcd.Endpoints)
			}
			if d.Stores.Shared || d.Stores.Session.Etcd == nil || len(d.Stores.Session.Etcd.Endpoints) == 0 {
				t.Fatalf("stores.session has no endpoints of its own (shared: %v)", d.Stores.Shared)
			}
			for _, e := range d.Stores.Session.Etcd.Endpoints {
				if hosts[e] {
					t.Errorf("stores.session shares the directory's member %s", e)
				}
			}
		})
	}
}

// Every shipped broker config trusts the Yubico roots the package and image carry, and the file
// loads as the broker loads it (through the file fence, then as roots). Naming the roots moved each
// config from the client_ca_file shorthand to broker.identity; that must change nothing about who
// can log in, so the same config with the shorthand put back resolves to the same broker.
func TestTheShippedBrokerConfigsTrustTheShippedYubicoRoots(t *testing.T) {
	for name, c := range map[string]struct{ set, dir string }{
		"systemd":      {"deploy/systemd/config", "deploy/systemd/config"},
		"compose":      {"deploy/compose/config", "deploy/compose/config"},
		"single-site":  {"deploy/systemd/config", "deploy/examples/stores/single-site"},
		"multi-region": {"deploy/systemd/config", "deploy/examples/stores/multi-region"},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t)
			tr.install(c.set+"/policy.yaml", "/etc/port49/policy.yaml")
			tr.install(c.set+"/inventory.yaml", "/etc/port49/inventory.yaml")
			raw := read(t, c.dir+"/port49-broker.yaml")
			if strings.Contains(raw, "\n  client_ca_file:") {
				t.Fatalf("%s still uses the client_ca_file shorthand, so it names no attestation roots", c.dir)
			}
			// The smokes' own roots go in through shapetest.AdminBroker: it has to take every shipped broker config.
			shapetest.AdminBroker(t, raw, "/etc/port49/broker/attestation-roots.pem")
			bp := tr.install(c.dir+"/port49-broker.yaml", "/etc/port49/port49-broker.yaml")
			b, err := config.LoadBroker(bp)
			if err != nil {
				t.Fatal(err)
			}
			id := b.Broker.Identity
			if id == nil || id.PerLoginMFA == nil || id.PerLoginMFA.AttestationRootsFile != tr.move(yubicoRoots) {
				t.Fatalf("the config does not name %s as attestation_roots_file: %+v", yubicoRoots, id)
			}
			pem, err := fence.Read(id.PerLoginMFA.AttestationRootsFile, 1<<20, "attestation roots file")
			if err != nil {
				t.Fatalf("the broker's file check refuses the shipped roots: %v", err)
			}
			a, err := pivattest.ParseAnchors(pem)
			if err != nil || a.NumRoots != 2 {
				t.Fatalf("the shipped roots parse to %d roots, err %v; want the two Yubico roots", a.NumRoots, err)
			}

			// The same config with the shorthand put back: the identity block is replaced by
			// client_ca_file naming its one x509 anchor.
			lines := strings.Split(raw, "\n")
			var short []string
			for i := 0; i < len(lines); i++ {
				if lines[i] != "  identity:" {
					short = append(short, lines[i])
					continue
				}
				short = append(short, "  client_ca_file: "+strings.TrimPrefix(id.X509AnchorFile, tr.dir))
				for i+1 < len(lines) && (strings.HasPrefix(lines[i+1], "    ") || lines[i+1] == "") {
					i++
				}
			}
			tr.write("/etc/port49/port49-broker-shorthand.yaml", tr.move(strings.Join(short, "\n")), 0o644)
			s, err := config.LoadBroker(filepath.Join(tr.dir, "/etc/port49/port49-broker-shorthand.yaml"))
			if err != nil {
				t.Fatalf("the shorthand form does not load: %v", err)
			}
			if !s.Broker.Identity.Shorthand || id.Shorthand {
				t.Fatalf("shorthand flags: shorthand form %v, shipped form %v", s.Broker.Identity.Shorthand, id.Shorthand)
			}
			s.Broker.Identity.Shorthand, s.Broker.Identity.PerLoginMFA = false, nil
			want := *id
			want.PerLoginMFA = nil
			if !reflect.DeepEqual(*s.Broker.Identity, want) || s.Broker.ClientCAFile != b.Broker.ClientCAFile {
				t.Errorf("the shorthand form resolves differently:\nshorthand: %+v\nshipped:   %+v", *s.Broker.Identity, want)
			}
			if len(id.OIDC) != 0 || id.Issuance != nil || id.X509Machine != nil {
				t.Errorf("the shipped identity adds a way to log in beyond its x509 CA: %+v", id)
			}
			if s.Broker.ClientCAFile == "" || s.Broker.ClientCAFile != id.X509AnchorFile {
				t.Errorf("the CA that signs client certificates is %q in the shorthand form and %q in the shipped form", s.Broker.ClientCAFile, id.X509AnchorFile)
			}
		})
	}
}

var (
	privateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY`)
	secretRef  = regexp.MustCompile(`secret_ref:\s*"?([^\s"}]+)`)
)

func TestNoExampleHoldsASecret(t *testing.T) {
	n := 0
	err := filepath.WalkDir(filepath.Join("..", "..", "deploy"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.Contains(filepath.ToSlash(p), "/deploy/compose/local/") {
			return nil // the trial PKI, generated and git-ignored
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n++
		if privateKey.Match(raw) {
			t.Errorf("%s holds a private key", p)
		}
		for _, m := range secretRef.FindAllStringSubmatch(string(raw), -1) {
			if !strings.HasPrefix(m[1], "env:PORT49_") && !strings.HasPrefix(m[1], "file:") {
				t.Errorf("%s: secret_ref %q is neither env:PORT49_... nor file:", p, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("walked no file under deploy/")
	}
}

// The compose etcd is pinned by the digest the chart's example pins, and port49d and the broker carry the
// chart's hardening: a tag can move, and a container with a writable root and every capability is more than it needs.
func TestComposeIsPinnedAndHardenedLikeTheChart(t *testing.T) {
	digest := regexp.MustCompile(`etcd:v[0-9.]+@sha256:[0-9a-f]{64}`)
	compose := read(t, "deploy/compose/compose.yaml")
	want := digest.FindString(read(t, "deploy/helm/port49/examples/etcd/statefulset.yaml"))
	if want == "" || !strings.Contains(compose, want) {
		t.Errorf("compose's etcd is not pinned to the chart's %q", want)
	}
	compose += read(t, "deploy/compose/compose.inventory.yaml")
	for _, svc := range []string{"port49-broker", "port49d", "port49-inventory"} {
		i := strings.Index(compose, "\n  "+svc+":\n")
		if i < 0 {
			t.Fatalf("no %s service", svc)
		}
		block := compose[i+1:]
		if end := regexp.MustCompile("\n  [a-z]").FindStringIndex(block[3:]); end != nil {
			block = block[:3+end[0]] // up to the next service
		}
		for _, line := range []string{"no-new-privileges:true", "cap_drop: [ALL]", "read_only: true"} {
			if !strings.Contains(block, line) {
				t.Errorf("%s lacks %q", svc, line)
			}
		}
	}
}

// etcdValues are the compaction and quota every shipped etcd shape carries,
// read from the first systemd example: the one place they are stated, so the
// other shapes cannot drift from it.
func etcdValues(t *testing.T) (mode, retention, quota string) {
	t.Helper()
	var y map[string]any
	if err := yaml.Unmarshal([]byte(read(t, "deploy/systemd/examples/etcd-1.yaml")), &y); err != nil {
		t.Fatal(err)
	}
	mode, retention, quota = fmt.Sprint(y["auto-compaction-mode"]), fmt.Sprint(y["auto-compaction-retention"]),
		fmt.Sprint(y["quota-backend-bytes"])
	if mode == "<nil>" || retention == "<nil>" || quota == "<nil>" {
		t.Fatal("etcd-1.yaml lacks compaction or a quota")
	}
	// One hour of history at the design rate (~150 MB/min) does not fit the 8 GiB
	// quota; every use of history handles ErrCompacted by rescanning (load run 4).
	if retention != "10m" || quota != "8589934592" {
		t.Fatalf("etcd-1.yaml retention %q, quota %q; want 10m and 8589934592", retention, quota)
	}
	return mode, retention, quota
}

// Every shipped etcd shape compacts and has a quota: without them etcd's
// defaults fill a 2 GiB backend and refuse every write (load run 3). The
// systemd examples are held to etcd-1.yaml in units_test.go.
func TestEveryShippedEtcdShapeCompactsAndHasAQuota(t *testing.T) {
	mode, retention, quota := etcdValues(t)
	for file, wants := range map[string][]string{
		"deploy/compose/compose.yaml": {
			"ETCD_AUTO_COMPACTION_MODE: " + mode, "ETCD_AUTO_COMPACTION_RETENTION: " + retention,
			`ETCD_QUOTA_BACKEND_BYTES: "` + quota + `"`},
		"deploy/helm/port49/examples/etcd/statefulset.yaml": {
			"{name: ETCD_AUTO_COMPACTION_MODE, value: " + mode + "}",
			`{name: ETCD_AUTO_COMPACTION_RETENTION, value: "` + retention + `"}`,
			`{name: ETCD_QUOTA_BACKEND_BYTES, value: "` + quota + `"}`},
	} {
		body := read(t, file)
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", file, want)
			}
		}
	}
}
