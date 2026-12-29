package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// layoutIn is a package layout under a temp folder, with the files the daemon, the broker and the inventory
// service take from it. have names the ones to leave out.
func layoutIn(t *testing.T, leave ...string) FileLayout {
	t.Helper()
	root := t.TempDir()
	l := FileLayout{Etc: filepath.Join(root, "etc"), BrokerState: filepath.Join(root, "broker-state"),
		InventoryEtc: filepath.Join(root, "inv-etc"), InventoryState: filepath.Join(root, "inv-state"), Spool: filepath.Join(root, "spool"),
		Share: filepath.Join(root, "share")}
	files := []string{l.InventoryFile(), l.PolicyFile(), l.EtcdCA(), l.EtcdCert("port49d"), l.EtcdKey("port49d"),
		l.EtcdCert("port49-broker"), l.EtcdKey("port49-broker"), l.BrokerCert(), l.BrokerKey(), l.AttestationRoots()}
	skip := map[string]bool{}
	for _, s := range leave {
		skip[s] = true
	}
	for _, f := range files {
		if skip[f] {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		body := "x"
		if f == l.InventoryFile() {
			body = inv
		}
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(l.Spool, 0o700); err != nil {
		t.Fatal(err)
	}
	if !skip[l.BrokerState] {
		if err := os.MkdirAll(l.BrokerState, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

const minimalDaemon = "encryption:\n  current: {id: v2, secret_ref: env:PORT49_ENC_V2}\n" +
	"stores:\n  directory:\n    backend: etcd\n    etcd:\n      endpoints: [https://etcd-0:2379]\n"

const minimalBroker = "encryption:\n  current: {id: v2, secret_ref: env:PORT49_ENC_V2}\n" +
	"broker:\n  certificate_status: {disabled: true}\n  identity:\n    humans:\n      - {type: certificate, client_ca_file: /etc/port49/broker/client-ca.pem}\n" +
	"stores:\n  directory:\n    backend: etcd\n    etcd:\n      endpoints: [https://etcd-0:2379]\n"

func usesOf(c Config) map[string]PathUse {
	m := map[string]PathUse{}
	for _, u := range c.Paths {
		m[u.Setting] = u
	}
	return m
}

// A port49d.yaml with an encryption key and etcd addresses alone takes every file from the package's layout.
func TestADaemonTakesItsFilesFromThePackageLayout(t *testing.T) {
	l := layoutIn(t)
	defer UseLayout(l)()
	c, err := loadDaemonRole(t, minimalDaemon)
	if err != nil {
		t.Fatal(err)
	}
	if c.InventoryFile != l.InventoryFile() || c.Policy == nil || c.Policy.File != l.PolicyFile() {
		t.Fatalf("inventory %q, policy %+v", c.InventoryFile, c.Policy)
	}
	e := c.Stores.Directory.Etcd
	if e.CAFile != l.EtcdCA() || e.Port49d.CertFile != l.EtcdCert("port49d") || e.Port49d.KeyFile != l.EtcdKey("port49d") {
		t.Fatalf("%+v", e)
	}
	u := usesOf(c)
	for _, s := range []string{"inventory_file", "policy.file", "stores.directory.etcd.ca_file",
		"stores.directory.etcd.port49d.cert_file", "stores.directory.etcd.port49d.key_file"} {
		if !u[s].Default {
			t.Errorf("%s is not marked as a default: %+v", s, u[s])
		}
	}
	if errs := MissingDefaults(c.Paths); len(errs) != 0 {
		t.Errorf("every file is there: %v", errs)
	}
}

// A path that is written is kept and is not marked.
func TestAWrittenPathIsKeptAndNotMarkedDefault(t *testing.T) {
	defer UseLayout(layoutIn(t))()
	c, err := loadDaemonRole(t, "inventory_file: "+write(t, "mine.yaml", inv)+"\n"+minimalDaemon)
	if err != nil {
		t.Fatal(err)
	}
	if u := usesOf(c)["inventory_file"]; u.Default || !strings.HasSuffix(u.Path, "mine.yaml") || !strings.HasSuffix(c.InventoryFile, "mine.yaml") {
		t.Fatalf("%+v", u)
	}
}

// The lab's mode: a daemon with keys: and no policy gets no policy by default.
func TestADaemonWithKeysOfItsOwnGetsNoDefaultPolicy(t *testing.T) {
	defer UseLayout(layoutIn(t))()
	body := "keys:\n  prod_key:\n    current: {version: 3, secret_ref: env:T_PROD_V3}\n" + strings.SplitAfter(minimalDaemon, "\n")[0] +
		strings.SplitAfter(minimalDaemon, "\n")[1]
	setKeyEnv(t)
	t.Setenv("T_PROD_V3", "three")
	c, err := Load(write(t, "port49d.yaml", body))
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy != nil || usesOf(c)["policy.file"].Path != "" {
		t.Fatalf("policy %+v", c.Policy)
	}
}

// The inventory file's default applies only without inventory.service.
func TestTheDefaultInventoryFileIsLeftOutWithTheService(t *testing.T) {
	defer UseLayout(layoutIn(t))()
	c, err := loadDaemonRole(t, minimalDaemon+"inventory: {service: {url: \"https://inv.example:8445\", verify_key_files: [/signing.pub]}}\n")
	if c.InventoryFile != "" {
		t.Fatalf("inventory_file %q, %v", c.InventoryFile, err)
	}
	if _, ok := usesOf(c)["inventory_file"]; ok {
		t.Fatal("inventory_file recorded beside the service")
	}
}

// A default with nothing at it is refused by name, as the default, with the setting that changes it.
func TestAMissingDefaultIsRefusedByNameAsTheDefault(t *testing.T) {
	for _, c := range []struct {
		name    string
		file    func(FileLayout) string
		setting string
	}{
		{"policy", FileLayout.PolicyFile, "policy.file"},
		{"inventory", FileLayout.InventoryFile, "inventory_file"},
	} {
		root := layoutIn(t)
		leave := c.file(root)
		if err := os.Remove(leave); err != nil {
			t.Fatal(err)
		}
		restore := UseLayout(root)
		cfg, err := loadDaemonRole(t, minimalDaemon)
		restore()
		if err != nil {
			t.Fatalf("%s: Load does not read these: %v", c.name, err)
		}
		errs := MissingDefaults(cfg.Paths)
		if len(errs) != 1 {
			t.Fatalf("%s: %v", c.name, errs)
		}
		for _, want := range []string{leave, "default", c.setting} {
			if !strings.Contains(errs[0].Error(), want) {
				t.Errorf("%s: %q lacks %q", c.name, errs[0], want)
			}
		}
	}
}

// etcd's files are read at load: a missing default there says so too.
func TestAMissingDefaultEtcdFileIsRefusedAtLoad(t *testing.T) {
	root := layoutIn(t)
	if err := os.Remove(root.EtcdCA()); err != nil {
		t.Fatal(err)
	}
	defer UseLayout(root)()
	_, err := loadDaemonRole(t, minimalDaemon)
	if err == nil {
		t.Fatal("a missing etcd CA must stop the load")
	}
	for _, want := range []string{root.EtcdCA(), "default", "stores.directory.etcd.ca_file"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q lacks %q", err, want)
		}
	}
}

// The broker's file takes the broker's own certificate names, never port49d's.
func TestABrokerTakesItsOwnNames(t *testing.T) {
	l := layoutIn(t)
	defer UseLayout(l)()
	setKeyEnv(t)
	c, err := LoadBroker(write(t, "port49-broker.yaml", "inventory_file: "+write(t, "i.yaml", inv)+"\n"+minimalBroker))
	if err != nil {
		t.Fatal(err)
	}
	b := c.Broker
	if b.Listen != ":8443" || b.TLSCertFile != l.BrokerCert() || b.TLSKeyFile != l.BrokerKey() || b.StateDir != l.BrokerState ||
		b.PolicyFile != l.PolicyFile() {
		t.Fatalf("%+v", b)
	}
	e := c.Stores.Directory.Etcd
	if e.CAFile != l.EtcdCA() || e.Broker == nil || e.Broker.CertFile != l.EtcdCert("port49-broker") ||
		e.Broker.KeyFile != l.EtcdKey("port49-broker") || e.Port49d != (EtcdIdentity{}) {
		t.Fatalf("%+v", e)
	}
	if !usesOf(c)["broker.state_dir"].Default || !usesOf(c)["broker.policy_file"].Default {
		t.Fatalf("%+v", c.Paths)
	}
}

// A missing broker state folder is a refusal that says it is the default.
func TestAMissingBrokerStateDirIsRefusedAsTheDefault(t *testing.T) {
	l := layoutIn(t)
	if err := os.Remove(l.BrokerState); err != nil {
		t.Fatal(err)
	}
	defer UseLayout(l)()
	setKeyEnv(t)
	_, err := LoadBroker(write(t, "port49-broker.yaml", "inventory_file: "+write(t, "i.yaml", inv)+"\n"+minimalBroker))
	if err == nil {
		t.Fatal("a broker with no state folder must not load")
	}
	for _, want := range []string{l.BrokerState, "default", "broker.state_dir"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q lacks %q", err, want)
		}
	}
}
