package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// brokerRoleYAML is a port49-broker.yaml that loads under the broker's
// role; each test changes one key.
func brokerRoleYAML(t *testing.T) string {
	t.Helper()
	dir := storeFiles(t)
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	return strings.Join([]string{
		"inventory_file: " + write(t, "inv.yaml", inv),
		"encryption:",
		"  current: {id: v2, secret_ref: env:PORT49_ENC_V2}",
		"broker:",
		"  listen: 127.0.0.1:0",
		"  tls_cert_file: /etc/port49/broker.pem",
		"  tls_key_file: /etc/port49/broker-key.pem",
		"  identity: {humans: [{type: certificate, client_ca_file: /etc/port49/clients-ca.pem}]}",
		"  policy_file: /etc/port49/policy.yaml",
		"  state_dir: " + state,
		"  certificate_status: {disabled: true}",
		"stores:",
		"  directory:",
		"    backend: etcd",
		"    etcd:",
		"      endpoints: [https://etcd-0:2379]",
		"      ca_file: " + filepath.Join(dir, "ca.pem"),
		"      broker: {cert_file: " + filepath.Join(dir, "b.pem") + ", key_file: " + filepath.Join(dir, "b-key.pem") + "}",
	}, "\n") + "\n"
}

func loadBrokerRole(t *testing.T, raw string) (Config, error) {
	t.Helper()
	setKeyEnv(t)
	return LoadBroker(write(t, "port49-broker.yaml", raw))
}

// daemonRoleYAML is a port49d.yaml on etcd with no broker: the daemon's
// identity alone, and the policy it admits from under policy:.
func daemonRoleYAML(t *testing.T) string {
	t.Helper()
	dir := storeFiles(t)
	return withPolicy(fmt.Sprintf(sampleHead, write(t, "inv.yaml", inv))) +
		"encryption:\n  current: {id: v2, secret_ref: env:PORT49_ENC_V2}\n" +
		"policy: {file: /etc/port49/policy.yaml}\n" +
		"stores:\n  directory:\n    backend: etcd\n    etcd:\n      endpoints: [https://etcd-0:2379]\n" +
		"      ca_file: " + filepath.Join(dir, "ca.pem") + "\n" +
		"      port49d: {cert_file: " + filepath.Join(dir, "d.pem") + ", key_file: " + filepath.Join(dir, "d-key.pem") + "}\n"
}

func loadDaemonRole(t *testing.T, raw string) (Config, error) {
	t.Helper()
	setKeyEnv(t)
	return Load(write(t, "port49d.yaml", raw))
}

// A port49-broker.yaml loads under the broker's role: its policy is
// broker.policy_file, and metrics default to 127.0.0.1:9050. It names no key: the
// policy's keys: block does.
func TestABrokerConfigLoads(t *testing.T) {
	c, err := loadBrokerRole(t, brokerRoleYAML(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.Role != RoleBroker || c.Policy == nil || c.MetricsListen != "127.0.0.1:9050" || c.Broker.StateDir == "" {
		t.Fatalf("%+v", c)
	}
}

// The broker never holds a device key, nor the daemon's etcd identity, nor
// speaks TACACS+ (Review Focus 9; Rulings 1, 2): each is refused naming
// the key.
func TestTheBrokersConfigNeverNamesADeviceKey(t *testing.T) {
	for key, extra := range map[string]string{
		"keys:":                         "keys: {prod_key: {current: {version: 3, secret_ref: env:T_PROD_V3}}}\n",
		"listen":                        "listen: :49\n",
		"stores.directory.etcd.port49d": "", // added under stores.directory.etcd below
		"stores.session.etcd.port49d":   "", // a split: a session store beside the directory's, below
		"accounting":                    "accounting: {spool_path: /x/acct.jsonl}\n",
		"limits":                        "limits: {max_connections_per_device: 4}\n",
		"receipt_idle_ttl":              "receipt_idle_ttl: 5m\n",
		"platforms":                     "platforms: {arista_eos: {session_services: [shell]}}\n",
		"policy:":                       "policy: {file: /etc/port49/policy.yaml}\n",
		"broker.revocations_file":       "",
		"lab.fault_file":                "lab: {fault_file: /tmp/f}\n",
	} {
		raw := brokerRoleYAML(t) + extra
		switch key {
		case "stores.directory.etcd.port49d":
			raw = strings.Replace(raw, "      broker: {", "      port49d: {cert_file: /x, key_file: /y}\n      broker: {", 1)
		case "stores.session.etcd.port49d":
			raw += "  session:\n    backend: etcd\n    etcd:\n      endpoints: [https://etcd-1:2379]\n" +
				"      port49d: {cert_file: /x, key_file: /y}\n"
		case "broker.revocations_file":
			raw = strings.Replace(raw, "  state_dir:", "  revocations_file: /var/lib/port49/r.json\n  state_dir:", 1)
		}
		if _, err := loadBrokerRole(t, raw); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("port49-broker.yaml with %s loaded, or the refusal does not name it: %v", key, err)
		}
	}
}

// port49-broker.yaml requires each of these, naming it.
func TestTheBrokersConfigRequiresItsKeys(t *testing.T) {
	for _, cut := range []string{"state_dir:", "      broker: {",
		"  current: {id: v2"} {
		var lines []string
		for _, l := range strings.Split(brokerRoleYAML(t), "\n") {
			if !strings.Contains(l, cut) {
				lines = append(lines, l)
			}
		}
		if _, err := loadBrokerRole(t, strings.Join(lines, "\n")); err == nil {
			t.Errorf("port49-broker.yaml without %q loaded", cut)
		}
	}
}

// A store with an etcd: block is an etcd store, whether or not backend: etcd is written; written as memory beside the block, it
// is refused as a contradiction.
func TestTheBackendIsWorkedOutFromTheEtcdBlock(t *testing.T) {
	without := strings.ReplaceAll(brokerRoleYAML(t), "    backend: etcd\n", "")
	if without == brokerRoleYAML(t) {
		t.Fatal("the fixture has no backend line to leave out")
	}
	if c, err := loadBrokerRole(t, without); err != nil || c.Stores.Directory.Backend != BackendEtcd {
		t.Fatalf("without backend: %v", err)
	}
	if _, err := loadBrokerRole(t, strings.Replace(without, "  directory:\n", "  directory:\n    backend: memory\n", 1)); err == nil ||
		!strings.Contains(err.Error(), "backend is memory") {
		t.Errorf("memory beside an etcd block: %v", err)
	}
}

// port49d.yaml on etcd never names the broker's identity, never carries a
// broker: block, and names the policy it admits from (Review Focus 9;
// Rulings 1, 2).
func TestTheDaemonsConfigNeverNamesTheBrokersIdentity(t *testing.T) {
	base := daemonRoleYAML(t)
	if c, err := loadDaemonRole(t, base); err != nil || c.Policy == nil || c.Broker != nil {
		t.Fatalf("the split daemon's config: %+v %v", c, err)
	}
	withBrokerID := strings.Replace(base, "      port49d: {", "      broker: {cert_file: /x, key_file: /y}\n      port49d: {", 1)
	if _, err := loadDaemonRole(t, withBrokerID); err == nil || !strings.Contains(err.Error(), "stores.directory.etcd.broker") {
		t.Fatalf("a daemon config naming the broker's identity: %v", err)
	}
	withBlock := strings.Replace(base, "policy: {file: /etc/port49/policy.yaml}\n", brokerBlock, 1)
	if _, err := loadDaemonRole(t, withBlock); err == nil || !strings.Contains(err.Error(), "port49-broker.yaml") {
		t.Fatalf("a broker: block in port49d.yaml on etcd: %v", err)
	}
	// No policy: is the default policy, not a refusal (the default's own tests are in defaults_test.go).
	noPolicy := strings.Replace(base, "policy: {file: /etc/port49/policy.yaml}\n", "", 1)
	if c, err := loadDaemonRole(t, noPolicy); err != nil || c.Policy == nil || c.Policy.File != Layout.PolicyFile() {
		t.Fatalf("port49d.yaml on etcd with no policy: %v", err)
	}
}

// StoresBlocks reads either file's stores: block whatever role would load
// it (pre-flight I8): a 7d port49d.yaml naming both identities yields
// both, as store-roles needs; Load under the daemon's role refuses the
// same file. A block whose shape is wrong is refused by both.
func TestStoresBlocksReadsEitherFileWithNoRole(t *testing.T) {
	dir := storeFiles(t)
	both := []byte(storeDoc(dir, ""))
	sc, err := StoresBlocks(both)
	if err != nil || sc.Directory.Etcd == nil || sc.Directory.Etcd.Port49d.CertFile == "" || sc.Directory.Etcd.Broker == nil {
		t.Fatalf("a 7d file's two identities: %+v %v", sc, err)
	}
	if sc, err := StoresBlocks([]byte(brokerRoleYAML(t))); err != nil || sc.Directory.Etcd.Broker == nil ||
		sc.Directory.Etcd.Port49d.CertFile != "" {
		t.Fatalf("port49-broker.yaml: %+v %v", sc, err)
	}
	if sc, err := StoresBlocks([]byte(daemonRoleYAML(t))); err != nil || sc.Directory.Etcd.Broker != nil ||
		sc.Directory.Etcd.Port49d.CertFile == "" {
		t.Fatalf("port49d.yaml with no broker: %+v %v", sc, err)
	}
	misshapen := strings.Replace(storeDoc(dir, ""), "      endpoints: [https://etcd-0:2379]", "      endpoints: []", 1)
	if _, err := StoresBlocks([]byte(misshapen)); err == nil || !strings.Contains(err.Error(), "endpoints") {
		t.Fatalf("a store block with no endpoint was read: %v", err)
	}
}

// The rest of what port49-broker.yaml refuses: a receipt bound, and every
// lab: key but the seeds, which port49-broker mints (Ruling 2). Each is
// refused naming the key, and the seeds alone load.
func TestTheBrokersConfigRefusesWhatIsPort49dsAlone(t *testing.T) {
	for key, extra := range map[string]string{
		"receipt_max_age":         "receipt_max_age: 1h\n",
		"lab.session_attributes":  "lab: {session_attributes: [priv-lvl=15]}\n",
		"lab.command_attributes":  "lab: {command_attributes: [priv-lvl=15]}\n",
		"lab.deny_prefixes":       "lab: {deny_prefixes: [reload]}\n",
		"lab.deny_message_length": "lab: {deny_message_length: 64}\n",
		"lab.deny_session":        "lab: {deny_session: true}\n",
	} {
		if _, err := loadBrokerRole(t, brokerRoleYAML(t)+extra); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("port49-broker.yaml with %s: %v", key, err)
		}
	}
	seeds := "lab:\n  seed_token_file: /tmp/p49-seeds.jsonl\n  seed_tokens:\n    - {nas: leaf-01, username: alice}\n"
	if c, err := loadBrokerRole(t, brokerRoleYAML(t)+seeds); err != nil || len(c.Lab.SeedTokens) != 1 {
		t.Fatalf("port49-broker.yaml with lab seeds: %+v %v", c.Lab, err)
	}
}

// broker.state_dir is an absolute path to a directory that exists: the
// broker keeps its CRLs there, and a start is no time to find it missing.
// Each refusal says which.
func TestTheBrokersStateDirIsAnExistingAbsoluteDirectory(t *testing.T) {
	notDir := write(t, "plain", "x")
	l := Layout
	l.BrokerState = filepath.Join(t.TempDir(), "no-such-folder")
	defer UseLayout(l)()
	for _, c := range []struct{ dir, want string }{
		{`""`, "broker.state_dir is not set, so the default"},
		{"state", "broker.state_dir must be an absolute path"},
		{filepath.Join(t.TempDir(), "missing"), "must be a directory that exists"},
		{notDir, "must be a directory that exists"},
	} {
		var lines []string
		for _, l := range strings.Split(brokerRoleYAML(t), "\n") {
			if strings.Contains(l, "state_dir:") {
				l = "  state_dir: " + c.dir
			}
			lines = append(lines, l)
		}
		if _, err := loadBrokerRole(t, strings.Join(lines, "\n")); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("state_dir %s: %v, want %q", c.dir, err, c.want)
		}
	}
}

// port49-broker runs on etcd: with the memory store there is nothing to
// separate, and the broker runs in port49d.
func TestTheBrokerRunsOnEtcd(t *testing.T) {
	raw := brokerRoleYAML(t)
	raw = raw[:strings.Index(raw, "stores:")]
	if _, err := loadBrokerRole(t, raw); err == nil || !strings.Contains(err.Error(), "port49-broker runs on etcd") {
		t.Fatalf("port49-broker.yaml on memory: %v", err)
	}
}

// broker.state_dir is port49-broker.yaml's: in port49d.yaml it would be
// ignored, so it is refused naming the key.
func TestPort49BrokerYamlsKeysAreRefusedInPort49dYaml(t *testing.T) {
	if _, err := loadWith(t, brokerBlock+"  state_dir: /var/lib/port49\n"); err == nil ||
		!strings.Contains(err.Error(), "broker.state_dir") {
		t.Errorf("broker.state_dir in port49d.yaml: %v", err)
	}
}

// port49d on etcd mints no lab seed: port49-broker does (Ruling 2).
func TestTheDaemonOnEtcdMintsNoSeed(t *testing.T) {
	raw := daemonRoleYAML(t) + "lab:\n  seed_token_file: /tmp/p49-seeds.jsonl\n  seed_tokens:\n    - {nas: leaf-01, username: alice}\n"
	if _, err := loadDaemonRole(t, raw); err == nil || !strings.Contains(err.Error(), "lab.seed_tokens") {
		t.Fatalf("seeds in port49d.yaml on etcd: %v", err)
	}
}

// policy: names its file, and watch_interval is bounded as
// broker.policy_watch_interval is.
func TestThePolicyBlock(t *testing.T) {
	c, err := loadDaemonRole(t, daemonRoleYAML(t))
	if err != nil || c.Policy.File != "/etc/port49/policy.yaml" || c.Policy.WatchInterval != 5*time.Second ||
		c.Admission != nil {
		t.Fatalf("%+v %v", c.Policy, err)
	}
	for block, want := range map[string]string{
		"policy: {file: /p.yaml, watch_interval: 500ms}\n": "policy.watch_interval must be between 1s and 5m",
		"policy: {file: /p.yaml, watch_interval: 6m}\n":    "policy.watch_interval must be between 1s and 5m",
	} {
		raw := strings.Replace(daemonRoleYAML(t), "policy: {file: /etc/port49/policy.yaml}\n", block, 1)
		if _, err := loadDaemonRole(t, raw); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", strings.TrimSpace(block), err, want)
		}
	}
	// policy: with no file takes the default file, and keeps the interval it names.
	raw := strings.Replace(daemonRoleYAML(t), "policy: {file: /etc/port49/policy.yaml}\n", "policy: {watch_interval: 10s}\n", 1)
	if c, err := loadDaemonRole(t, raw); err != nil || c.Policy.File != Layout.PolicyFile() || c.Policy.WatchInterval != 10*time.Second {
		t.Errorf("policy: with no file on etcd: %v", err)
	}
	raw = strings.Replace(daemonRoleYAML(t), "policy: {file: /etc/port49/policy.yaml}\n",
		"policy: {file: /p.yaml, watch_interval: 30s}\n", 1)
	if c, err := loadDaemonRole(t, raw); err != nil || c.Policy.WatchInterval != 30*time.Second {
		t.Fatalf("30s: %+v %v", c.Policy, err)
	}
}

// port49-broker.yaml with no broker: block is refused, named: it would
// have no listener and no policy.
func TestTheBrokersConfigRequiresABrokerBlock(t *testing.T) {
	var lines []string
	in := false
	for _, l := range strings.Split(brokerRoleYAML(t), "\n") {
		switch {
		case l == "broker:":
			in = true
			continue
		case in && strings.HasPrefix(l, "  "):
			continue
		}
		in = false
		lines = append(lines, l)
	}
	if _, err := loadBrokerRole(t, strings.Join(lines, "\n")); err == nil || !strings.Contains(err.Error(), "broker: is required") {
		t.Fatalf("port49-broker.yaml with no broker: block: %v", err)
	}
}

// inventory.service is applied against the policy in force, so policy:
// with no broker is enough for it (decision 29; Task 13 review M-4).
func TestTheInventoryServiceTakesThePolicyBlock(t *testing.T) {
	c, err := loadService(t, false, false, serviceBlock(t)+"policy: {file: /etc/port49/p.yaml}\n")
	if err != nil || c.InventoryService == nil || c.Policy == nil || c.Broker != nil {
		t.Fatalf("%+v %v", c.Policy, err)
	}
}

// StoresBlocks refuses a stale seed key with staleSeedKeys' line, naming
// the minter, before the strict decode can say only that the field is
// unknown (Task 13 review M-5).
func TestStoresBlocksSaysWhereAStaleSeedKeyWent(t *testing.T) {
	raw := storeDoc(storeFiles(t), "") + "lab:\n  seed_tokens:\n    - {nas: leaf-01, username: alice, secret: x}\n"
	if _, err := StoresBlocks([]byte(raw)); err == nil || !strings.Contains(err.Error(), `"secret" was removed`) {
		t.Fatalf("%v", err)
	}
}

// Under the broker's role the kept CRLs sit in broker.state_dir, so a list
// whose kept file would be another file the broker names is refused
// (Task 13 review M-6).
func TestTheBrokersKeptListsAreInItsStateDir(t *testing.T) {
	raw := brokerRoleYAML(t)
	state := regexp.MustCompile(`(?m)^  state_dir: (\S+)$`).FindStringSubmatch(raw)[1]
	raw = strings.Replace(raw, "  policy_file: /etc/port49/policy.yaml", "  policy_file: "+filepath.Join(state, "crl-main.der"), 1)
	raw = strings.Replace(raw, "  certificate_status: {disabled: true}",
		"  certificate_status: {crls: [{name: main, file: /etc/port49/main.crl, issuer_file: /etc/port49/ca.pem}]}", 1)
	if _, err := loadBrokerRole(t, raw); err == nil || !strings.Contains(err.Error(), "its kept list") ||
		!strings.Contains(err.Error(), "broker.policy_file") {
		t.Fatalf("%v", err)
	}
}

// broker.state_dir holds what the broker alone writes (its kept CRLs, and
// from Task 15 its copy of the marks), so it is fenced as the revocations
// file is: never a directory others can write, and never inside, nor
// around, a directory the inventory service rewrites (Task 13 review I-2).
// A 0700 or 0750 directory, as a container or Kubernetes volume mounts
// one, loads.
func TestTheBrokersStateDirIsItsOwn(t *testing.T) {
	stateOf := func(raw string) string {
		return regexp.MustCompile(`(?m)^  state_dir: (\S+)$`).FindStringSubmatch(raw)[1]
	}
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777} {
		raw := brokerRoleYAML(t)
		if err := os.Chmod(stateOf(raw), mode); err != nil {
			t.Fatal(err)
		}
		if _, err := loadBrokerRole(t, raw); err == nil || !strings.Contains(err.Error(), "broker.state_dir") ||
			!strings.Contains(err.Error(), "chmod 0700 it, or point broker.state_dir at a 0700 directory of its own inside the volume") {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o700, 0o750} {
		raw := brokerRoleYAML(t)
		if err := os.Chmod(stateOf(raw), mode); err != nil {
			t.Fatal(err)
		}
		if _, err := loadBrokerRole(t, raw); err != nil {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	// The inventory service's directories, by key.
	withService := func(raw, stateDir, mirrorDir string) string {
		raw = regexp.MustCompile(`(?m)^inventory_file: .*\n`).ReplaceAllString(raw, "")
		block := strings.Replace(serviceBlock(t), "    state_dir: /var/lib/port49/inventory\n", "    state_dir: "+stateDir+"\n", 1)
		if mirrorDir != "" {
			block += "    mirror_dir: " + mirrorDir + "\n"
		}
		return raw + block
	}
	for _, c := range []struct {
		name string
		edit func(state string) (svcState, mirror string)
		want string
	}{
		{"inside the service's state_dir", func(s string) (string, string) { return filepath.Dir(s), "" },
			"inventory.service.state_dir"},
		{"around the service's state_dir", func(s string) (string, string) { return filepath.Join(s, "inv"), "" },
			"inventory.service.state_dir"},
		{"the service's mirror_dir", func(s string) (string, string) { return "/var/lib/port49/inventory", s },
			"inventory.service.mirror_dir"},
	} {
		raw := brokerRoleYAML(t)
		svc, mirror := c.edit(stateOf(raw))
		if _, err := loadBrokerRole(t, withService(raw, svc, mirror)); err == nil || !strings.Contains(err.Error(), "broker.state_dir") ||
			!strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	raw := brokerRoleYAML(t)
	if c, err := loadBrokerRole(t, withService(raw, "/var/lib/port49/inventory", "/var/lib/port49/mirror")); err != nil ||
		c.InventoryService == nil {
		t.Errorf("disjoint directories: %v", err)
	}
}

// A port49d with no broker of its own lets nobody log in, so a half-written broker: block is never answered with
// "remove it".
func TestABrokerBlockWithAKeyMissingIsNotAdvisedAway(t *testing.T) {
	_, err := loadWith(t, "broker: {identity: {humans: [{type: certificate, client_ca_file: /ca.pem}]}, tls_cert_file: /c.pem}\n")
	if err == nil || !strings.Contains(err.Error(), "broker.revocations_file is required when broker: is present") ||
		strings.Contains(err.Error(), "remove") {
		t.Errorf("a broker: block with no listen: %v", err)
	}
}

// With no policy port49d never reloads the inventory, so the limit on a reload is said to do nothing, if written.
func TestARemovalLimitThatDoesNothingIsSaid(t *testing.T) {
	const said = "inventory.max_removed_percent does nothing"
	for extra, want := range map[string]bool{
		"":                                       false,
		"inventory: {max_removed_percent: 5}\n":  true,
		"inventory: {max_removed_percent: 10}\n": true, // the default, written
		"inventory: {max_removed_percent: 5}\npolicy: {file: /p.yaml}\n": false,
	} {
		c, err := loadWith(t, extra)
		if err != nil {
			t.Fatalf("%q: %v", extra, err)
		}
		if got := strings.Contains(strings.Join(c.Notices, "\n"), said); got != want {
			t.Errorf("%q: notices %q, want it said: %v", extra, c.Notices, want)
		}
	}
}

func TestAConnectionLimitThatDoesNothingIsSaid(t *testing.T) {
	for _, key := range []string{"max_connection_changes: 5", "approve_changes: 7f3a91c2d4e5b608"} {
		said := "inventory." + strings.Split(key, ":")[0] + " does nothing"
		for extra, want := range map[string]bool{
			"inventory: {" + key + "}\n":                          true,
			"inventory: {" + key + "}\npolicy: {file: /p.yaml}\n": false,
		} {
			c, err := loadWith(t, extra)
			if err != nil {
				t.Fatalf("%q: %v", extra, err)
			}
			if got := strings.Contains(strings.Join(c.Notices, "\n"), said); got != want {
				t.Errorf("%q: notices %q, want it said: %v", extra, c.Notices, want)
			}
		}
	}
}

// broker.issuing_ca_dir names a folder that something else fills (a mounted Secret) and
// the broker only reads. It is absolute and apart from broker.state_dir; whether it exists
// is not checked at load, because revoke --offline and forget-issuing-ca load this config
// without the CA.
func TestTheBrokersIssuingCADirIsAbsoluteAndApartFromTheStateDir(t *testing.T) {
	stateOf := func(raw string) string {
		return regexp.MustCompile(`(?m)^  state_dir: (\S+)$`).FindStringSubmatch(raw)[1]
	}
	withDir := func(raw, dir string) string {
		return strings.Replace(raw, "  certificate_status:", "  issuing_ca_dir: "+dir+"\n  certificate_status:", 1)
	}
	for _, c := range []struct {
		name string
		dir  func(state string) string
		want string
	}{
		{"relative", func(string) string { return "issuing-ca" }, "broker.issuing_ca_dir must be an absolute path"},
		{"the state_dir itself", func(s string) string { return s }, "broker.issuing_ca_dir may not be broker.state_dir"},
		{"inside the state_dir", func(s string) string { return filepath.Join(s, "ca") }, "broker.issuing_ca_dir may not be broker.state_dir"},
		{"around the state_dir", func(s string) string { return filepath.Dir(s) }, "broker.issuing_ca_dir may not be broker.state_dir"},
		{"a folder that is not there", func(string) string { return filepath.Join(t.TempDir(), "missing") }, ""},
		{"a good folder", func(string) string { return t.TempDir() }, ""},
	} {
		raw := brokerRoleYAML(t)
		c2, err := loadBrokerRole(t, withDir(raw, c.dir(stateOf(raw))))
		if c.want == "" {
			if err != nil || c2.Broker.IssuingCADir == "" {
				t.Errorf("%s: %v (dir %q)", c.name, err, c2.Broker.IssuingCADir)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	raw := brokerRoleYAML(t)
	if c2, err := loadBrokerRole(t, raw); err != nil || c2.Broker.IssuingCADir != "" {
		t.Errorf("absent: %v, %q", err, c2.Broker.IssuingCADir)
	}
}

// In port49d.yaml the setting would be ignored, so it is refused naming the key.
func TestIssuingCADirIsRefusedInPort49dYaml(t *testing.T) {
	if _, err := loadWith(t, brokerBlock+"  issuing_ca_dir: /etc/port49/issuing-ca\n"); err == nil ||
		!strings.Contains(err.Error(), "broker.issuing_ca_dir") {
		t.Errorf("broker.issuing_ca_dir in port49d.yaml: %v", err)
	}
}
