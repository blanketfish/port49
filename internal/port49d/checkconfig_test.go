package port49d

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/secretref"
)

func TestCheckConfigUsage(t *testing.T) {
	for _, args := range [][]string{{"extra"}, {"--nope"}} {
		var out, errw bytes.Buffer
		if code := checkConfigCmd("port49d", config.RoleDaemon, "/nonexistent", args, &out, &errw); code != 2 {
			t.Errorf("%q: exit %d", args, code)
		}
		if !strings.Contains(errw.String(), `Run "port49d check-config --help" for the flags.`) || out.Len() != 0 {
			t.Errorf("%q: stderr %q, stdout %q", args, errw.String(), out.String())
		}
	}
}

// A clean tree: exit 0, one not-checked line per env: reference (named by key, not by variable), the binds,
// and the total with the count.
func TestCheckConfigOnACleanTreeExitsZero(t *testing.T) {
	cfgPath := writeRunConfig(t, brokerConfig(t, minimalPolicy).Broker)
	var out bytes.Buffer
	if n := checkConfig(cfgPath, config.RoleDaemon, &out); n != 0 {
		t.Fatalf("%d refusals:\n%s", n, out.String())
	}
	for _, want := range []string{
		`port49d check-config: not checked (an env: reference; the service reads it from its own environment, which this shell can't see): encryption.current.secret_ref (id "v1")`,
		"port49d check-config: not checked (an env: reference; the service reads it from its own environment, which this shell can't see): keys.k version 1 secret_ref",
		"port49d check-config: not checked (an env: reference; the service reads it from its own environment, which this shell can't see): keys.lab_key version 1 secret_ref",
		"port49d check-config: not checked (needs to open the port): metrics_listen 127.0.0.1:0, listen 127.0.0.1:0, broker.listen ",
		"port49d check-config: not checked (only a running port49d knows): its open-file limit, its HTTPS_PROXY, its saved " +
			"revocation lists, and what changed since its last run\n",
		"port49d check-config: 0 refusals, 1 warning, 1 notice, 5 not checked; a start would go on: read each warning above\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "T_RUN_ENC") || strings.Contains(out.String(), "PORT49_KEY_RUN") {
		t.Fatalf("an env: variable is named:\n%s", out.String())
	}
}

// keyFileFleet is a port49d.yaml whose key k is a file in a directory key_secret_refs allows, with that file
// present; it returns the config and the key file.
func keyFileFleet(t *testing.T) (cfgPath, keyFile string) {
	t.Helper()
	b := brokerConfig(t, minimalPolicy).Broker
	keyDir := safeDir(t)
	keyFile = filepath.Join(keyDir, "k1")
	if err := os.WriteFile(keyFile, []byte("a-generated-test-key-not-a-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writePolicyFile(t, b.PolicyFile, strings.Replace(minimalPolicy, runKeys,
		"keys:\n  k:\n    current: {version: 1, secret_ref: file:"+keyFile+"}\n"+labKeyRun, 1))
	cfgPath = writeRunConfigWith(t, b, `
devices:
  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}
key_groups:
  - {match: {cidr: 127.0.0.0/8}, key_ref: k}
`, "key_secret_refs: {file_dir: "+keyDir+"}\n")
	return cfgPath, keyFile
}

// Independent faults are all reported: the broker's TLS key, a device key file and the spool directory.
func TestCheckConfigReportsEveryIndependentFault(t *testing.T) {
	cfgPath, keyFile := keyFileFleet(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.Broker.TLSKeyFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	spool := filepath.Dir(cfg.Accounting.SpoolPath)
	if err := os.Chmod(spool, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(spool, 0o700) })
	if os.Geteuid() == 0 {
		t.Skip("root writes a 0500 directory")
	}
	var out bytes.Buffer
	if code := checkConfigCmd("port49d", config.RoleDaemon, cfgPath, nil, &out, &bytes.Buffer{}); code != 1 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	s := out.String()
	for _, want := range []string{"broker TLS files", "keys.k version 1 secret_ref", "3 refusals,",
		"a start would fail: fix each refusal above\n"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if n := len(regexp.MustCompile(`(?m)^port49d: `).FindAllString(s, -1)); n != 3 {
		t.Fatalf("%d refusal lines, want 3:\n%s", n, s)
	}
}

// A fault in the inventory ends the stages: the broker's missing TLS key is not reported beside it.
func TestCheckConfigStopsAtTheInventory(t *testing.T) {
	cfgPath, _ := keyFileFleet(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.Broker.TLSKeyFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.InventoryFile); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if n := checkConfig(cfgPath, config.RoleDaemon, &out); n != 1 {
		t.Fatalf("%d refusals:\n%s", n, out.String())
	}
	if !strings.Contains(out.String(), cfg.InventoryFile) || strings.Contains(out.String(), "broker TLS files") {
		t.Fatalf("%s", out.String())
	}
}

// A state_dir that port49d can't write to doesn't stop a start, so it is a warning; one that isn't there yet is judged by the
// directory it would be made in. The check makes nothing.
func TestCheckConfigWarnsOfAnInventoryItCannotSave(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a 0500 directory")
	}
	for name, c := range map[string]struct {
		mode os.FileMode
		warn bool
	}{"writable": {0o700, false}, "not writable": {0o500, true}} {
		cfgPath, _ := keyFileFleet(t)
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil || pub == nil {
			t.Fatal(err)
		}
		_, pem, err := edkey.EncodeEd25519(priv)
		if err != nil {
			t.Fatal(err)
		}
		parent := t.TempDir()
		verify := filepath.Join(filepath.Dir(cfg.Broker.TLSKeyFile), "signing.pub")
		if err := os.WriteFile(verify, pem, 0o644); err != nil {
			t.Fatal(err)
		}
		text := regexp.MustCompile(`(?m)^inventory_file: .*\n`).ReplaceAllString(string(raw), "") + fmt.Sprintf(`
inventory:
  service: {url: "https://inv.test:8443", ca_file: %q, tls_cert_file: %q, tls_key_file: %q, verify_key_files: [%q], state_dir: %q}
`, cfg.Broker.ClientCAFile, cfg.Broker.TLSCertFile, cfg.Broker.TLSKeyFile, verify, filepath.Join(parent, "a", "inventory"))
		if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, c.mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(parent, 0o700) })
		var out bytes.Buffer
		n := checkConfig(cfgPath, config.RoleDaemon, &out)
		if strings.Contains(out.String(), "warning: inventory.service.state_dir") != c.warn ||
			strings.Contains(out.String(), "can't write to "+parent+": permission denied") != c.warn || n != 0 {
			t.Errorf("%s: %d refusals:\n%s", name, n, out.String())
		}
		if left, err := os.ReadDir(parent); err != nil || len(left) != 0 {
			t.Errorf("%s: it made %v (%v)", name, left, err)
		}
	}
}

// With etcd that does not answer, the check says what needs the store and returns at once.
func TestCheckConfigOnEtcdSaysWhatNeedsTheStore(t *testing.T) {
	daemonCfg, proxy, _ := etcdSplitServer(t)
	proxy.Hang(true)
	var out bytes.Buffer
	begun := time.Now()
	n := checkConfig(daemonCfg, config.RoleDaemon, &out)
	if took := time.Since(begun); took > 2*time.Second {
		t.Fatalf("the check took %v", took)
	}
	if !strings.Contains(out.String(), "port49d check-config: not checked (needs etcd): etcd's version, etcd's size limit and how full it is, the etcd users' permissions (port49d store-roles), the stored revocations, whether the store was restored from a backup, and this policy against the last one accepted\n") {
		t.Fatalf("%d refusals:\n%s", n, out.String())
	}
}

// port49d holds the revocations lock for life: the check reads the file without it, and writes no marker.
func TestCheckConfigLeavesTheRevocationsFileAlone(t *testing.T) {
	cfgPath := writeRunConfig(t, brokerConfig(t, minimalPolicy).Broker)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	release, err := lockRevocationsWait(cfg.Broker.RevocationsFile, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	marker := markerOf(cfg.Broker.RevocationsFile)
	if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out bytes.Buffer
	begun := time.Now()
	n := checkConfig(cfgPath, config.RoleDaemon, &out)
	if took := time.Since(begun); took > 2*time.Second || n != 0 {
		t.Fatalf("%d refusals in %v:\n%s", n, took, out.String())
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("the check wrote the marker: %v", err)
	}
}

// check-config reads the attestation roots file as the start does. A file that is missing or unusable is
// not a refusal (the start goes on without it), but the operator is told in plain words, once, because a
// tarball install that skipped the file would otherwise be told the checks pass.
func TestCheckConfigSaysWhenTheAttestationRootsFileCannotBeUsed(t *testing.T) {
	withRoots := func(roots string) string {
		b := brokerConfig(t, minimalPolicy).Broker
		cfgPath := writeRunConfig(t, b)
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		clientCA := regexp.MustCompile(`(?m)^  identity: \{humans: .*\n`)
		identity := "  identity:\n    humans:\n      - {type: certificate, client_ca_file: " + b.ClientCAFile + "}\n" +
			"    per_login_mfa:\n      hardware_key_touch: {attestation_roots_file: " + roots + "}\n"
		if !clientCA.Match(raw) {
			t.Fatal("the run config has no client_ca_file to replace")
		}
		if err := os.WriteFile(cfgPath, clientCA.ReplaceAllLiteral(raw, []byte(identity)), 0o600); err != nil {
			t.Fatal(err)
		}
		return cfgPath
	}
	missing := filepath.Join(safeDir(t), "yubico-piv-attestation-roots.pem")
	var out bytes.Buffer
	if n := checkConfig(withRoots(missing), config.RoleDaemon, &out); n != 0 {
		t.Fatalf("a missing roots file is a refusal (%d):\n%s", n, out.String())
	}
	for _, want := range []string{"check-config: warning: the attestation roots file " + missing, "copy Yubico's roots to that path",
		"/usr/share/port49/yubico-piv-attestation-roots.pem", "does not stop the broker starting"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	out.Reset()
	if n := checkConfig(withRoots(shippedRootsCopy(t)), config.RoleDaemon, &out); n != 0 || warningLines(out.String()) > baselineWarnings {
		t.Errorf("the shipped roots drew a warning or a refusal (%d):\n%s", n, out.String())
	}
}

// check-config says what a start does about the CA: with the CA in a folder that something else fills, it
// doesn't start without a usable one.
func TestCheckConfigSaysWhatAStartDoesWithTheIssuingCA(t *testing.T) {
	cfg := config.Config{Role: config.RoleBroker, Secrets: secretref.New(), Broker: &config.BrokerConfig{StateDir: "/var/lib/x",
		Identity: &oidc.Config{Issuance: &oidc.Issuance{CertificateLifetime: time.Hour}}}}
	said := strings.Join(notChecked(cfg, false), "\n")
	if !strings.Contains(said, "A start logs any problem with it and starts anyway") {
		t.Errorf("state_dir:\n%s", said)
	}
	cfg.Broker.IssuingCADir = "/etc/port49/issuing-ca"
	said = strings.Join(notChecked(cfg, false), "\n")
	if !strings.Contains(said, "broker.issuing_ca_dir. A start logs any problem with it and doesn't start without a usable one") ||
		strings.Contains(said, "starts anyway") {
		t.Errorf("issuing_ca_dir:\n%s", said)
	}
}

// A key that is a systemd credential lives below /run/credentials/ only while the service runs. check-config, run from a shell, says that, and does not
// send the reader to a backup for a file that is fine.
func TestCheckConfigOfACredentialPathOutsideTheUnitSaysSo(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	cfgPath := writeRunConfig(t, brokerConfig(t, minimalPolicy).Broker)
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(strings.Replace(string(b), "env:T_RUN_ENC", "file:/run/credentials/port49d.service/encryption.key", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if n := checkConfig(cfgPath, config.RoleDaemon, &out); n == 0 {
		t.Fatalf("no refusal:\n%s", out.String())
	}
	s := out.String()
	if !strings.Contains(s, "exists only while the service runs") {
		t.Errorf("the refusal does not say the credential exists only while the service runs:\n%s", s)
	}
	if strings.Contains(s, "from a backup") {
		t.Errorf("the refusal sends the reader to a backup:\n%s", s)
	}
}

// The drift tree's policy names nobody who can end another person's access, so each check of it says no_admin once
// (spec §12; decision 86). An admin there would add the warning that no attestation roots are loaded, because this
// tree's config has no identity block to name them; TestCheckConfigPassesAPolicyWithAdminsAndRoots holds the clean
// verdict. A test counts the warnings beside that one.
const baselineWarnings = 1

// warningLines is how many warnings the check says.
func warningLines(check string) int { return strings.Count(check, "check-config: warning: ") }
