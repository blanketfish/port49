//go:build linux

package port49d

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/testpki"
)

// driftTree is a clean port49d.yaml on the memory store, every secret a file: reference, with the RFC 9887
// listener, the broker and a spool; a row breaks one thing in it.
type driftTree struct {
	cfgPath, keyFile, encFile string
	b                         *config.BrokerConfig
	p                         devicePKI
}

func newDriftTree(t *testing.T) *driftTree {
	t.Helper()
	b := brokerConfig(t, minimalPolicy).Broker
	keyDir := safeDir(t)
	// The encryption key lives outside key_secret_refs.file_dir (decision 53 ruling 12).
	d := &driftTree{b: b, keyFile: filepath.Join(keyDir, "k1"), encFile: filepath.Join(safeDir(t), "enc"),
		p: writeDevicePKI(t)}
	for path, body := range map[string]string{d.keyFile: "a-generated-test-key-not-a-secret\n",
		d.encFile: "0123456789abcdef0123456789abcdef\n"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d.setPolicy(t, func(s string) string {
		return strings.Replace(s, runKeys, "keys:\n  k:\n    current: {version: 1, secret_ref: file:"+d.keyFile+"}\n"+
			"  lab_key:\n    current: {version: 1, secret_ref: file:"+d.keyFile+"}\n", 1)
	})
	d.cfgPath = writeRunConfigWith(t, b, `
devices:
  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}
key_groups:
  - {match: {cidr: 127.0.0.0/8}, key_ref: k}
`, "key_secret_refs: {file_dir: "+keyDir+"}\n"+d.p.block("127.0.0.1:0"))
	d.setConfig(t, func(s string) string { return strings.Replace(s, "env:T_RUN_ENC", "file:"+d.encFile, 1) })
	return d
}

func (d *driftTree) setPolicy(t *testing.T, f func(string) string) {
	t.Helper()
	raw, err := os.ReadFile(d.b.PolicyFile)
	if err != nil {
		t.Fatal(err)
	}
	writePolicyFile(t, d.b.PolicyFile, f(string(raw)))
}

func (d *driftTree) setConfig(t *testing.T, f func(string) string) {
	t.Helper()
	raw, err := os.ReadFile(d.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.cfgPath, []byte(f(string(raw))), 0o600); err != nil {
		t.Fatal(err)
	}
}

func remove(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
}

func overwrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// driftRows is one refusal each: the break, applied to a clean tree. The no-read test and the parity test
// share it.
var driftRows = []struct {
	name   string
	break_ func(t *testing.T, d *driftTree)
}{
	{"device key missing", func(t *testing.T, d *driftTree) { remove(t, d.keyFile) }},
	{"device key mode", func(t *testing.T, d *driftTree) {
		if err := os.Chmod(d.keyFile, 0o644); err != nil {
			t.Fatal(err)
		}
	}},
	{"device key outside key_secret_refs", func(t *testing.T, d *driftTree) {
		d.setPolicy(t, func(s string) string { return strings.ReplaceAll(s, "file:"+d.keyFile, "file:/etc/elsewhere") })
	}},
	{"device key empty", func(t *testing.T, d *driftTree) {
		if err := os.WriteFile(d.keyFile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}},
	{"encryption key missing", func(t *testing.T, d *driftTree) { remove(t, d.encFile) }},
	{"encryption key short", func(t *testing.T, d *driftTree) {
		if err := os.WriteFile(d.encFile, []byte("0123456789abcdef"), 0o600); err != nil {
			t.Fatal(err)
		}
	}},
	{"policy file missing", func(t *testing.T, d *driftTree) { remove(t, d.b.PolicyFile) }},
	{"policy file group-writable", func(t *testing.T, d *driftTree) {
		if err := os.Chmod(d.b.PolicyFile, 0o664); err != nil {
			t.Fatal(err)
		}
	}},
	{"policy with no keys block", func(t *testing.T, d *driftTree) {
		d.setPolicy(t, func(s string) string {
			return s[:strings.Index(s, "keys:")]
		})
	}},
	{"inventory file missing", func(t *testing.T, d *driftTree) {
		d.setConfig(t, func(s string) string {
			remove(t, regexp.MustCompile(`(?m)^inventory_file: (\S+)$`).FindStringSubmatch(s)[1])
			return s
		})
	}},
	{"broker TLS key missing", func(t *testing.T, d *driftTree) { remove(t, d.b.TLSKeyFile) }},
	{"broker certificate file with no certificate", func(t *testing.T, d *driftTree) {
		overwrite(t, d.b.TLSCertFile, "junk\n")
	}},
	{"broker certificate that does not parse", func(t *testing.T, d *driftTree) {
		overwrite(t, d.b.TLSCertFile, "-----BEGIN CERTIFICATE-----\nanVuaw==\n-----END CERTIFICATE-----\n")
	}},
	{"RFC 9887 certificate file with no certificate", func(t *testing.T, d *driftTree) {
		overwrite(t, d.p.certFile, "junk\n")
	}},
	{"RFC 9887 certificate that does not parse", func(t *testing.T, d *driftTree) {
		overwrite(t, d.p.certFile, "-----BEGIN CERTIFICATE-----\nanVuaw==\n-----END CERTIFICATE-----\n")
	}},
	{"client_ca_file missing", func(t *testing.T, d *driftTree) { remove(t, d.b.ClientCAFile) }},
	{"RFC 9887 key missing", func(t *testing.T, d *driftTree) { remove(t, d.p.keyFile) }},
	{"revocations file missing", func(t *testing.T, d *driftTree) {
		remove(t, d.b.RevocationsFile)
		if err := os.Remove(markerOf(d.b.RevocationsFile)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}},
	{"spool directory missing", func(t *testing.T, d *driftTree) {
		d.setConfig(t, func(s string) string {
			return regexp.MustCompile(`spool_path: (\S+)}`).ReplaceAllString(s, "spool_path: /nonexistent-p49-dir/acct.jsonl}")
		})
	}},
}

// Every refusal a start makes is one check-config makes, in the start's words, on the same tree.
func TestCheckConfigMatchesTheStart(t *testing.T) {
	for _, row := range driftRows {
		t.Run(row.name, func(t *testing.T) {
			d := newDriftTree(t)
			row.break_(t, d)
			out, startErr := runExpectingRefusal(t, d.cfgPath)
			if startErr == nil {
				t.Fatalf("the start did not refuse:\n%s", out)
			}
			var check bytes.Buffer
			n := checkConfig(d.cfgPath, config.RoleDaemon, &check)
			if n == 0 || !strings.Contains(check.String(), "port49d: "+startErr.Error()+"\n") {
				t.Fatalf("%d refusals; the start says:\n%s\nthe check says:\n%s", n, startErr, check.String())
			}
		})
	}
}

// The etcd client identity is judged offline, as the start's identityAt judges it: an expired certificate and a
// missing key are refused by both, with etcd hung and never asked.
func TestCheckConfigMatchesTheStartOnTheEtcdIdentity(t *testing.T) {
	for name, brk := range map[string]func(t *testing.T, cert, key string){
		"etcd client certificate expired": func(t *testing.T, cert, key string) {
			now := time.Now()
			ca, err := testpki.NewCA("Expired CA", now.Add(-48*time.Hour), now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := ca.Issue(testpki.Leaf{CommonName: "port49-daemon", Client: true,
				NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(-time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			certPEM, keyPEM, err := testpki.PEMs(leaf)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cert, certPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(key, keyPEM, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"etcd client key missing": func(t *testing.T, cert, key string) { remove(t, key) },
	} {
		t.Run(name, func(t *testing.T) {
			cfgPath, proxy, _ := etcdSplitServer(t)
			proxy.Hang(true)
			raw, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			m := regexp.MustCompile(`daemon: \{cert_file: (\S+), key_file: ([^}]+)\}`).FindStringSubmatch(string(raw))
			if m == nil {
				t.Fatal("no etcd identity in the config")
			}
			brk(t, m[1], m[2])
			out, startErr := runExpectingRefusal(t, cfgPath)
			if startErr == nil {
				t.Fatalf("the start did not refuse:\n%s", out)
			}
			var check bytes.Buffer
			if n := checkConfig(cfgPath, config.RoleDaemon, &check); n == 0 ||
				!strings.Contains(check.String(), "port49d: "+startErr.Error()+"\n") {
				t.Fatalf("%d refusals; the start says:\n%s\nthe check says:\n%s", n, startErr, check.String())
			}
		})
	}
}

// A missing file that two keys share is one refusal, as the start says it once; an env: reference shared by two
// keys is still one not-checked line per key (ruling 4).
func TestCheckConfigSaysASharedMissingKeyFileOnce(t *testing.T) {
	d := newDriftTree(t)
	remove(t, d.keyFile)
	var check bytes.Buffer
	if n := checkConfig(d.cfgPath, config.RoleDaemon, &check); n != 1 {
		t.Fatalf("%d refusals, want 1:\n%s", n, check.String())
	}
}

// The etcd certificate file is read as tls.X509KeyPair reads it: a block that is not a CERTIFICATE ahead of the
// leaf is skipped, so the start's identityAt accepts it and the check passes it; a file with no PEM in it is
// refused by both in the same words.
func TestCheckConfigReadsTheEtcdCertificateFileAsTheStartDoes(t *testing.T) {
	cfgPath, _, _ := etcdSplitServer(t)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`daemon: \{cert_file: (\S+), key_file: ([^}]+)\}`).FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatal("no etcd identity in the config")
	}
	id := config.EtcdIdentity{CertFile: m[1], KeyFile: m[2]}
	good, err := os.ReadFile(id.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		body   []byte
		accept bool
	}{
		"led by a block that is not a certificate": {append([]byte("-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"), good...), true},
		"no PEM at all": {[]byte("this is not a certificate\n"), false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(id.CertFile, c.body, 0o600); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			_, _, startErr := identityAt("stores.directory.etcd.daemon", id, nil, now)
			checkErr := checkIdentityAt("stores.directory.etcd.daemon", id, now)
			if c.accept {
				if startErr != nil || checkErr != nil {
					t.Fatalf("start %v, check %v", startErr, checkErr)
				}
				return
			}
			if startErr == nil || checkErr == nil || startErr.Error() != checkErr.Error() {
				t.Fatalf("start %v\ncheck %v", startErr, checkErr)
			}
		})
	}
}

// The clean tree starts, and the check agrees.
func TestCheckConfigCleanTreeStartsAndPasses(t *testing.T) {
	d := newDriftTree(t)
	var check bytes.Buffer
	if n := checkConfig(d.cfgPath, config.RoleDaemon, &check); n != 0 {
		t.Fatalf("%d refusals:\n%s", n, check.String())
	}
	var out syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, io.Discard
	_, stop := startDaemon(t, d.cfgPath, &out)
	stop()
}

// The known gaps, pinned so a change to one is seen: the check cannot tell what a start tells only by reading
// a secret (ruling 3).
func TestCheckConfigKnownGaps(t *testing.T) {
	for name, brk := range map[string]func(t *testing.T, d *driftTree){
		"a certificate and key that do not match": func(t *testing.T, d *driftTree) {
			other := writeDevicePKI(t)
			raw, err := os.ReadFile(other.keyFile)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(d.p.keyFile, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a device key file holding only a newline": func(t *testing.T, d *driftTree) {
			if err := os.WriteFile(d.keyFile, []byte("\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a device key file holding only CRLF": func(t *testing.T, d *driftTree) {
			if err := os.WriteFile(d.keyFile, []byte("\r\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"an encryption key of 33 bytes with no newline": func(t *testing.T, d *driftTree) {
			if err := os.WriteFile(d.encFile, []byte("0123456789abcdef0123456789abcdefX"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDriftTree(t)
			brk(t, d)
			var check bytes.Buffer
			if n := checkConfig(d.cfgPath, config.RoleDaemon, &check); n != 0 {
				t.Fatalf("the check now refuses (a gap closed? update the docs):\n%s", check.String())
			}
			if out, err := runExpectingRefusal(t, d.cfgPath); err == nil {
				t.Fatalf("the start no longer refuses (a gap closed? update the docs):\n%s", out)
			}
		})
	}
}

// An encryption key file holding only a newline is refused by both, in different words: the check sees the
// file's size (1, "must be exactly 32 bytes"), the start sees an empty secret. Pinned so a change is seen.
func TestCheckConfigKnownGapEncryptionKeyOfOnlyANewline(t *testing.T) {
	d := newDriftTree(t)
	if err := os.WriteFile(d.encFile, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, startErr := runExpectingRefusal(t, d.cfgPath)
	var check bytes.Buffer
	if startErr == nil || checkConfig(d.cfgPath, config.RoleDaemon, &check) == 0 {
		t.Fatalf("start %v, check:\n%s", startErr, check.String())
	}
	if strings.Contains(check.String(), "port49d: "+startErr.Error()+"\n") {
		t.Fatalf("the words now agree (a gap closed? update the docs):\n%s", check.String())
	}
}

// The broker's refusals come from preflight, before the store: they say the same with etcd hung.
func TestBrokerCheckConfigMatchesRunBroker(t *testing.T) {
	for name, brk := range map[string]func(t *testing.T, f *fleet){
		"broker TLS key missing": func(t *testing.T, f *fleet) {
			cfg, _ := loadBroker(t, f.broker)
			remove(t, cfg.Broker.TLSKeyFile)
		},
		"policy file missing": func(t *testing.T, f *fleet) {
			cfg, _ := loadBroker(t, f.broker)
			remove(t, cfg.Broker.PolicyFile)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := splitFleet(t)
			brk(t, f)
			f.proxy.Hang(true)
			e := stderr
			t.Cleanup(func() { stderr = e })
			stderr = io.Discard
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			startErr := runBroker(ctx, f.broker)
			if startErr == nil {
				t.Fatal("the start did not refuse")
			}
			var check bytes.Buffer
			if n := checkConfig(f.broker, config.RoleBroker, &check); n == 0 ||
				!strings.Contains(check.String(), "port49-broker: "+startErr.Error()+"\n") {
				t.Fatalf("%d refusals; the start says:\n%s\nthe check says:\n%s", n, startErr, check.String())
			}
		})
	}
}

// check-config reads no secret on any fixture (ruling 3): every secret read goes through fence.ReadSecret,
// and its hook fails the test.
func TestCheckConfigReadsNoSecretOnAnyFixture(t *testing.T) {
	trees := []*driftTree{newDriftTree(t)} // the clean row
	for _, row := range driftRows {
		d := newDriftTree(t)
		row.break_(t, d)
		trees = append(trees, d)
	}
	// broker.directory with a simple bind whose password is a file: reference (CheckCredentials, CheckSecret).
	dirTree := newDriftTree(t)
	pw := filepath.Join(safeDir(t), "bind-password")
	if err := os.WriteFile(pw, []byte("a-generated-test-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirTree.setPolicy(t, func(s string) string { return strings.Replace(s, " username: alice,", "", 1) }) // the directory supplies it
	dirTree.setConfig(t, func(s string) string {
		return strings.Replace(s, "  certificate_status:", "  directory:\n    servers:\n"+
			"      - {uri: \"ldaps://dc-01.corp.example.com\", priority: 100}\n    ca_file: "+dirTree.p.caFile+"\n"+
			"    bind: {mechanism: simple, bind_dn: \"CN=port49,DC=corp\", password_secret_ref: file:"+pw+"}\n"+
			"    base_dn: \"DC=corp,DC=example,DC=com\"\n    certificate_mapping: {kind: issuer_serial}\n"+
			"    nested_groups: in_chain\n  certificate_status:", 1)
	})
	var dirOut bytes.Buffer
	if n := checkConfig(dirTree.cfgPath, config.RoleDaemon, &dirOut); n != 0 {
		t.Fatalf("the directory fixture does not pass the check (%d):\n%s", n, dirOut.String())
	}
	trees = append(trees, dirTree)
	// The broker role: its own preflight, state directory, OIDC and directory paths.
	clean, noTLS := splitFleet(t), splitFleet(t)
	cfg, _ := loadBroker(t, noTLS.broker)
	remove(t, cfg.Broker.TLSKeyFile)
	defer func(f func(string)) { fence.BeforeSecretRead = f }(fence.BeforeSecretRead)
	fence.BeforeSecretRead = func(p string) { t.Errorf("check-config read the secret file %s", p) }
	for _, d := range trees {
		checkConfig(d.cfgPath, config.RoleDaemon, io.Discard)
	}
	for _, f := range []*fleet{clean, noTLS} {
		checkConfig(f.broker, config.RoleBroker, io.Discard)
	}
}
