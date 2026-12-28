//go:build linux

package port49d

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/plainwords"
	"github.com/blanketfish/port49/internal/testpki"
)

// The drift tree's policy names nobody who can end another person's access, so each check of it says no_admin once
// (spec §12; decision 86). An admin there would add the warning that no attestation roots are loaded, because this
// tree's config has no identity block to name them; TestCheckConfigPassesAPolicyWithAdminsAndRoots holds the clean
// verdict. A test counts the warnings beside that one.
const baselineWarnings = 1

// warningLines is how many warnings the check says.
func warningLines(check string) int { return strings.Count(check, "check-config: warning: ") }

// warned starts d's tree, and checks it, and returns what each said. Both must go on.
func warned(t *testing.T, d *driftTree) (start, check string) {
	t.Helper()
	var chk bytes.Buffer
	if n := checkConfig(d.cfgPath, config.RoleDaemon, &chk); n != 0 {
		t.Fatalf("a warning is a refusal (%d):\n%s", n, chk.String())
	}
	var out syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, io.Discard
	_, stop := startDaemon(t, d.cfgPath, &out)
	stop()
	return out.String(), chk.String()
}

// wantWarning fails unless the start and the check each say want once, in the same words, and plainly.
func wantWarning(t *testing.T, d *driftTree, want *regexp.Regexp) {
	t.Helper()
	start, check := warned(t, d)
	line := want.FindString(start)
	if line == "" || strings.Count(start, "port49d: "+line+"\n") != 1 {
		t.Fatalf("the start does not say %s once:\n%s", want, start)
	}
	if strings.Count(check, "port49d check-config: warning: "+line+"\n") != 1 {
		t.Fatalf("the start says\n%s\nand the check says\n%s", line, check)
	}
	if words := plainwords.Find(line); len(words) > 0 {
		t.Errorf("%s\nsays %q; use the plain words in docs/docs-style.md", line, words)
	}
	if !strings.Contains(check, fmt.Sprintf("%d warnings, ", 1+baselineWarnings)) || !strings.Contains(check, "a start would go on: read each warning above") {
		t.Errorf("the total does not count the warning:\n%s", check)
	}
}

func certAt(t *testing.T, ca *testpki.CA, from, to time.Time) (certPEM, keyPEM string) {
	t.Helper()
	leaf, err := ca.Issue(testpki.Leaf{CommonName: "server", DNSNames: []string{"tacacs.example.net"},
		IPs: testpki.Loopback(), NotBefore: from, NotAfter: to})
	if err != nil {
		t.Fatal(err)
	}
	c, k, err := testpki.PEMs(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return string(c), string(k)
}

func caAt(t *testing.T, from, to time.Time) *testpki.CA {
	t.Helper()
	ca, err := testpki.NewCA("Staff CA", from, to)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// The client CA outside its validity refuses every certificate from it at the handshake, so it is said before
// anyone tries.
func TestAnExpiredClientCAIsAWarning(t *testing.T) {
	now := time.Now()
	expired := caAt(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	t.Run("people's", func(t *testing.T) {
		d := newDriftTree(t)
		overwrite(t, d.b.ClientCAFile, string(expired.PEM()))
		wantWarning(t, d, regexp.MustCompile(`broker\.client_ca_file `+regexp.QuoteMeta(d.b.ClientCAFile)+
			`: the CA certificate "CN=Staff CA" expired at \S+, so everyone who signs in with a certificate from it is `+
			`refused\. Put the CA's renewed certificate in the file and restart \(with the memory store, a restart ends `+
			`every session\)`))
	})
	t.Run("people's before its time", func(t *testing.T) {
		d := newDriftTree(t)
		overwrite(t, d.b.ClientCAFile, string(caAt(t, now.Add(time.Hour), now.Add(2*time.Hour)).PEM()))
		wantWarning(t, d, regexp.MustCompile(`broker\.client_ca_file .* is not valid until \S+, so everyone who signs `+
			`in with a certificate from it is refused until then\. Check this host's clock`))
	})
	t.Run("devices'", func(t *testing.T) {
		d := newDriftTree(t)
		overwrite(t, d.p.caFile, string(expired.PEM()))
		wantWarning(t, d, regexp.MustCompile(`tls_listener: every CA certificate in client_ca_file `+
			regexp.QuoteMeta(d.p.caFile)+` has expired, so every device's certificate is refused\. Put the CA's renewed `+
			`certificate in the file; it is read again every reload_interval`))
	})
	t.Run("one of the devices' two", func(t *testing.T) {
		d := newDriftTree(t)
		overwrite(t, d.p.caFile, string(expired.PEM())+string(d.p.ca.PEM()))
		if start, check := warned(t, d); strings.Contains(start, "has expired") || warningLines(check) > baselineWarnings {
			t.Errorf("an old CA beside the one in use is a rotation:\n%s\n%s", start, check)
		}
	})
	future := caAt(t, now.Add(time.Hour), now.Add(2*time.Hour))
	t.Run("devices' before their time", func(t *testing.T) {
		d := newDriftTree(t)
		overwrite(t, d.p.caFile, string(future.PEM()))
		wantWarning(t, d, regexp.MustCompile(`tls_listener: every CA certificate in client_ca_file `+
			regexp.QuoteMeta(d.p.caFile)+` is not valid until `+future.Cert.NotBefore.UTC().Format(time.RFC3339)+
			` or later, so every device's certificate is refused until then\. Check this host's clock`))
	})
	t.Run("devices' one expired and one before its time", func(t *testing.T) {
		d := newDriftTree(t)
		overwrite(t, d.p.caFile, string(expired.PEM())+string(future.PEM()))
		wantWarning(t, d, regexp.MustCompile(`tls_listener: no CA certificate in client_ca_file `+
			regexp.QuoteMeta(d.p.caFile)+` is valid now \(the last expired at `+expired.Cert.NotAfter.UTC().Format(time.RFC3339)+
			`, the next is not valid until `+future.Cert.NotBefore.UTC().Format(time.RFC3339)+`\), so every device's `+
			`certificate is refused\. Check this host's clock; if it is right, put the CA's renewed certificate in the `+
			`file, which is read again every reload_interval`))
	})
	t.Run("devices' next beside the one in use", func(t *testing.T) {
		d := newDriftTree(t)
		overwrite(t, d.p.caFile, string(future.PEM())+string(d.p.ca.PEM()))
		if start, check := warned(t, d); strings.Contains(start, "not valid until") || warningLines(check) > baselineWarnings {
			t.Errorf("a new CA beside the one in use is a rotation:\n%s\n%s", start, check)
		}
	})
	t.Run("workloads'", func(t *testing.T) {
		good := caAt(t, now.Add(-time.Hour), now.Add(time.Hour))
		f := &brokerFiles{human: namedAnchor{key: "broker.client_ca_file", file: "/h.pem", cert: good.Cert},
			workload: &namedAnchor{key: "broker.identity.machines[].trust_anchor_file", file: "/w.pem", cert: expired.Cert}}
		got := brokerWarnings(config.Config{Broker: &config.BrokerConfig{}}, f, now)
		if len(got) != 1 || !strings.HasPrefix(got[0], "broker.identity.machines[].trust_anchor_file /w.pem: ") ||
			!strings.Contains(got[0], "so every workload that signs in with a certificate from it is refused") {
			t.Errorf("got %q", got)
		}
	})
}

// idp_mfa says what the broker accepts; the policy says who is asked. With nobody asked, the operator who
// wrote it would believe logins take a second factor.
func TestAnIdPSecondFactorNobodyIsAskedForIsAWarning(t *testing.T) {
	tree := func(t *testing.T) *driftTree {
		d := newDriftTree(t)
		d.setConfig(t, func(s string) string {
			return strings.Replace(s, "  client_ca_file: "+d.b.ClientCAFile+"\n", "  identity:\n    humans:\n"+
				"      - {type: x509, trust_anchor_file: "+d.b.ClientCAFile+"}\n"+
				"      - {type: oidc, issuer: \"https://127.0.0.1:1\", client_id: port49-cli, principal_claim: email, "+
				"principal_domains: [example.com]}\n    per_login_mfa:\n      idp_mfa: {}\n", 1)
		})
		return d
	}
	d := tree(t)
	wantWarning(t, d, regexp.MustCompile(`broker\.identity\.per_login_mfa\.idp_mfa is set, but the policy asks nobody `+
		`for a second factor at login\. Add per_login_mfa to the policy's defaults, a role or a scope to ask for one`))

	d = tree(t)
	d.setPolicy(t, func(s string) string { return s + "\ndefaults: {per_login_mfa: {accept: [idp_mfa]}}\n" })
	if start, check := warned(t, d); strings.Contains(start, "asks nobody") || warningLines(check) > baselineWarnings {
		t.Errorf("a policy that asks for a second factor is warned about:\n%s\n%s", start, check)
	}

	// Asked for on a scope no device is in: nobody is asked either. A value no device has would add its own warning.
	const nobody = "\nscopes: [{name: core, match: {os_version: {lt: \"1.0\"}}, on_missing: exclude, security_log: true, per_login_mfa: {accept: [idp_mfa]}}]\n"
	d = tree(t)
	d.setPolicy(t, func(s string) string { return addScope(s, nobody) })
	wantWarning(t, d, regexp.MustCompile(`broker\.identity\.per_login_mfa\.idp_mfa is set, but the policy's per_login_mfa `+
		`covers no device a person can log in to now, so nobody is asked for a second factor at login\. Check which `+
		`devices the role or the scope it is on covers, and who has the role`))

	// With no device there is nothing to cover, and the empty inventory has its own warning.
	d = tree(t)
	d.setPolicy(t, func(s string) string { return addScope(s, nobody) })
	d.setInventory(t, "devices: []\n")
	if start, check := warned(t, d); strings.Contains(start+check, "idp_mfa is set") {
		t.Errorf("an empty inventory is said twice:\n%s\n%s", start, check)
	}
}

// addScope is policy with the one scope of block added beside its own scopes.
func addScope(policy, block string) string {
	one := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(block), "scopes: ["), "]")
	return regexp.MustCompile(`(?m)^scopes: \[`).ReplaceAllString(policy, "scopes: ["+one+", ")
}

func (d *driftTree) setInventory(t *testing.T, body string) string {
	t.Helper()
	raw, err := os.ReadFile(d.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	path := regexp.MustCompile(`(?m)^inventory_file: (\S+)$`).FindStringSubmatch(string(raw))[1]
	overwrite(t, path, body)
	return path
}

// noPolicyConfig writes a port49d.yaml with no policy and no broker, and the inventory beside it.
func noPolicyConfig(t *testing.T, inventory string) (cfgPath, path string) {
	t.Helper()
	t.Setenv("T_RUN_SECRET", "run-test-secret")
	dir := safeDir(t)
	path = filepath.Join(dir, "inventory.yaml")
	overwrite(t, path, inventory)
	enc := filepath.Join(dir, "enc")
	overwrite(t, enc, "0123456789abcdef0123456789abcdef\n")
	cfgPath = filepath.Join(dir, "port49d.yaml")
	overwrite(t, cfgPath, "listen: \"127.0.0.1:0\"\nmetrics_listen: \"127.0.0.1:0\"\ninventory_file: "+path+"\n"+
		"encryption:\n  current: {id: v1, secret_ref: file:"+enc+"}\naccounting: {spool_path: "+
		filepath.Join(dir, "acct.jsonl")+"}\n"+runDaemonKeys)
	return cfgPath, path
}

// warnedNoPolicy is warned for a port49d.yaml with no policy and no broker.
func warnedNoPolicy(t *testing.T, inventory string) (path, start, check string) {
	t.Helper()
	cfgPath, path := noPolicyConfig(t, inventory)
	var chk bytes.Buffer
	if n := checkConfig(cfgPath, config.RoleDaemon, &chk); n != 0 {
		t.Fatalf("%d refusals:\n%s", n, chk.String())
	}
	var out syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, io.Discard
	_, stop := runSplitDaemon(t, cfgPath, &out, 1)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	return path, out.String(), chk.String()
}

// With no policy one device that no key group covers stops the start, so SIGHUP sends the operator to check-config
// before the restart. It must refuse what the start refuses.
func TestCheckConfigFindsADeviceWithNoKeyBeforeTheRestart(t *testing.T) {
	cfgPath, _ := noPolicyConfig(t, "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}\n"+
		"  - {name: leaf2, platform: arista_eos, addresses: [10.9.9.9]}\n"+
		"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := run(ctx, cfgPath)
	if start == nil || !strings.Contains(start.Error(), "leaf2") || !strings.Contains(start.Error(), "key group") {
		t.Fatalf("the start: %v, want leaf2 refused for want of a key group", start)
	}
	var check bytes.Buffer
	if n := checkConfig(cfgPath, config.RoleDaemon, &check); n != 1 || !strings.Contains(check.String(), start.Error()) ||
		!strings.Contains(check.String(), "a start would fail") {
		t.Errorf("%d refusals, want the start's one, %v:\n%s", n, start, check.String())
	}
}

// A port49d with no broker of its own, and no store that port49-broker shares, has no token to accept.
func TestAConfigNobodyCanLogInWithIsAWarning(t *testing.T) {
	const line = "nobody can log in through this port49d, because it has no broker and shares no store with one. Add a " +
		"`broker:` block to run the broker inside port49d, or run port49-broker and set policy: and stores: to the policy " +
		"file and the etcd it uses"
	_, start, check := warnedNoPolicy(t, "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}\n"+
		"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n")
	if !strings.Contains(start, "port49d: "+line+"\n") || !strings.Contains(check, "warning: "+line+"\n") ||
		!strings.Contains(check, "a start would go on") {
		t.Errorf("want %s\nstart:\n%s\ncheck:\n%s", line, start, check)
	}

	etcd := config.StoresConfig{Session: config.StoreConfig{Backend: config.BackendEtcd}}
	pol := &config.PolicyConfig{File: "/p.yaml"}
	for name, c := range map[string]struct {
		cfg  config.Config
		said bool
	}{
		"nothing":                      {config.Config{}, true},
		"a policy on the memory store": {config.Config{Policy: pol}, true},
		"a policy on etcd":             {config.Config{Policy: pol, Stores: etcd}, false},
		"a broker":                     {config.Config{Policy: pol, Broker: &config.BrokerConfig{}}, false},
		"port49-broker":                {config.Config{Role: config.RoleBroker, Broker: &config.BrokerConfig{}, Stores: etcd}, false},
		"the lab's tokens":             {config.Config{Lab: &config.LabConfig{SeedTokens: []config.SeedToken{{}}}}, false},
		"a lab: block with no tokens":  {config.Config{Lab: &config.LabConfig{}}, true},
	} {
		got := noLoginWarning(c.cfg)
		if c.said && !slices.Equal(got, []string{line}) || !c.said && len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestAnEmptyInventoryIsAWarning(t *testing.T) {
	d := newDriftTree(t)
	path := d.setInventory(t, "devices: []\n")
	wantWarning(t, d, regexp.MustCompile(`inventory_file `+regexp.QuoteMeta(path)+` lists no devices, so port49d refuses `+
		`every device that connects\. Add your devices to it`))

	path, start, check := warnedNoPolicy(t, "devices: []\n")
	line := "inventory_file " + path + " lists no devices, so port49d refuses every device that connects. Add your devices " +
		"to it, then restart port49d (with the memory store, a restart ends every session)"
	if !strings.Contains(start, "port49d: "+line+"\n") || !strings.Contains(check, "warning: "+line+"\n") {
		t.Errorf("with no policy, want %s\nstart:\n%s\ncheck:\n%s", line, start, check)
	}

	// port49-broker serves no device, and an inventory service's bundle is not a file to edit.
	for _, c := range []struct {
		cfg  config.Config
		from string
		want string
	}{
		{config.Config{Role: config.RoleBroker}, "inventory_file /i.yaml",
			"inventory_file /i.yaml lists no devices, so this broker can issue no login. Add your devices to it"},
		{config.Config{InventoryService: &config.InventoryServiceConfig{}}, "the inventory service's bundle 3",
			"the inventory service's bundle 3 lists no devices, so port49d refuses every device that connects. Check the " +
				"source port49-inventory reads"},
	} {
		if got := configWarnings(c.cfg, nil, c.from, time.Now()); len(got) != 1 || got[0] != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
	// An inventory not read yet is not an empty one.
	if got := configWarnings(config.Config{}, nil, "", time.Now()); len(got) != 0 {
		t.Errorf("an inventory not read: %q", got)
	}
}

func TestAnUnknownPlatformIsAWarning(t *testing.T) {
	const known = "arista_eos, cisco_iosxe, cisco_nxos, juniper_junos"
	const inventory = "devices:\n  - {name: leaf1, platform: arista, addresses: [127.0.0.1]}\n" +
		"  - {name: leaf2, platform: arista, addresses: [127.0.0.2]}\n" +
		"  - {name: srl1, platform: nokia_srlinux, addresses: [127.0.0.3]}\n" +
		"  - {name: ok1, platform: arista_eos, addresses: [127.0.0.4]}\n" +
		"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n"
	_, start, check := warnedNoPolicy(t, inventory)
	const noPolicy = " is unknown, so port49 answers only the shell service and refuses a login that asks for another. If the " +
		"name is wrong, use one of " + known + "; if it is right, only a policy can define it"
	for _, line := range []string{`platform "arista" (2 devices)` + noPolicy, `platform "nokia_srlinux" (1 device)` + noPolicy} {
		if !strings.Contains(start, "port49d: "+line+"\n") || !strings.Contains(check, "port49d check-config: warning: "+line+"\n") {
			t.Errorf("with no policy, want %s\nstart:\n%s\ncheck:\n%s", line, start, check)
		}
		if words := plainwords.Find(line); len(words) > 0 {
			t.Errorf("%s\nsays %q", line, words)
		}
	}

	d := newDriftTree(t)
	d.setInventory(t, inventory)
	start, check = warned(t, d)
	const gets = " is unknown, so port49 sends no privilege level and answers only the shell service. Some logins fail. "
	for _, line := range []string{`platform "arista" (2 devices)` + gets + "Did you mean arista_eos? If so, correct the " +
		"inventory; if not, define it under platforms: in the policy",
		`platform "nokia_srlinux" (1 device)` + gets + "If the name is right, define it under platforms: in the policy; if " +
			"not, use one of " + known} {
		if strings.Count(start, "port49d: "+line+"\n") != 1 || !strings.Contains(check, "check-config: warning: "+line+"\n") {
			t.Errorf("with a policy, want %s\nstart:\n%s\ncheck:\n%s", line, start, check)
		}
	}
	if strings.Contains(start+check, "ok1") || strings.Contains(check, "leaf1") {
		t.Errorf("a device is named:\n%s\n%s", start, check)
	}
}

// A platform's name is the inventory's text: a secret quoted in it is hidden in the check's line as in the start's.
func TestAnUnknownPlatformsQuotedSecretIsHidden(t *testing.T) {
	d := newDriftTree(t)
	d.setInventory(t, "devices:\n  - {name: leaf1, platform: 'x \"snmp-server community Hunter2\"', addresses: [127.0.0.1]}\n"+
		"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n")
	start, check := warned(t, d)
	for _, said := range []string{start, check} {
		if !strings.Contains(said, " (1 device) is unknown") || strings.Contains(said, "Hunter2") {
			t.Errorf("said:\n%s", said)
		}
	}
}

func TestAnExpiredServerCertificateIsAWarning(t *testing.T) {
	now := time.Now()
	t.Run("the broker's", func(t *testing.T) {
		d := newDriftTree(t)
		c, k := certAt(t, d.p.ca, now.Add(-2*time.Hour), now.Add(-time.Hour))
		overwrite(t, d.b.TLSCertFile, c)
		overwrite(t, d.b.TLSKeyFile, k)
		wantWarning(t, d, regexp.MustCompile(`broker: server certificate expired at \S+ \(tls_cert_file `+
			regexp.QuoteMeta(d.b.TLSCertFile)+`\); logins will fail until you replace it and restart \(with the memory `+
			`store, a restart ends every session\)`))
	})
	t.Run("the broker's before its time", func(t *testing.T) {
		d := newDriftTree(t)
		c, k := certAt(t, d.p.ca, now.Add(time.Hour), now.Add(2*time.Hour))
		overwrite(t, d.b.TLSCertFile, c)
		overwrite(t, d.b.TLSKeyFile, k)
		wantWarning(t, d, regexp.MustCompile(`broker: server certificate is not valid until .* check this host's clock`))
	})
	t.Run("the TLS listener's", func(t *testing.T) {
		d := newDriftTree(t)
		c, k := certAt(t, d.p.ca, now.Add(-2*time.Hour), now.Add(-time.Hour))
		overwrite(t, d.p.certFile, c)
		overwrite(t, d.p.keyFile, k)
		wantWarning(t, d, regexp.MustCompile(`tls_listener: the server certificate expired at \S+: devices that check `+
			`it refuse this listener until cert_file is replaced`))
	})
	t.Run("the TLS listener's before its time", func(t *testing.T) {
		d := newDriftTree(t)
		c, k := certAt(t, d.p.ca, now.Add(time.Hour), now.Add(2*time.Hour))
		overwrite(t, d.p.certFile, c)
		overwrite(t, d.p.keyFile, k)
		wantWarning(t, d, regexp.MustCompile(`tls_listener: the server certificate is not valid until \S+: devices that `+
			`check it refuse this listener until then; check this host's clock`))
	})
}
