package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/plainwords"
)

// Each mistake an operator makes in a config file is refused in one line that names the key or the file
// (names), says what to do (fix), and uses none of the design's shorthand.
func TestConfigRefusalsAreInPlainWords(t *testing.T) {
	setKeyEnv(t)
	swap := func(from, to string) func(string) string {
		return func(s string) string {
			if !strings.Contains(s, from) {
				t.Fatalf("the fixture holds no %q", from)
			}
			return strings.Replace(s, from, to, 1)
		}
	}
	add := func(line string) func(string) string { return func(s string) string { return s + line } }
	gone := filepath.Join(t.TempDir(), "enc.key")
	keyLine := "secret_ref: env:PORT49_ENC_V2"
	for _, tc := range []struct {
		name       string
		role       Role
		edit       func(string) string
		names, fix string
	}{
		{"a syntax error", RoleDaemon, add("x: [\n"), "port49d.yaml: line ", "a bracket or quote that is not closed"},
		{"an unknown key", RoleDaemon, add("listne: x\n"), "an unknown field", "check the key's spelling and indentation"},
		{"an unknown key in the broker's file", RoleBroker, add("listne: x\n"), "port49-broker.yaml: line ",
			"check the key's spelling and indentation"},
		{"a key given twice", RoleDaemon, add("policy: {file: /x}\n"), "a key given twice", "remove one of the two"},
		{"a value of the wrong type", RoleDaemon, add("context_idle_ttl: [1]\n"), "a value of the wrong type",
			"check the value against the configuration reference"},
		{"receipt_ttl", RoleDaemon, add("receipt_ttl: 5m\n"), "receipt_ttl was replaced by receipt_idle_ttl",
			"remove receipt_ttl, and set those two"},
		{"secret_env", RoleDaemon, swap(keyLine, "secret_env: X"), "secret_env was replaced by", "write secret_ref: env:NAME"},
		{"admin_socket", RoleDaemon, add("admin_socket: /x\n"), "admin_socket was removed", "delete the line"},
		{"enable_username", RoleDaemon, add("platforms: {arista_eos: {enable_username: enab}}\n"),
			"platforms.arista_eos.enable_username moved to the policy file", "delete the line"},
		{"no inventory", RoleDaemon, swap("inventory_file:", "#"), "inventory_file or inventory.service is required",
			"set inventory_file to a YAML file that lists them"},
		{"no encryption key", RoleDaemon, swap("{id: v2, "+keyLine+"}", "{}"), "encryption.current is required",
			"If port49 has run before, set the id and secret_ref it used then"},
		{"a missing encryption key file", RoleDaemon, swap(keyLine, "secret_ref: file:"+gone), gone,
			"or copy it from another port49 host: every port49d and port49-broker on one store needs the same key"},
		{"a missing previous encryption key file", RoleDaemon, swap("{id: v2, "+keyLine+"}", "{id: v2, "+keyLine+"}\n"+
			"  previous: {id: v1, secret_ref: file:"+gone+"}"), gone,
			"put that key file back, or, if that key rotation is finished, remove encryption.previous"},
		{"an encryption key of the wrong size", RoleDaemon, swap(keyLine, "secret_ref: env:T_PLAIN_SHORT"),
			"encryption.current", "must be exactly 32 bytes"},
		{"an unset variable", RoleDaemon, swap(keyLine, "secret_ref: env:T_PLAIN_UNSET"), "encryption.current.secret_ref",
			"use file:/absolute/path, naming a file that holds the same secret and that only the service can read"},
		{"keys beside a policy", RoleDaemon, add("keys: {}\n"), "keys:", "move the block into /etc/port49/policy.yaml"},
		{"no policy on etcd", RoleDaemon, swap("policy: {", "#"), "stores.directory.backend etcd needs a policy",
			"set policy.file"},
		{"a broker block on etcd", RoleDaemon, func(s string) string {
			return strings.Replace(s, "policy: {file: /etc/port49/policy.yaml}\n", "broker:\n  listen: 127.0.0.1:0\n"+
				"  tls_cert_file: /a\n  tls_key_file: /b\n  client_ca_file: /c\n  policy_file: /d\n"+
				"  revocations_file: /e\n  certificate_status: {disabled: true}\n", 1)
		}, "stores.directory.backend: etcd runs the broker as its own process", "into port49-broker.yaml"},
		{"no etcd identity", RoleDaemon, swap("      daemon:", "#"), "stores.directory.etcd.daemon is missing",
			"set cert_file and key_file"},
		{"no broker etcd identity", RoleBroker, swap("      broker:", "#"), "stores.directory.etcd.broker is missing",
			"set cert_file and key_file"},
		{"etcd over http", RoleDaemon, swap("https://", "http://"), "stores.directory.etcd.endpoints[0]", "must be https://host:port"},
		{"port49d's key in the broker's file", RoleBroker, add("listen: \":49\"\n"), "listen does not belong in port49-broker.yaml",
			"so remove it"},
		{"a revocations file in the broker's file", RoleBroker, swap("  listen:", "  revocations_file: /x\n  listen:"),
			"broker.revocations_file does not belong in port49-broker.yaml", "so remove it"},
		{"no state directory on disk", RoleBroker, swap("  state_dir: ", "  state_dir: /nonexistent-p49"),
			"broker.state_dir /nonexistent-p49", "If the broker has run here before, mount the volume that holds it"},
		{"no certificate_status", RoleBroker, swap("  certificate_status: {disabled: true}\n", ""),
			"broker.certificate_status is required", "set crls or ocsp"},
		{"an identity provider nothing uses", RoleBroker, swap("  client_ca_file: /etc/port49/clients-ca.pem\n", "  identity:\n"+
			"    humans: [{type: oidc, issuer: \"https://idp.example.com\", client_id: p, principal_claim: email, "+
			"principal_domains: [example.com]}]\n"), "broker.identity.humans[0]", "add `issuance: {}`"},
		{"a password with no second factor", RoleBroker, swap("  client_ca_file: /etc/port49/clients-ca.pem\n", "  identity:\n"+
			"    humans: [{type: directory_password, principal_domains: [example.com]}]\n"),
			"broker.identity.humans[0].second_factor", "set it to totp"},
		{"a key file in the policy's key directory", RoleDaemon, add("key_secret_refs: {env_prefix: PORT49_ENC_}\n"),
			"encryption.current.secret_ref", "keep it somewhere else"},
		{"a TLS listener with no certificate_status", RoleDaemon, func(s string) string {
			f := write(t, "tls.pem", "x")
			return s + "tls_listener: {cert_file: " + f + ", key_file: " + f + ", client_ca_file: " + f + "}\n"
		}, "tls_listener.certificate_status is required", "set crls or ocsp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("T_PLAIN_SHORT", "short")
			var err error
			if tc.role == RoleBroker {
				_, err = loadBrokerRole(t, tc.edit(brokerRoleYAML(t)))
			} else {
				_, err = loadDaemonRole(t, tc.edit(daemonRoleYAML(t)))
			}
			plainRefusal(t, err, tc.names, tc.fix)
		})
	}
}

// The config file itself, which no key names.
func TestAConfigFileThatCannotBeReadSaysSo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "port49d.yaml")
	_, err := Load(path)
	plainRefusal(t, err, "the config file cannot be read: open "+path, "name another with --config")
	if os.Geteuid() == 0 {
		return // root reads a file of any mode
	}
	if err := os.WriteFile(path, []byte("x: 1\n"), 0); err != nil {
		t.Fatal(err)
	}
	_, err = Load(path)
	plainRefusal(t, err, path, "needs read access")
}

// A device with no shared key, with no policy to give it one.
func TestADeviceWithNoKeyIsRefusedInPlainWords(t *testing.T) {
	setKeyEnv(t)
	for name, tc := range map[string]struct{ inv, names, fix string }{
		"no group": {"devices:\n  - {name: sw1, platform: arista_eos, addresses: [192.0.2.1]}\n",
			`device "sw1" matches no key group`, "add a key_groups entry in "},
		"an undefined group key": {"devices:\n  - {name: sw1, platform: arista_eos, addresses: [192.0.2.1]}\n" +
			"key_groups:\n  - {match: {cidr: 192.0.2.0/24}, key_ref: zip}\n", `names key_ref "zip"`, "add that key under keys:"},
		"an undefined device key": {"devices:\n  - {name: sw1, platform: arista_eos, addresses: [192.0.2.1], key_ref: zip}\n",
			`device "sw1"`, "add that key under keys:"},
		"one name twice": {"devices:\n  - {name: sw1, platform: arista_eos, addresses: [192.0.2.1]}\n" +
			"  - {name: sw1, platform: arista_eos, addresses: [192.0.2.2]}\n", `both named "sw1"`, "rename one of them"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(write(t, "port49d.yaml", "inventory_file: "+write(t, "inv.yaml", tc.inv)+"\n"+sampleKeys+
				"encryption:\n  current: {id: v2, secret_ref: env:PORT49_ENC_V2}\n"))
			plainRefusal(t, err, tc.names, tc.fix)
		})
	}
}

func plainRefusal(t *testing.T, err error, names, fix string) {
	t.Helper()
	if err == nil {
		t.Fatal("not refused")
	}
	got := err.Error()
	if !strings.Contains(got, names) || !strings.Contains(got, fix) || strings.Contains(got, "\n") {
		t.Errorf("got  %s\nwant one line with %q and %q", got, names, fix)
	}
	if words := plainwords.Find(got); len(words) > 0 {
		t.Errorf("%s\nsays %q; use the plain words in docs/site/contributing/docs-style.md", got, words)
	}
}
