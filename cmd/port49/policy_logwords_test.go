package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A Junos rule that holds a word added to the log table since v0.1.0 changes
// nothing in `policy test` and `policy diff`: the rule is sent, the exit code is
// the same as with a rule of no such word (spec §8).
func TestPolicyTestAndDiffIgnoreTheLogOnlyWords(t *testing.T) {
	dir := t.TempDir()
	pol, inv := filepath.Join(dir, "policy.yaml"), filepath.Join(dir, "inventory.yaml")
	rules := []string{
		"set snmp trap-group * targets *",
		"set interfaces * unit * ppp-options chap local-name *",
		"set snmp v3 snmp-community * community-name *",
		"set snmp v3 usm local-engine user * privacy-aes128 privacy-key *",
		"set security macsec connectivity-association * cak *",
		"crypto pki export * pem terminal *",
		"set community * authorization read-only",
	}
	body := `
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: base, privilege: admin, permit: ["**"]}
  - {name: extra, privilege: operator, permit: ["` + strings.Join(rules, `", "`) + `"]}
subjects:
  - {name: alice, principal: "user:alice@example.com", username: alice, token_ttl: 60s, api: [revoke_others]}
grants:
  - {subject: alice, scope: all_devices, roles: [base, extra]}
` + fixtureKeys + `tests:
  - {subject: alice, device: junos1, privilege: admin}
`
	if err := os.WriteFile(pol, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inv, []byte("devices:\n  - {name: junos1, platform: juniper_junos, addresses: [10.0.0.1]}\nkey_groups:\n  - {match: {cidr: 10.0.0.0/8}, key_ref: k}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb); strings.Contains(out.String(), "secret_rule") ||
		strings.Contains(out.String(), "can run nothing") || code != 0 {
		t.Errorf("policy test: code %d\n%s%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"policy", "diff", "--old", pol, "--new", pol, "--inventory", inv}, &out, &errb); code != 0 ||
		strings.Contains(out.String(), "secret_rule") {
		t.Errorf("policy diff: code %d\n%s%s", code, out.String(), errb.String())
	}
}

// Two policies that differ only in the values after words the log table gained
// since v0.1.0 are compared as v0.1.0 compared them: every command that moved
// is listed and the projection change is reported, while the values print
// hidden, and a hidden rule says where it stands in its role.
func TestPolicyDiffJudgesByTheOldListAndPrintsByTheLogs(t *testing.T) {
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yaml")
	if err := os.WriteFile(inv, []byte("devices:\n  - {name: junos1, platform: juniper_junos, addresses: [10.0.0.1]}\nkey_groups:\n  - {match: {cidr: 10.0.0.0/8}, key_ref: k}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mark := func(n int) []string {
		var m []string
		for i := 0; i < 4; i++ {
			m = append(m, "Zq"+hex.EncodeToString(randBytes(t, 6)))
		}
		_ = n
		return m
	}
	write := func(name string, m []string) string {
		rules := []string{"show version", "set snmp trap-group " + m[0] + " targets 10.0.0.2",
			"set interfaces ge-0/0/0 unit 0 ppp-options chap local-name " + m[1],
			"set snmp v3 snmp-community i community-name " + m[2], "request crypto pki export tp pem " + m[3]}
		path := filepath.Join(dir, name)
		body := `
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: base, privilege: readonly, permit: ["show **"]}
  - {name: extra, privilege: readonly, permit: ["` + strings.Join(rules, `", "`) + `"]}
subjects:
  - {name: alice, principal: "user:alice@example.com", username: alice, token_ttl: 60s, api: [revoke_others]}
grants:
  - {subject: alice, scope: all_devices, roles: [base, extra]}
` + fixtureKeys + `tests:
  - {subject: alice, device: junos1, privilege: readonly}
`
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	before, after := mark(1), mark(2)
	// The harmless value stays the same, so only hidden values differ between the two files.
	after[1] = before[1]
	oldPol, newPol := write("old.yaml", before), write("new.yaml", after)
	var out, errb bytes.Buffer
	code := run([]string{"policy", "diff", "--old", oldPol, "--new", newPol, "--inventory", inv}, &out, &errb)
	text := out.String()
	if code != 0 || !strings.Contains(text, "6 commands changed: 3 widen, 3 narrow") || !strings.Contains(text, "projection: alice on junos1") {
		t.Errorf("code %d, want the result v0.1.0 gave\n%s%s", code, text, errb.String())
	}
	for _, m := range []string{before[0], after[0], before[2], after[2], before[3], after[3]} {
		if strings.Contains(text, m) {
			t.Errorf("the diff prints a value the log hides: %s", m)
		}
	}
	if !strings.Contains(text, "(extra, permit 2)") || !strings.Contains(text, "(extra, permit 4)") ||
		!strings.Contains(text, "(extra, permit 5)") {
		t.Errorf("a hidden rule does not say where it stands\n%s", text)
	}
	out.Reset()
	errb.Reset()
	code = run([]string{"policy", "test", "--policy", newPol, "--inventory", inv}, &out, &errb)
	if code != 0 || strings.Count(out.String(), "projection_argument_allow") != 4 || strings.Contains(out.String(), "secret_rule") {
		t.Errorf("policy test: code %d\n%s%s", code, out.String(), errb.String())
	}
	for _, m := range []string{after[0], after[2], after[3]} {
		if strings.Contains(out.String(), m) {
			t.Errorf("policy test prints a value the log hides: %s", m)
		}
	}
	if !strings.Contains(out.String(), before[1]) {
		t.Errorf("a harmless value is hidden: %s", before[1])
	}
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}
