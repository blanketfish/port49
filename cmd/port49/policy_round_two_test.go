package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func roundTwoFixture(t *testing.T, platforms, rules, enable string) (pol, inv, cfg string) {
	t.Helper()
	dir := t.TempDir()
	pol, inv, cfg = filepath.Join(dir, "policy.yaml"), filepath.Join(dir, "inventory.yaml"), filepath.Join(dir, "port49d.yaml")
	for path, body := range map[string]string{
		pol: "platform_set: 1.4.0\n" + platforms + "scopes: [{name: all_devices, match: {}}]\nroles:\n  - {name: r, privilege: readonly, permit: [" + rules + "]}\n" +
			"subjects:\n  - {name: alice, principal: \"user:alice@example.com\", username: alice, token_ttl: 60s, api: [revoke_others]" + enable + "}\n" +
			"grants:\n  - {subject: alice, scope: all_devices, roles: [r]}\n" + fixtureKeys + "tests:\n  - {subject: alice, device: d1, privilege: readonly}\n",
		inv: "devices:\n  - {name: d1, platform: PLATFORM, addresses: [10.0.0.1]}\nkey_groups:\n  - {match: {cidr: 10.0.0.0/8}, key_ref: k}\n",
		cfg: "session: {max_session_age_default: 12h}\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return pol, inv, cfg
}

func setInventoryPlatform(t *testing.T, inv, name string) {
	t.Helper()
	if err := os.WriteFile(inv, []byte(strings.Replace(string(readFile(t, inv)), "PLATFORM", name, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// v0.1.0 printed this line for `load set terminal`; now it is a comment, and the device goes without it.
func TestTheClassExportKeepsALineThatIsSentToTheDevice(t *testing.T) {
	pol, inv, cfg := roundTwoFixture(t, "platforms:\n  juniper_junos:\n    device_config: ['set snmp trap-group red targets 10.0.0.1']\n", `"show **"`, "")
	setInventoryPlatform(t, inv, "juniper_junos")
	var out, errb bytes.Buffer
	run([]string{"platform", "export", "--classes", "--policy", pol, "--inventory", inv, "--port49d-config", cfg, "juniper_junos"}, &out, &errb)
	if !strings.Contains(out.String(), "\nset snmp trap-group red targets 10.0.0.1\n") {
		t.Errorf("the line is not loaded:\n%s%s", out.String(), errb.String())
	}
}

// the values one rule hides are blanked everywhere, a person's name and a count included.
func TestARuleBlanksNoNameAndNoNumberInAMessage(t *testing.T) {
	old, inv, _ := roundTwoFixture(t, "", `"show **"`, "")
	setInventoryPlatform(t, inv, "cisco_iosxe")
	for _, rule := range []string{"test aaa group tacacs+ alice * legacy", "server-key 1 *"} {
		pol, _, _ := roundTwoFixture(t, "", `"show **", "`+rule+`"`, "")
		var out, errb bytes.Buffer
		run([]string{"policy", "diff", "--old", old, "--new", pol, "--inventory", inv}, &out, &errb)
		if !strings.Contains(out.String(), "widens: alice on d1") || !strings.Contains(out.String(), "1 commands changed: 1 widen") {
			t.Errorf("%s: who, or how many, is hidden:\n%s%s", rule, out.String(), errb.String())
		}
	}
}

// NX-OS has no enable (tests/lab/results/L3-nxos-cisco_nxos.md).
func TestNoEnableNoteWhereThePlatformHasNoEnable(t *testing.T) {
	pol, inv, _ := roundTwoFixture(t, "", `"show **"`, ", enable: auto")
	setInventoryPlatform(t, inv, "cisco_nxos")
	var out, errb bytes.Buffer
	run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb)
	if strings.Contains(out.String(), "note: alice has enable") {
		t.Errorf("%s", out.String())
	}
}

// a warning about one rule goes away because another rule hides the same word.
func TestTheJoinedNameWarningStaysWhenAnotherRuleHidesTheWord(t *testing.T) {
	pol, inv, _ := roundTwoFixture(t, "", `"show interfaces Gi1", "crypto pki import tp pem url Gi1"`, "")
	setInventoryPlatform(t, inv, "cisco_iosxe")
	var out, errb bytes.Buffer
	run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb)
	if !strings.Contains(out.String(), "permit_joined_name") {
		t.Errorf("no warning that `show interfaces Gi1` never matches:\n%s", out.String())
	}
}
