package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
)

// Decision 72: policy test names Junos's three commands in full, so the
// finding that says why the rule isn't sent can name its word. A rule with a
// word in the number's place is still taken for one with a secret, and its
// word is printed nowhere. A device of another platform changes nothing.
func TestPolicyTestShowsThreeJunosCommands(t *testing.T) {
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yaml")
	const srx, leaf = "  - {name: srx-01, platform: juniper_junos, addresses: [192.0.2.2]}\n",
		"  - {name: leaf-01, platform: arista_eos, addresses: [192.0.2.1]}\n"
	policyTest := func(devices, rules string) string {
		t.Helper()
		if err := os.WriteFile(inv, []byte("devices:\n"+devices), 0o600); err != nil {
			t.Fatal(err)
		}
		pol := filepath.Join(dir, "policy.yaml")
		body := "platform_set: " + platform.DefaultSet + `
key_groups: [{match: {cidr: 192.0.2.0/24}, key_ref: k}]
keys: {k: {current: {version: 1, secret_ref: "file:/etc/port49/keys/k"}}}
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: readonly, permit: [` + rules + `]}]
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
tests:
  - {subject: s, device: srx-01, command: "show version", expect: permit}
`
		if err := os.WriteFile(pol, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb)
		return out.String() + errb.String()
	}
	for rule, word := range map[string]string{"set cli screen-length 0": "screen-length", "set cli screen-width 0": "screen-width",
		"show cli authorization": "authorization"} {
		sent := `allow "` + rule + `" (role "r") is not sent: "` + word + `" is not a keyword the lab measured after`
		got := policyTest(srx, `"show version", "`+rule+`"`)
		if strings.Contains(got, platform.Redacted) || strings.Contains(got, "secret_rule") || strings.Contains(got, "rule_secret_literal") || !strings.Contains(got, sent) {
			t.Errorf("%s:\n%s", rule, got)
		}
		// Beside a device of another platform the rule is still reported as
		// one that platform's log hides, and only there.
		got = policyTest(srx+leaf, `"show version", "`+rule+`"`)
		if strings.Count(got, platform.Redacted) == 0 || !strings.Contains(got, "carries a value redaction hides on arista_eos:") ||
			strings.Contains(got, "secret_rule") || !strings.Contains(got, sent) {
			t.Errorf("%s, with an arista_eos device:\n%s", rule, got)
		}
	}
	for _, rule := range []string{"set cli MARKER", "set cli prompt MARKER", "set cli screen-length MARKER", "set cli screen-length 0 MARKER",
		"show cli authorization MARKER"} {
		got := policyTest(srx, `"show version", "`+rule+`"`)
		if strings.Contains(got, "MARKER") || !strings.Contains(got, "secret_rule") || !strings.Contains(got, platform.Redacted) {
			t.Errorf("%s:\n%s", rule, got)
		}
	}
}
