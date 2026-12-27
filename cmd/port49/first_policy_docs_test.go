package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

// The policy on the first-policy install page must pass `port49 policy test` as written, with a one-device
// inventory, for each install method: systemd with the port49d.yaml the package ships (its key_secret_refs names
// /etc/port49/keys), containers and Helm with the default key folder.
func TestTheFirstPolicyPagePassesPolicyTestForEachInstallMethod(t *testing.T) {
	page, err := os.ReadFile("../../docs/site/install/first-policy.md")
	if err != nil {
		t.Fatal(err)
	}
	var policy string
	for _, b := range docblocks.Lang(string(page), "yaml") {
		if b.Title == "policy.yaml" && strings.Contains(b.Body, "tests:") {
			policy = b.Body
		}
	}
	if policy == "" {
		t.Fatal("no whole policy with tests in docs/site/install/first-policy.md")
	}
	const systemdKey = "/etc/port49/keys/example-v1"
	if !strings.Contains(policy, systemdKey) {
		t.Fatalf("the page's policy no longer uses %s", systemdKey)
	}
	for _, k := range []string{"/etc/port49/keys/tacacs_v1", "/etc/port49/keys/core_v1"} {
		if !strings.Contains(string(page), k) {
			t.Errorf("the page does not name the key path %s for its install method", k)
		}
	}
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yaml")
	if err := os.WriteFile(inv, []byte("devices:\n  - {name: leaf1, platform: arista_eos, addresses: [192.0.2.1]}\n  - {name: router1, platform: cisco_iosxe, addresses: [192.0.2.2]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(policyText string, extra ...string) (int, string) {
		t.Helper()
		pol := filepath.Join(dir, "policy.yaml")
		if err := os.WriteFile(pol, []byte(policyText), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := policyTest(append([]string{"--policy", pol, "--inventory", inv}, extra...), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	cases := []struct {
		method string
		policy string
	}{
		{"systemd", policy},
		{"containers", strings.ReplaceAll(policy, systemdKey, "/etc/port49/keys/tacacs_v1")},
		{"helm", strings.ReplaceAll(policy, systemdKey, "/etc/port49/keys/core_v1")},
	}
	for _, c := range cases {
		code, out := run(c.policy)
		if code != 0 || strings.Count(out, "PASS ") != 3 || !strings.Contains(out, "3 tests, 0 failed") ||
			strings.Contains(out, "key fault(s)") && !strings.Contains(out, "0 key fault(s)") ||
			strings.Contains(out, "refuses the policy") {
			t.Errorf("%s: exit %d, output:\n%s", c.method, code, out)
		}
	}
	// A key outside the folder is refused, and the page's advice is what to do about it.
	if code, out := run(strings.ReplaceAll(policy, systemdKey, "/srv/keys/example-v1")); code == 0 || !strings.Contains(out, "refuses the policy") {
		t.Errorf("a key outside /etc/port49/keys should report a key fault; exit %d, output:\n%s", code, out)
	}
}
