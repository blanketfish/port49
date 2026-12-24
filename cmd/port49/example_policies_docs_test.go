package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

// A reader copies a whole policy from "Example policies". Each one must pass `port49 policy test` as written.
func TestTheExamplePoliciesPassPolicyTest(t *testing.T) {
	page, err := os.ReadFile("../../docs/site/operate/policy/examples.md")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	inv, pol := filepath.Join(dir, "inventory.yaml"), filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(inv, []byte("devices:\n"+
		"  - {name: core1, platform: cisco_iosxe, addresses: [192.0.2.1]}\n"+
		"  - {name: leaf1, platform: arista_eos, addresses: [192.0.2.2]}\n"+
		"  - {name: nx1, platform: cisco_nxos, addresses: [192.0.2.3]}\n"+
		"  - {name: edge1, platform: juniper_junos, addresses: [192.0.2.4]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, b := range docblocks.Lang(string(page), "yaml") {
		if b.Title != "policy.yaml" || !strings.Contains(b.Body, "tests:") {
			continue // a part of a policy
		}
		checked++
		if err := os.WriteFile(pol, []byte(b.Body), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		if code := policyTest([]string{"--policy", pol, "--inventory", inv}, &out, &errOut); code != 0 {
			t.Errorf("line %d: exit %d:\n%s%s", b.Line, code, out.String(), errOut.String())
		}
	}
	if checked == 0 {
		t.Fatal("the page holds no whole policy")
	}
}
