package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

const examplesPage = "../../docs/site/operate/policy/examples.md"

// examplesInventory has the devices the examples' tests name, one per platform, on two sites.
const examplesInventory = "devices:\n" +
	"  - {name: core1, platform: cisco_iosxe, addresses: [192.0.2.1], attributes: {site: ams}}\n" +
	"  - {name: leaf1, platform: arista_eos, addresses: [192.0.2.2], attributes: {site: ams}}\n" +
	"  - {name: leaf2, platform: cisco_nxos, addresses: [192.0.2.3], attributes: {site: dub}}\n" +
	"  - {name: edge1, platform: juniper_junos, addresses: [192.0.2.4], attributes: {site: dub}}\n"

// examplePolicies is the page's policy.yaml blocks: the whole policies, and the parts of one.
func examplePolicies(t *testing.T) (whole, parts []string) {
	t.Helper()
	page, err := os.ReadFile(examplesPage)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range docblocks.Lang(string(page), "yaml") {
		switch {
		case b.Title != "policy.yaml":
		case strings.Contains(b.Body, "tests:"):
			whole = append(whole, b.Body)
		default:
			parts = append(parts, b.Body)
		}
	}
	if len(whole) != 3 {
		t.Fatalf("the page holds %d whole policies, want 3", len(whole))
	}
	return whole, parts
}

func writeExample(t *testing.T, dir, name, text string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A reader copies a whole policy from "Example policies". Each one must pass `port49 policy test` as written, and its
// tests must be enough for `port49 policy diff` against the policy an install starts with.
func TestTheExamplePoliciesPassPolicyTest(t *testing.T) {
	whole, _ := examplePolicies(t)
	dir := t.TempDir()
	inv := writeExample(t, dir, "inventory.yaml", examplesInventory)
	starting, err := os.ReadFile("../../deploy/systemd/config/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// The page says to keep your own keys, so both policies have the same.
	old := writeExample(t, dir, "old-policy.yaml", strings.Replace(string(starting), "file:/etc/port49/", "file:/run/port49/", 1))
	for i, text := range whole {
		pol := writeExample(t, dir, "policy.yaml", text)
		var out, errOut bytes.Buffer
		if code := policyTest([]string{"--policy", pol, "--inventory", inv}, &out, &errOut); code != 0 {
			t.Errorf("example %d: policy test: exit %d:\n%s%s", i+1, code, out.String(), errOut.String())
		}
		out.Reset()
		errOut.Reset()
		if code := policyDiff([]string{"--old", old, "--new", pol, "--inventory", inv}, &out, &errOut); code != 0 {
			t.Errorf("example %d: policy diff: exit %d:\n%s%s", i+1, code, out.String(), errOut.String())
		}
	}
}

// The helpdesk's short permit list hides the configuration on every platform. The deny that the page warns about does not:
// on Junos the helpdesk is refused every command, and elsewhere another command still shows the configuration.
func TestTheHelpdeskPermitListHidesTheConfiguration(t *testing.T) {
	whole, parts := examplePolicies(t)
	const shows = `permit: ["show **", "terminal length *"]`
	if len(parts) != 1 || !strings.Contains(whole[0], shows) {
		t.Fatalf("%d parts of a policy, want the helpdesk role alone, and a helpdesk role with %s", len(parts), shows)
	}
	var list string
	for _, l := range strings.Split(parts[0], "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "permit:") {
			list = l
		}
	}
	dir := t.TempDir()
	inv := writeExample(t, dir, "inventory.yaml", examplesInventory)
	verdict := func(pol, device, command string) string {
		var out, errOut bytes.Buffer
		if code := explainCmd([]string{"--policy", pol, "--inventory", inv, "--subject", "bob", "--device", device,
			"--command", command}, &out, &errOut); code != 0 {
			t.Fatalf("explain: exit %d: %s", code, errOut.String())
		}
		v, _, _ := strings.Cut(out.String(), " ")
		return v
	}
	run := func(pol string) (int, string) {
		var out, errOut bytes.Buffer
		code := policyTest([]string{"--policy", pol, "--inventory", inv}, &out, &errOut)
		return code, out.String() + errOut.String()
	}

	listed := writeExample(t, dir, "listed.yaml", strings.Replace(whole[0], shows, list, 1))
	if code, out := run(listed); code != 0 {
		t.Errorf("with the permit list: exit %d:\n%s", code, out)
	}
	for _, device := range []string{"core1", "leaf1", "leaf2", "edge1"} {
		for _, c := range []string{"show running-config", "show startup-config", "show configuration", "show tech-support"} {
			if v := verdict(listed, device, c); v != "deny" {
				t.Errorf("with the permit list, %q on %s: %s", c, device, v)
			}
		}
		if v := verdict(listed, device, "show version"); v != "permit" {
			t.Errorf("with the permit list, show version on %s: %s", device, v)
		}
	}

	denied := writeExample(t, dir, "denied.yaml", strings.Replace(whole[0], shows, shows+"\n    deny: [\"show running-config **\"]", 1))
	if code, out := run(denied); code == 0 || !strings.Contains(out, "projection_refused") {
		t.Errorf("with the deny, the page says Junos refuses every command; exit %d:\n%s", code, out)
	}
	if v := verdict(denied, "core1", "show tech-support"); v != "permit" {
		t.Errorf("with the deny, the page says show tech-support is still allowed: %s", v)
	}
}
