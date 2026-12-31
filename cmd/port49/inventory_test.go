package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

const diffPolicy = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
  - {name: campus, match: {site: campus}, security_log: true}
roles: [{name: r, privilege: readonly, permit: [show **]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}, {subject: s, scope: campus, roles: [r]}]
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]
` + diffKeys

// diffKeys defines the key_refs the diff fixtures name.
const diffKeys = "keys:\n  prod_key:\n    current: {version: 1, secret_ref: env:PORT49_KEY_NEVER_READ}\n" +
	"  lab_key:\n    current: {version: 1, secret_ref: env:PORT49_KEY_NEVER_READ_LAB}\n"

// Spec §10, §12: the review artifact for an inventory change, the security
// lines marked, and an exit that says whether port49d would take it.
func TestInventoryDiff(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pol := write("policy.yaml", diffPolicy)
	old := write("old.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1], attributes: {site: dc1}}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2]}\n")
	new := write("new.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1, 10.66.0.1], attributes: {site: campus}}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2]}\n")
	var out, errOut bytes.Buffer
	if code := run([]string{"inventory", "diff", "--policy", pol, "--old", old, "--new", new}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"+0 device(s), -0, 1 changed", "! address added leaf-01: 10.66.0.1",
		"! scope campus (security_log): leaf-01 joined"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
	half := write("half.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1]}\n")
	out.Reset()
	// One device out of two is allowed at the default 10%: the other stays. At an explicit 0 it is refused.
	if code := run([]string{"inventory", "diff", "--policy", pol, "--old", old, "--new", half}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "ok: port49d would take the new inventory") {
		t.Fatalf("exit %d:\n%s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"inventory", "diff", "--policy", pol, "--max-removed-percent", "0", "--old", old, "--new", half}, &out, &errOut); code != 1 ||
		!strings.Contains(out.String(), "refused: the new inventory removes 1 of 2 devices") {
		t.Fatalf("exit %d:\n%s", code, out.String())
	}
}

// diffFiles writes the policy and the old inventory of the tests below.
func diffFiles(t *testing.T) (dir, pol, old string, write func(name, body string) string) {
	t.Helper()
	dir = t.TempDir()
	write = func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pol = write("policy.yaml", diffPolicy)
	old = write("old.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1]}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2]}\n")
	return dir, pol, old, write
}

// Every security change is marked as port49d writes it an inventory_change
// record: an admitted device added, and a key_ref moved by a pin.
func TestInventoryDiffMarksEverySecurityChange(t *testing.T) {
	_, pol, old, write := diffFiles(t)
	new := write("new.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1]}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2], key_ref: lab_key}\n"+
		"  - {name: leaf-03, platform: arista_eos, addresses: [10.0.1.3]}\n")
	var out, errOut bytes.Buffer
	if code := run([]string{"inventory", "diff", "--policy", pol, "--old", old, "--new", new}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"! device added leaf-03 (arista_eos) at 10.0.1.3: admitted",
		"! key_ref_changed leaf-02: prod_key → lab_key", "ok: port49d would take the new inventory"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
}

// The policy's keys: block defines the keys and --port49d-config's bound is
// port49d.yaml's, as port49d reads them: a pin to a key the block does not
// define refuses the device, and that counts against
// inventory.max_removed_percent.
func TestInventoryDiffReadsTheConfigAsPort49dDoes(t *testing.T) {
	_, pol, old, write := diffFiles(t)
	new := write("new.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1]}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2], key_ref: ghost_key}\n")
	cfg := write("port49d.yaml", "inventory: {max_removed_percent: 50}\n")
	var out, errOut bytes.Buffer
	if code := run([]string{"inventory", "diff", "--policy", pol, "--port49d-config", cfg, "--old", old, "--new", new}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "admission_changed leaf-02: admitted → refused") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	cfg10 := write("port49d-0.yaml", "inventory: {max_removed_percent: 0}\n")
	out.Reset()
	if code := run([]string{"inventory", "diff", "--policy", pol, "--port49d-config", cfg10, "--old", old, "--new", new}, &out, &errOut); code != 1 ||
		!strings.Contains(out.String(), "refused: the new inventory removes 0 of 2 devices and refuses 1 more") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	errOut.Reset()
	if code := run([]string{"inventory", "diff", "--policy", pol, "--port49d-config", cfg, "--max-removed-percent", "20", "--old", old, "--new", new},
		&out, &errOut); code != 2 {
		t.Fatalf("--port49d-config with --max-removed-percent: exit %d, want 2: %s", code, errOut.String())
	}
}

// An inventory that admits no device is refused whatever the bound, as
// port49d refuses it (spec §10).
func TestInventoryDiffRefusesAnInventoryThatAdmitsNone(t *testing.T) {
	_, pol, old, write := diffFiles(t)
	none := write("none.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [192.0.2.1]}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [192.0.2.2]}\n")
	var out, errOut bytes.Buffer
	if code := run([]string{"inventory", "diff", "--policy", pol, "--max-removed-percent", "100", "--old", old, "--new", none},
		&out, &errOut); code != 1 || !strings.Contains(out.String(), "refused: the new inventory admits none of the 2 device(s)") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
}

// The same devices respelled are no swap, as port49d says.
func TestInventoryDiffOfTheSameInventory(t *testing.T) {
	_, pol, old, write := diffFiles(t)
	same := write("same.yaml", "devices:\n  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2]}\n"+
		"  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1]}\n")
	var out, errOut bytes.Buffer
	if code := run([]string{"inventory", "diff", "--policy", pol, "--old", old, "--new", same}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "unchanged: the same inventory, respelled") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
}

// Moving key_groups from the inventory to the policy is taken with the policy
// reloaded first; the other way round the inventory is refused until the
// policy lands (plan 6a, C3), and port49d takes both in the end.
func TestInventoryDiffWithANewPolicySaysTheOrder(t *testing.T) {
	_, _, _, write := diffFiles(t)
	bare := strings.Replace(diffPolicy, "key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]\n", "", 1)
	oldPol := write("old-policy.yaml", bare)
	newPol := write("new-policy.yaml", diffPolicy)
	devices := "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1]}\n" +
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2]}\n"
	old := write("old.yaml", devices+"key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]\n")
	new := write("new.yaml", devices)
	var out, errOut bytes.Buffer
	if code := run([]string{"inventory", "diff", "--policy", oldPol, "--new-policy", newPol, "--old", old, "--new", new}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"policy file first: taken",
		"inventory file first: the inventory reload is refused: the new inventory admits none of the 2 device(s)",
		"ok: port49d would take both"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
	// The key groups deleted from both files: one policy, so one reload.
	out.Reset()
	if code := run([]string{"inventory", "diff", "--policy", oldPol, "--new-policy", oldPol, "--old", old, "--new", new}, &out, &errOut); code != 1 ||
		!strings.Contains(out.String(), "refused: the new inventory admits none of the 2 device(s)") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	// The new policy deletes the key groups too: the policy reload is taken
	// (the inventory in force still has them), and the inventory's after it
	// is refused, so port49d stays on the bundle between.
	out.Reset()
	if code := run([]string{"inventory", "diff", "--policy", oldPol, "--new-policy", write("bare2.yaml", bare+"\n"), "--old", old, "--new", new},
		&out, &errOut); code != 1 || !strings.Contains(out.String(), "refused: if the policy file lands first, port49d "+
		"takes it, then refuses the inventory file (the new inventory admits none") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
}

// Neither order: each file's reload is refused against the other in force,
// so whichever lands first swaps nothing, and so does the other.
func TestInventoryDiffWithANewPolicyInNeitherOrder(t *testing.T) {
	_, _, _, write := diffFiles(t)
	groups := func(cidr string) string {
		return strings.Replace(diffPolicy, "cidr: 10.0.0.0/8", "cidr: "+cidr, 1)
	}
	oldPol, newPol := write("old-policy.yaml", groups("172.16.0.0/12")), write("new-policy.yaml", groups("10.9.0.0/16"))
	old := write("old.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [172.16.0.1]}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [172.16.0.2]}\n")
	new := write("new.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.9.0.1]}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.9.0.2]}\n")
	var out, errOut bytes.Buffer
	if code := run([]string{"inventory", "diff", "--policy", oldPol, "--new-policy", newPol, "--old", old, "--new", new}, &out, &errOut); code != 1 ||
		!strings.Contains(out.String(), "refused: port49d would take both files in neither order") ||
		strings.Contains(out.String(), "stays on that bundle") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
}

// The reviewer's case (I1): the new policy narrows key_groups, and the new
// inventory adds devices outside the narrowed range. Inventory first, the
// inventory reload is taken and the policy's after it refused, so port49d
// stays half-applied: the diff fails, and says so, not "refused until".
func TestInventoryDiffFailsAChangePort49dWouldHalfTake(t *testing.T) {
	_, _, _, write := diffFiles(t)
	oldPol := write("old-policy.yaml", diffPolicy)
	newPol := write("new-policy.yaml", strings.Replace(diffPolicy, "cidr: 10.0.0.0/8", "cidr: 10.0.1.0/24", 1))
	var oldBody, added strings.Builder
	oldBody.WriteString("devices:\n")
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&oldBody, "  - {name: leaf-%02d, platform: arista_eos, addresses: [10.0.1.%d]}\n", i, i)
	}
	for i := 1; i <= 5; i++ {
		fmt.Fprintf(&added, "  - {name: n%d, platform: arista_eos, addresses: [10.0.2.%d]}\n", i, i)
	}
	old := write("old.yaml", oldBody.String())
	new := write("new.yaml", oldBody.String()+added.String())
	var out, errOut bytes.Buffer
	code := run([]string{"inventory", "diff", "--policy", oldPol, "--new-policy", newPol, "--old", old, "--new", new}, &out, &errOut)
	got := out.String()
	if code != 1 {
		t.Fatalf("exit %d, want 1:\n%s%s", code, got, errOut.String())
	}
	for _, want := range []string{"policy file first: taken", "! device added n1 (arista_eos) at 10.0.2.1: admitted",
		"refused: if the inventory file lands first, port49d takes it, then refuses the policy file (the new policy " +
			"refuses admission to 5 of 15 devices",
		"and stays on that bundle until the inventory file changes again"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "ok:") || strings.Contains(got, "refused until") {
		t.Errorf("a half-take is reported as converging:\n%s", got)
	}
}

// The policy's keys: block is what the key_refs are checked against (pre-flight
// M17): a pin to a key it does not define is refused with no --port49d-config given,
// and no verdict says the key_refs went unchecked.
func TestInventoryDiffChecksThePolicysKeyRefs(t *testing.T) {
	_, pol, old, write := diffFiles(t)
	new := write("new.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1]}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2], key_ref: ghost_key}\n")
	var out, errOut bytes.Buffer
	code := run([]string{"inventory", "diff", "--policy", pol, "--max-removed-percent", "100", "--old", old, "--new", new}, &out, &errOut)
	if !strings.Contains(out.String(), "admission_changed leaf-02: admitted → refused") {
		t.Fatalf("exit %d: a pin to a key the policy does not define is not refused:\n%s%s", code, out.String(), errOut.String())
	}
	if strings.Contains(out.String(), "unchecked") || strings.Contains(out.String(), "not checked against port49d.yaml") {
		t.Fatalf("a verdict says the key_refs went unchecked:\n%s", out.String())
	}
}

// A secret pasted into the inventory is never printed: a decode error is its
// line and a category, a bad address or a bad pin is named by where it is.
func TestInventoryDiffNeverPrintsASecret(t *testing.T) {
	_, pol, old, write := diffFiles(t)
	const secret = "Sx9qT4vWz7Kp"
	for name, body := range map[string]string{
		"type":    "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1], key_ref: [" + secret + "]}\n",
		"address": "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [" + secret + "]}\n",
		"cidr": "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1]}\n" +
			"key_groups: [{match: {cidr: " + secret + "}, key_ref: lab_key}]\n",
		"pin": "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1]}\n" +
			"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2], key_ref: " + secret + "}\n",
	} {
		t.Run(name, func(t *testing.T) {
			new := write(name+".yaml", body)
			var out, errOut bytes.Buffer
			code := run([]string{"inventory", "diff", "--policy", pol, "--max-removed-percent", "0", "--old", old, "--new", new}, &out, &errOut)
			all := out.String() + errOut.String()
			if code != 1 {
				t.Errorf("exit %d, want 1:\n%s", code, all)
			}
			for i := 0; i+6 <= len(secret); i++ {
				if w := secret[i : i+6]; strings.Contains(all, w) || strings.Contains(strings.ToLower(all), strings.ToLower(w)) {
					t.Fatalf("the output echoes %q:\n%s", w, all)
				}
			}
			if name == "type" && !strings.Contains(all, "line 2: a value of the wrong type") {
				t.Errorf("the decode error does not name its line and category:\n%s", all)
			}
		})
	}
}

// Without --port49d-config, a bundle with key groups in neither file admits only
// pinned devices, as port49d reads it and `policy test` judges it: one that
// pins none is refused whatever the bound.
func TestInventoryDiffRefusesTheKeyGroupsDeletedWithoutConfig(t *testing.T) {
	_, _, _, write := diffFiles(t)
	pol := write("bare.yaml", strings.Replace(diffPolicy, "key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]\n", "", 1))
	devices := "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1]}\n" +
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2]}\n"
	old := write("old.yaml", devices+"key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]\n")
	new := write("new.yaml", devices)
	var out, errOut bytes.Buffer
	if code := run([]string{"inventory", "diff", "--policy", pol, "--max-removed-percent", "100", "--old", old, "--new", new},
		&out, &errOut); code != 1 || !strings.Contains(out.String(), "refused: the new inventory admits none of the 2 device(s)") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	// One device pinned is admitted: not admit-none, and at 100 the bound is off.
	pinned := write("pinned.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1], key_ref: prod_key}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2]}\n")
	out.Reset()
	if code := run([]string{"inventory", "diff", "--policy", pol, "--max-removed-percent", "100", "--old", old, "--new", pinned},
		&out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
}

// Under --new-policy each reload's changes are shown as port49d logs that
// swap: a device the inventory moves into a security_log scope that the new
// policy then narrows away from it joins and leaves, two records, though the
// two ends of the change show no membership change at all.
func TestInventoryDiffMarksEachReloadStep(t *testing.T) {
	_, pol, _, write := diffFiles(t)
	narrowed := write("narrowed.yaml", strings.Replace(diffPolicy, "match: {site: campus}", "match: {site: other}", 1))
	old := write("old.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1], attributes: {site: dc1}}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2]}\n")
	new := write("new.yaml", "devices:\n  - {name: leaf-01, platform: arista_eos, addresses: [10.0.1.1], attributes: {site: campus}}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2]}\n")
	var out, errOut bytes.Buffer
	if code := run([]string{"inventory", "diff", "--policy", pol, "--new-policy", narrowed, "--old", old, "--new", new}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	got := out.String()
	inv := strings.Index(got, "inventory file first:\n")
	if inv < 0 {
		t.Fatalf("no inventory-first heading:\n%s", got)
	}
	policyFirst, inventoryFirst := got[:inv], got[inv:]
	if strings.Contains(policyFirst, "scope campus") {
		t.Errorf("policy first, leaf-01 never enters campus:\n%s", got)
	}
	join := strings.Index(inventoryFirst, "! scope campus (security_log): leaf-01 joined")
	polStep := strings.Index(inventoryFirst, "the policy reload: ")
	leave := strings.Index(inventoryFirst, "! scope campus (security_log): leaf-01 left")
	if join < 0 || polStep < 0 || leave < 0 || !(join < polStep && polStep < leave) {
		t.Errorf("inventory first, leaf-01 joins in the inventory reload and leaves in the policy reload:\n%s", got)
	}
	if !strings.Contains(got, "ok: port49d would take both, in either order") {
		t.Errorf("missing the verdict:\n%s", got)
	}
}

// The reload guard's refusal quotes policy text, and the diff's output is a
// CI log: a value a built-in rule marks secret is redacted in it (spec §5.8;
// pre-flight I3), and a nil error stays nil.
func TestTheDiffRedactsTheGuardsRefusal(t *testing.T) {
	pol, err := bundle.Parse([]byte(diffPolicy), admission.Inventory{}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	got := redacted(errors.New(`it quarantines 1: leaf1 (role r: "username bob secret Hunter2Hunter2")`), pol, pol)
	if strings.Contains(got.Error(), "Hunter2") || !strings.Contains(got.Error(), "leaf1") {
		t.Fatalf("%v", got)
	}
	if redacted(nil, pol) != nil {
		t.Fatal("a nil error")
	}
}

// A policy with no keys: block is one port49d refuses to load, so inventory
// diff says so and fails, as policy test and keys status do (re-review 8, M2).
func TestInventoryDiffFailsAPolicyWithNoKeysBlock(t *testing.T) {
	_, _, old, write := diffFiles(t)
	pol := write("nokeys.yaml", strings.Replace(diffPolicy, diffKeys, "", 1))
	var out, errOut bytes.Buffer
	code := run([]string{"inventory", "diff", "--policy", pol, "--old", old, "--new", old}, &out, &errOut)
	if code != 1 || !strings.Contains(out.String()+errOut.String(), "the policy declares no keys: block") {
		t.Fatalf("exit %d, want 1 with the keys: line:\n%s%s", code, out.String(), errOut.String())
	}
}

const noGrantAllDevices = "{subject: s, scope: all_devices, roles: [r]}, "

// A device that the change takes out of its last scope with a grant is said, before the verdict.
func TestInventoryDiffSaysWhenNobodyCanLogInAnyMore(t *testing.T) {
	_, _, _, write := diffFiles(t)
	pol := write("site-policy.yaml", strings.Replace(diffPolicy, noGrantAllDevices, "", 1))
	old := write("old-sites.yaml", "devices:\n  - {name: mx1, platform: arista_eos, addresses: [10.0.1.1], attributes: {site: campus}}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2], attributes: {site: campus}}\n")
	new := write("new-sites.yaml", "devices:\n  - {name: mx1, platform: arista_eos, addresses: [10.0.1.1], attributes: {site: dc1}}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.1.2], attributes: {site: campus}}\n")
	var out, errOut bytes.Buffer
	code := run([]string{"inventory", "diff", "--policy", pol, "--max-removed-percent", "50", "--old", old, "--new", new}, &out, &errOut)
	line, verdict := strings.Index(out.String(), "! nobody can log in to mx1 any more"), strings.Index(out.String(), "ok: port49d would take")
	if code != 0 || line < 0 || verdict < 0 || line > verdict {
		t.Fatalf("exit %d:\n%s%s", code, out.String(), errOut.String())
	}
	// With two files the inventory-first step carries it too.
	out.Reset()
	other := write("site-policy-2.yaml", strings.Replace(diffPolicy, noGrantAllDevices, "", 1)+"# edited\n")
	code = run([]string{"inventory", "diff", "--policy", pol, "--new-policy", other, "--max-removed-percent", "50", "--old", old, "--new", new},
		&out, &errOut)
	got := out.String()
	if inv := strings.Index(got, "inventory file first:\n"); code != 0 || inv < 0 ||
		!strings.Contains(got[inv:], "! nobody can log in to mx1 any more") {
		t.Fatalf("exit %d:\n%s%s", code, got, errOut.String())
	}
}
