//go:build linux

package port49d

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/config"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

const (
	// hiddenInventory and hiddenPolicy are how each notice starts, after the file's name.
	hiddenInventory = " is hidden in port49's output and in most log records, in case it is a secret: "
	hiddenPolicy    = " is hidden in port49's output, in case it is a secret: "
)

// linesWith is each line of said that holds text.
func linesWith(said, text string) []string {
	var out []string
	for _, l := range strings.Split(said, "\n") {
		if strings.Contains(l, text) {
			out = append(out, l)
		}
	}
	return out
}

// A name the filter cuts is a legitimate one more often than not, so nothing is refused (#127). The start and the
// check each say once, per file, which names, where they are and what to do, and never the part that is hidden.
func TestAStartAndCheckConfigNameWhatTheFilterHides(t *testing.T) {
	d := newDriftTree(t)
	d.setInventory(t, `devices:
  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}
  - {name: PSK modem rack 1, platform: arista_eos, addresses: [127.0.0.2]}
  - name: Building K floor 2
    addresses: [127.0.0.3]
    platform: acme password Hunter2
  - {name: leaf4, platform: acme password Hunter2, addresses: [127.0.0.4]}
key_groups:
  - {match: {cidr: 127.0.0.0/8}, key_ref: k}
`)
	d.setPolicy(t, func(s string) string {
		return strings.Replace(strings.ReplaceAll(s, "roles: [r]", `roles: ["bearer circuits"]`), "name: r,", `name: "bearer circuits",`, 1)
	})
	start, check := warned(t, d)
	sameLines(t, "port49d", start, check)
	files := pasteFiles(t, d)
	for _, want := range []string{
		"inventory_file " + files["inventory"] + ": part of 2 names" + hiddenInventory +
			`device "PSK «redacted» «redacted» «redacted»" (line 3), platform "acme password «redacted»" (line 6). ` +
			"The log can still hold one whole, in a blob record or a session's reply. If one contains a secret, change that " +
			"secret and rename the device or platform; if not, nothing needs doing",
		"broker.policy_file " + files["policy"] + ": part of 1 name" + hiddenPolicy + `role "bearer «redacted»" (line 3). ` +
			"The log's decision records still hold it whole. If it contains a secret, change that secret and the name; " +
			"if not, nothing needs doing",
	} {
		if strings.Count(start, "port49d: "+want+"\n") != 1 {
			t.Errorf("the start does not say once\n%s\nit says\n%s", want, strings.Join(linesWith(start, "is hidden in"), "\n"))
		}
		if strings.Count(check, "port49d check-config: notice: "+want+"\n") != 1 {
			t.Errorf("check-config does not say once\n%s\nit says\n%s", want, strings.Join(linesWith(check, "is hidden in"), "\n"))
		}
	}
	if !strings.Contains(check, "0 refusals, ") || !strings.Contains(check, ", 4 notices, ") {
		t.Errorf("the total:\n%s", check)
	}
	for _, l := range linesWith(start+check, "is hidden in") {
		if strings.Contains(l, "modem") || strings.Contains(l, "Hunter2") || strings.Contains(l, "circuits") || strings.Contains(l, "Building") {
			t.Errorf("a hidden part, or a name that prints in full:\n%s", l)
		}
	}
}

// port49d with no policy says it of the inventory too.
func TestAStartWithNoPolicyNamesWhatTheFilterHides(t *testing.T) {
	path, start, check := warnedNoPolicy(t, "devices:\n  - {name: PSK modem rack 1, platform: arista_eos, addresses: [127.0.0.2], key_ref: k}\n")
	want := "inventory_file " + path + ": part of 1 name" + hiddenInventory
	if strings.Count(start, "port49d: "+want) != 1 || strings.Count(check, "notice: "+want) != 1 {
		t.Errorf("%s\n%s", start, check)
	}
}

// Circuits named for their bearer are one line, however many there are.
func TestManyHiddenNamesAreOneLine(t *testing.T) {
	var inv strings.Builder
	inv.WriteString("devices:\n")
	for i := range 14 {
		fmt.Fprintf(&inv, "  - {name: E1 bearer %d to Leeds, platform: arista_eos, addresses: [127.0.0.%d], key_ref: k}\n", i, i+1)
	}
	_, start, _ := warnedNoPolicy(t, inv.String())
	got := linesWith(start, hiddenInventory)
	if len(got) != 1 || !strings.Contains(got[0], "part of 14 names") || !strings.Contains(got[0], "(line 11) and 4 more. ") ||
		strings.Contains(got[0], "(line 12)") || len(got[0]) > 1500 {
		t.Errorf("%d lines:\n%s", len(got), strings.Join(got, "\n"))
	}
}

// One new name is not lost among the many that were there: a reload names it alone.
func TestAReloadNamesTheNewHiddenNameAmongMany(t *testing.T) {
	var inv strings.Builder
	inv.WriteString("devices:\n  - {name: leaf1, platform: arista_eos, addresses: [10.0.0.1], key_ref: lab_key}\n")
	for i := range 300 {
		fmt.Fprintf(&inv, "  - {name: E1 bearer %d to Leeds, platform: arista_eos, addresses: [10.1.%d.%d], key_ref: lab_key}\n", i, i/250, i%250+1)
	}
	rig := newReloadRig(t, minimalPolicy)
	rig.writeInventory(t, inv.String())
	rig.pollTwice()
	if got := linesWith(rig.out.String(), hiddenInventory); len(got) != 1 || !strings.Contains(got[0], "part of 300 new names is") {
		t.Fatalf("%q", got)
	}
	before := len(rig.out.String())
	rig.writeInventory(t, inv.String()+"  - {name: newcore psk Hunter2, platform: arista_eos, addresses: [10.2.0.1], key_ref: lab_key}\n")
	rig.pollTwice()
	got := linesWith(rig.out.String()[before:], hiddenInventory)
	if len(got) != 1 || !strings.Contains(got[0], ": part of 1 new name"+hiddenInventory+`device "newcore psk «redacted»" (line 303). `) ||
		strings.Contains(got[0], "bearer") {
		t.Errorf("%q", got)
	}
}

// A reload says nothing of names that were there before, or that only went away.
func TestAReloadNamesWhatTheFilterHidesOnlyWhenANameComes(t *testing.T) {
	const one = "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [10.0.0.1], key_ref: lab_key}\n" +
		"  - {name: PSK modem rack 1, platform: arista_eos, addresses: [10.0.0.2], key_ref: lab_key}\n"
	rig := newReloadRig(t, minimalPolicy)
	step := func(what string, inventory, policy bool, edit func()) {
		t.Helper()
		before := len(rig.out.String())
		edit()
		rig.pollTwice()
		said := rig.out.String()[before:]
		if !strings.Contains(said, "reloaded (") {
			t.Fatalf("%s: not loaded\n%s", what, said)
		}
		if got := len(linesWith(said, hiddenInventory)); got != map[bool]int{true: 1}[inventory] {
			t.Errorf("%s: %d lines of the inventory\n%s", what, got, said)
		}
		if got := len(linesWith(said, hiddenPolicy)); got != map[bool]int{true: 1}[policy] {
			t.Errorf("%s: %d lines of the policy\n%s", what, got, said)
		}
	}
	step("a name comes", true, false, func() { rig.writeInventory(t, one) })
	step("another device moves", false, false, func() { rig.writeInventory(t, strings.Replace(one, "10.0.0.1", "10.0.0.9", 1)) })
	two := one + "  - {name: PSK modem rack 2, platform: arista_eos, addresses: [10.0.0.3], key_ref: lab_key}\n"
	step("a second, which reads the same", true, false, func() { rig.writeInventory(t, two) })
	step("the first goes, and the second is still there", false, false, func() {
		rig.cfg.MaxRemovedPercent, rig.r.cfg.MaxRemovedPercent = 100, 100
		rig.writeInventory(t, strings.Replace(two, "  - {name: PSK modem rack 1, platform: arista_eos, addresses: [10.0.0.2], key_ref: lab_key}\n", "", 1))
	})
	step("a policy edit with no such name", false, false, func() { rig.write(t, strings.Replace(minimalPolicy, "60s", "61s", 1)) })
	named := strings.NewReplacer("name: r,", `name: "bearer circuits",`, "roles: [r]", `roles: ["bearer circuits"]`).Replace(minimalPolicy)
	step("a role comes", false, true, func() { rig.write(t, named) })
	step("the role goes", false, false, func() { rig.write(t, minimalPolicy) })
	if strings.Contains(rig.out.String(), "bearer circuits") {
		t.Errorf("the role is printed whole:\n%s", rig.out.String())
	}
}

// editedWhileJudging fails its first read, as a store that is not up yet does, and edits the policy meanwhile.
type editedWhileJudging struct{ edit func() }

func (e *editedWhileJudging) Judged(context.Context) (etcdstore.JudgedRecord, bool, error) {
	if e.edit != nil {
		e.edit()
		e.edit = nil
		return etcdstore.JudgedRecord{}, false, errors.New("not up yet")
	}
	return etcdstore.JudgedRecord{}, false, nil
}

// A policy edited while port49-broker waits to start is the one it starts on, so its names are said then.
func TestAPolicyPutInForceByTheStartGuardNamesWhatTheFilterHides(t *testing.T) {
	rig := newReloadRig(t, minimalPolicy)
	cfg := rig.cfg
	cfg.Inventory = rig.b.Policy.Load().Inventory()
	policy := *cfg.Policy
	policy.WatchInterval = time.Millisecond
	cfg.Policy, cfg.Stores.Session.Etcd = &policy, &config.EtcdConfig{CallTimeout: time.Second}
	named := strings.NewReplacer("name: r,", `name: "bearer circuits",`, "roles: [r]", `roles: ["bearer circuits"]`).Replace(minimalPolicy)
	rig.with(func() {
		if err := passGuardAtStart(context.Background(), cfg, &editedWhileJudging{func() { rig.write(t, named) }}, rig.b.Policy,
			"inventory_file "+cfg.InventoryFile, rig.m); err != nil {
			t.Fatal(err)
		}
	})
	if got := linesWith(rig.out.String(), hiddenPolicy); len(got) != 1 || !strings.Contains(got[0], `role "bearer «redacted»" (line 3)`) {
		t.Errorf("%s", rig.out.String())
	}
}

// An inventory fetched from port49-inventory is no file here, so a name has no line and the device's address says which
// one it is.
func TestHiddenNamesOfAFetchedInventoryAreFoundByAddress(t *testing.T) {
	addr := netip.MustParseAddr
	cfg := config.Config{InventoryService: &config.InventoryServiceConfig{}, Inventory: admission.Inventory{Devices: []admission.Device{
		{Name: "leaf1", Platform: "arista_eos", Addresses: []netip.Addr{addr("10.0.0.1")}},
		{Name: "PSK modem rack 1", Platform: "arista_eos", Addresses: []netip.Addr{addr("10.0.0.2"), addr("10.0.0.3")}},
		{Name: "leaf4", Platform: "acme password Hunter2", Addresses: []netip.Addr{addr("10.0.0.4")}},
		{Name: "PSK modem rack 2", Platform: "acme password Hunter2"},
	}}}
	got := startHiddenNames(cfg, nil)
	want := "the inventory from port49-inventory: part of 3 names" + hiddenInventory +
		`device "PSK «redacted» «redacted» «redacted»" (address 10.0.0.2), platform "acme password «redacted»" ` +
		`(device address 10.0.0.4), device "PSK «redacted» «redacted» «redacted»". `
	if len(got) != 1 || !strings.HasPrefix(got[0], want) {
		t.Errorf("%q, want\n%s", got, want)
	}
}
