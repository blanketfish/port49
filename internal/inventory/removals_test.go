package inventory

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

const removalsPolicy = `
platform_set: 1.4.0
scopes: [{name: dc1, match: {site: dc1}, on_missing: exclude}]
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: dc1, roles: [r]}]
key_groups:
  - {match: {cidr: 10.0.0.0/8}, key_ref: lab_key}
  - {match: {attributes: {tier: core}}, key_ref: lab_key}
`

func rdev(name, addr, site string) admission.Device {
	d := admission.Device{Name: name, Platform: "arista_eos", Transport: admission.TransportTCP,
		Attributes: map[string]string{"site": site}}
	if addr != "" {
		d.Addresses = []netip.Addr{netip.MustParseAddr(addr)}
	}
	return d
}

// removalsOf judges next against prev, where prev's devices are in the sources as listed, and next's names are present.
func removalsOf(t *testing.T, sources map[string][]string, prevDevs, nextDevs []admission.Device, present ...string) []HeldRemoval {
	t.Helper()
	prevInv, nextInv := admission.Inventory{Devices: prevDevs}, admission.Inventory{Devices: nextDevs}
	prevPol, err := bundle.Parse([]byte(removalsPolicy), prevInv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := bundle.Parse([]byte(removalsPolicy), nextInv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	p := map[string]bool{}
	for _, n := range present {
		p[n] = true
	}
	return entries(entryInput{prev: &Published{Inv: prevInv, Doc: bundle.Document{Sources: sources}}, prevPol: prevPol, next: next, present: p, at: time.Now()})
}

func core(d admission.Device) admission.Device {
	d.Attributes["tier"] = "core"
	return d
}

func howOf(rs []HeldRemoval) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Device+"="+strings.Join(r.Reasons, "+")+"@"+r.Source)
	}
	return strings.Join(out, " ")
}

// Each way of leaving service, a device that is two ways at once, and the cases that are none.
func TestRemovalsListEveryDeviceTheSyncTakesOutOfService(t *testing.T) {
	prev := []admission.Device{rdev("gone", "10.0.0.1", "dc1"), rdev("refused", "10.0.0.2", "dc1"), core(rdev("bare", "10.0.0.3", "dc1")),
		rdev("nologin", "10.0.0.4", "dc1"), rdev("two", "10.0.0.5", "dc1"), rdev("moved", "10.0.0.6", "dc1"),
		rdev("old-name", "10.0.0.7", "dc1"), rdev("already", "192.0.2.9", "dc1"), rdev("stays", "10.0.0.8", "dc1"),
		rdev("of-b", "10.0.0.9", "dc1"), rdev("both", "10.0.0.10", "dc1")}
	next := []admission.Device{rdev("refused", "192.0.2.2", "dc1"), core(rdev("bare", "", "dc1")), rdev("nologin", "10.0.0.4", "lab"),
		rdev("two", "192.0.2.5", "lab"), rdev("moved", "10.0.0.6", "dc1"), rdev("new-name", "10.0.0.7", "dc1"),
		rdev("already", "192.0.2.9", "dc1"), rdev("stays", "10.0.0.8", "dc1"), rdev("both", "", "dc1")}
	sources := map[string][]string{"a": {"already", "bare", "both", "gone", "nologin", "old-name", "refused", "stays", "two"},
		"b": {"moved", "of-b"}, "old_src": {"of-b"}}
	got := removalsOf(t, sources, prev, next, "refused", "bare", "nologin", "two", "moved", "new-name", "already", "stays", "both")
	want := "bare=no_address@a both=refused@a gone=removed@a nologin=no_login@a of-b=removed@b of-b=removed@old_src old-name=removed@a refused=refused@a two=refused@a"
	if howOf(got) != want {
		t.Fatalf("\n got %s\nwant %s", howOf(got), want)
	}
	byDevice := map[string]HeldRemoval{}
	for _, r := range got {
		byDevice[r.Device] = r
	}
	if r := byDevice["gone"]; r.Now != "" || !strings.HasPrefix(r.Was, "sha256:") || r.Addresses != "10.0.0.1" || r.Platform != "arista_eos" {
		t.Errorf("a removed device: %+v", r)
	}
	if r := byDevice["refused"]; !strings.HasPrefix(r.Now, "sha256:") || r.Now == r.Was || r.WhyOf(bundle.Refused) == "" {
		t.Errorf("a refused device: %+v", r)
	}
	if r := byDevice["bare"]; r.Addresses != "10.0.0.3" || r.Now == "" {
		t.Errorf("a device with no address left: %+v", r)
	}
}

func TestRemovalsOfNothingAreNone(t *testing.T) {
	devs := []admission.Device{rdev("a", "10.0.0.1", "dc1"), rdev("b", "10.0.0.2", "dc1")}
	if got := removalsOf(t, map[string][]string{"s": {"a", "b"}}, devs, devs, "a", "b"); len(got) != 0 {
		t.Fatalf("%s", howOf(got))
	}
	if entries(entryInput{}) != nil {
		t.Fatal("no list in force, some removals")
	}
	_ = fmt.Sprint
	_ = slices.Sort[[]int]
}

// checkSafety lets an approved removal through only when the device, the source and the reason all are the approved ones.
func TestCheckSafetyKnowsAnApprovedRemovalByDeviceSourceAndReason(t *testing.T) {
	var prevDevs, nextDevs []admission.Device
	var names []string
	for i := 1; i <= 10; i++ {
		d := rdev(fmt.Sprintf("leaf-%02d", i), fmt.Sprintf("10.0.0.%d", i), "dc1")
		prevDevs = append(prevDevs, d)
		names = append(names, d.Name)
		if i > 5 {
			nextDevs = append(nextDevs, d)
		}
	}
	sources := map[string][]string{"a": names}
	prevInv, nextInv := admission.Inventory{Devices: prevDevs}, admission.Inventory{Devices: nextDevs}
	prevPol, err := bundle.Parse([]byte(removalsPolicy), prevInv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := bundle.Parse([]byte(removalsPolicy), nextInv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	present := map[string]bool{}
	for _, d := range nextDevs {
		present[d.Name] = true
	}
	prev := &Published{Inv: prevInv, Doc: bundle.Document{Sources: sources}}
	all := entries(entryInput{prev: prev, prevPol: prevPol, next: next, present: present, at: time.Now()})
	if len(all) != 5 {
		t.Fatalf("%d removals", len(all))
	}
	check := func(approved []HeldRemoval) error {
		return checkSafety(prev, prevPol, next, present, 5, "policy.yaml", time.Now(), approved)
	}
	if err := check(all); err != nil {
		t.Fatalf("all five approved: %v", err)
	}
	if check(nil) == nil {
		t.Fatal("5 of 10 with no approval must be refused, and so must the one of them that has no approval at 5%")
	}
	// One entry with the wrong device, source or reason is no approval of the device that it should have been.
	for name, bad := range map[string]func(HeldRemoval) HeldRemoval{
		"device": func(r HeldRemoval) HeldRemoval { r.Device = "leaf-99"; return r },
		"source": func(r HeldRemoval) HeldRemoval { r.Source = "b"; return r },
		"reason": func(r HeldRemoval) HeldRemoval { r.Reasons = []string{bundle.NoLogin}; return r },
	} {
		wrong := slices.Clone(all)
		wrong[0] = bad(wrong[0])
		if check(wrong) == nil {
			t.Errorf("an approval with the wrong %s let the removal through", name)
		}
	}
	// What the entry carries besides them is not compared.
	same := slices.Clone(all)
	same[0].Change, same[0].Note, same[0].Now = "address a → b", NoteUnseen, "other"
	if err := check(same); err != nil {
		t.Errorf("a change, a cause and a hash are not part of the comparison: %v", err)
	}
}

// A device that had no address and comes from another source with one: the change says "none" for the old side, not nothing.
func TestAMovedDeviceThatHadNoAddressSaysNoneInItsChange(t *testing.T) {
	prevDevs := []admission.Device{rdev("x", "", "dc1")}
	nextDevs := []admission.Device{rdev("x", "10.0.0.9", "dc1")}
	prevInv, nextInv := admission.Inventory{Devices: prevDevs}, admission.Inventory{Devices: nextDevs}
	prevPol, err := bundle.Parse([]byte(removalsPolicy), prevInv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := bundle.Parse([]byte(removalsPolicy), nextInv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	got := entries(entryInput{prev: &Published{Inv: prevInv, Doc: bundle.Document{Sources: map[string][]string{"a": {"x"}}}}, prevPol: prevPol, next: next,
		present: map[string]bool{"x": true}, owner: map[string]string{"x": "b"}, at: time.Now()})
	if len(got) != 1 || got[0].Change != "address none → 10.0.0.9" || got[0].To != "b" || !got[0].Has(ReasonAddress) {
		t.Fatalf("%+v", got)
	}
}
