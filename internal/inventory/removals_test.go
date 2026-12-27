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
platform_set: 1.0.0
scopes: [{name: dc1, match: {site: dc1}, on_missing: exclude}]
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, identity: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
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
	return removals(&Published{Inv: prevInv, Doc: bundle.Document{Sources: sources}}, prevPol, next, p, time.Now())
}

func core(d admission.Device) admission.Device {
	d.Attributes["tier"] = "core"
	return d
}

func howOf(rs []HeldRemoval) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Device+"="+r.How+"@"+r.Source)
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
	if r := byDevice["refused"]; !strings.HasPrefix(r.Now, "sha256:") || r.Now == r.Was || r.why == "" {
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
	if removals(nil, nil, nil, nil, time.Now()) != nil {
		t.Fatal("no list in force, some removals")
	}
	_ = fmt.Sprint
	_ = slices.Sort[[]int]
}
