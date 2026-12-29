package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
)

const unusedPolicy = `scopes: [{name: all_devices, match: {}}]
roles: [{name: ro, privilege: readonly, permit: ["show **"]}]
subjects: [{name: a, principal: ["user:a@example.com"], username: a, token_ttl: 60s}]
grants: [{subject: a, scope: all_devices, roles: [ro]}]
`

func deviceOn(platformName string, i int) admission.Device {
	return admission.Device{Name: fmt.Sprintf("d%d", i), Platform: platformName,
		Addresses: []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})}}
}

// Each condition of the rule alone (spec §12, "An adapter edit fails the gate"): a move between two sets asks
// for no acknowledgement of a platform no device has, and everything else is asked as before. The move from the older
// set changes juniper_junos, arista_eos and cisco_iosxe, so what is asked follows the devices.
func TestAMovedSetAsksNothingOfAPlatformNobodyHas(t *testing.T) {
	const junos, eos, none = "juniper_junos", "arista_eos", ""
	eosBlock := func(body string) string { return "platforms: {arista_eos: " + body + "}\n" }
	for _, c := range []struct {
		what          string
		platforms     []string // the devices'
		from, to      string
		before, after string   // what each version adds
		asked         []string // platforms asked about
	}{
		{"only Junos", []string{junos}, platformtest.Version, platform.DefaultSet, "", "", []string{junos}},
		{"only NX-OS, the same in both sets", []string{"cisco_nxos"}, platformtest.Version, platform.DefaultSet, "", "", nil},
		{"one Arista", []string{junos, eos}, platformtest.Version, platform.DefaultSet, "", "", []string{eos, junos}},
		{"only Arista, from the older set", []string{eos}, platformtest.Version, platform.DefaultSet, "", "", []string{eos}},
		{"a name port49 doesn't know", []string{junos, "arista-eos"}, platformtest.Version, platform.DefaultSet, "", "", []string{junos}},
		{"a device with no platform", []string{junos, none}, platformtest.Version, platform.DefaultSet, "", "", []string{junos}},
		{"no devices", nil, platformtest.Version, platform.DefaultSet, "", "", []string{eos, "cisco_iosxe", junos}},
		{"back to the older set", []string{junos}, platform.DefaultSet, platformtest.Version, "", "", []string{eos, "cisco_iosxe", junos}},
		{"a block on both sides, on another key", []string{junos}, platformtest.Version, platform.DefaultSet, eosBlock("{shows_server_msg: false}"),
			eosBlock("{shows_server_msg: false}"), []string{eos, junos}},
		{"a block added in the move", []string{junos}, platformtest.Version, platform.DefaultSet, "", eosBlock("{fallback: {operator: x}}"), []string{eos, junos}},
		{"a block removed in the move", []string{junos}, platformtest.Version, platform.DefaultSet, eosBlock("{fallback: {operator: x}}"), "", []string{eos, junos}},
		{"a platform of your own", []string{junos}, platformtest.Version, platform.DefaultSet, "platforms: {my_eos: {based_on: arista_eos}}\n",
			"platforms: {my_eos: {based_on: arista_eos}}\n", []string{junos, "my_eos"}},
		{"no move, a new block", []string{junos}, platform.DefaultSet, platform.DefaultSet, "", eosBlock("{shows_server_msg: false}"), []string{eos}},
	} {
		t.Run(c.what, func(t *testing.T) {
			e := env()
			e.Devices = e.Devices[:0:0]
			for i, name := range c.platforms {
				e.Devices = append(e.Devices, deviceOn(name, i+1))
			}
			load := func(set, extra string) *Policy {
				t.Helper()
				p, err := parseSet([]byte("platform_set: "+set+"\n"+extra+unusedPolicy), e)
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			d := Compare(load(c.from, c.before), load(c.to, c.after), noon)
			asked, want := map[string]bool{}, map[string]bool{}
			gated := 0
			for _, a := range d.Adapters {
				if a.Asked() {
					gated++
					asked[a.Platform] = true
				}
			}
			for _, name := range c.asked {
				want[name] = true
			}
			if fmt.Sprint(asked) != fmt.Sprint(want) || d.UnacknowledgedAdapters() != gated {
				t.Errorf("asked %v, want %v; %d unacknowledged, %d gated", asked, want, d.UnacknowledgedAdapters(), gated)
			}
			if len(d.Adapters) == 0 {
				t.Error("no change is reported")
			}
		})
	}
}

// The generic settings are every unknown platform's, so a change to them is always asked.
func TestAMovedSetAlwaysAsksAboutTheGenericSettings(t *testing.T) {
	first, _ := platform.Set(platform.DefaultSet)
	g1, _ := platform.Generic(platform.DefaultSet)
	g2, _ := platform.Generic(platform.DefaultSet)
	g2.StripCR = !g2.StripCR
	e := env()
	e.Sets = map[string]map[string]platform.Dialect{platform.DefaultSet: first, "9.0.0": first}
	e.Generics = map[string]platform.Dialect{platform.DefaultSet: g1, "9.0.0": g2}
	load := func(set string) *Policy {
		p, err := parseSet([]byte("platform_set: "+set+"\n"+unusedPolicy), e)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	d := Compare(load(platform.DefaultSet), load("9.0.0"), noon)
	if len(d.Adapters) != 1 || d.Adapters[0].Platform != genericPlatform || !d.Adapters[0].Asked() {
		t.Fatalf("%+v", d.Adapters)
	}
}

// An entry written for an unused platform still counts, so nobody is told to delete it.
func TestAnEntryForAnUnusedPlatformIsNotStale(t *testing.T) {
	e := env()
	e.Devices = append(e.Devices[:0:0], deviceOn("juniper_junos", 1))
	load := func(set, extra string) *Policy {
		p, err := parseSet([]byte("platform_set: "+set+"\n"+unusedPolicy+extra), e)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	before := load(platformtest.Version, "")
	var entries strings.Builder
	entries.WriteString("acknowledge:\n")
	for _, a := range Compare(before, load(platform.DefaultSet, ""), noon).Adapters {
		if !a.Gated {
			continue
		}
		fmt.Fprintf(&entries, "  - {platform: %s, field: %s, sha256: %s, reason: read it}\n", a.Platform, a.Field, a.Sha256)
	}
	d := Compare(before, load(platform.DefaultSet, entries.String()), noon)
	unused := 0
	for _, a := range d.Adapters {
		if a.Unused {
			unused++
			if a.AcknowledgedBy != "read it" {
				t.Errorf("the entry for the unused %s.%s does not count: %+v", a.Platform, a.Field, a)
			}
		}
	}
	if len(d.StaleAcknowledgments) != 0 || unused < 2 {
		t.Fatalf("stale %+v, %d unused adapters acknowledged, adapters %+v", d.StaleAcknowledgments, unused, d.Adapters)
	}
}
