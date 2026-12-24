package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/platform"
)

const unusedPolicy = `scopes: [{name: all_devices, match: {}}]
roles: [{name: ro, privilege: readonly, permit: ["show **"]}]
subjects: [{name: a, identity: ["user:a@example.com"], username: a, token_ttl: 60s}]
grants: [{subject: a, scope: all_devices, roles: [ro]}]
`

func deviceOn(platformName string, i int) admission.Device {
	return admission.Device{Name: fmt.Sprintf("d%d", i), Platform: platformName,
		Addresses: []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})}}
}

// Each condition of the rule alone (spec §12, "An adapter edit fails the gate"): a move between two shipped sets asks
// for no acknowledgement of a platform no device has, and everything else is asked as before.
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
		{"only Junos", []string{junos}, "1.3.0", "1.4.0", "", "", nil},
		{"one Arista", []string{junos, eos}, "1.3.0", "1.4.0", "", "", []string{eos}},
		{"only Arista, from the first set", []string{eos}, "1.0.0", "1.3.0", "", "", nil},
		{"a name port49 doesn't know", []string{junos, "arista-eos"}, "1.3.0", "1.4.0", "", "", nil},
		{"a device with no platform", []string{junos, none}, "1.3.0", "1.4.0", "", "", nil},
		{"no devices", nil, "1.3.0", "1.4.0", "", "", []string{eos, "cisco_iosxe"}},
		{"back to the older set", []string{junos}, "1.4.0", "1.3.0", "", "", []string{eos, "cisco_iosxe"}},
		{"a block on both sides, on another key", []string{junos}, "1.3.0", "1.4.0", eosBlock("{shows_server_msg: false}"),
			eosBlock("{shows_server_msg: false}"), []string{eos}},
		{"a block added in the move", []string{junos}, "1.3.0", "1.4.0", "", eosBlock("{fallback: {operator: x}}"), []string{eos}},
		{"a block removed in the move", []string{junos}, "1.3.0", "1.4.0", eosBlock("{fallback: {operator: x}}"), "", []string{eos}},
		{"a platform of your own", []string{junos}, "1.3.0", "1.4.0", "platforms: {my_eos: {based_on: arista_eos}}\n",
			"platforms: {my_eos: {based_on: arista_eos}}\n", []string{"my_eos"}},
		{"no move, a new block", []string{junos}, "1.4.0", "1.4.0", "", eosBlock("{shows_server_msg: false}"), []string{eos}},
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
	first, _ := platform.Set("1.0.0")
	g1, _ := platform.Generic("1.0.0")
	g2, _ := platform.Generic("1.0.0")
	g2.StripCR = !g2.StripCR
	e := env()
	e.Sets = map[string]map[string]platform.Dialect{"1.0.0": first, "1.1.0": first}
	e.Generics = map[string]platform.Dialect{"1.0.0": g1, "1.1.0": g2}
	load := func(set string) *Policy {
		p, err := parseSet([]byte("platform_set: "+set+"\n"+unusedPolicy), e)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	d := Compare(load("1.0.0"), load("1.1.0"), noon)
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
	before := load("1.3.0", "")
	var entries strings.Builder
	entries.WriteString("acknowledge:\n")
	for _, a := range Compare(before, load("1.4.0", ""), noon).Adapters {
		fmt.Fprintf(&entries, "  - {platform: %s, field: %s, sha256: %s, reason: read it}\n", a.Platform, a.Field, a.Sha256)
	}
	d := Compare(before, load("1.4.0", entries.String()), noon)
	if len(d.StaleAcknowledgments) != 0 || len(d.Adapters) != 2 || d.Adapters[0].AcknowledgedBy != "read it" {
		t.Fatalf("stale %+v, adapters %+v", d.StaleAcknowledgments, d.Adapters)
	}
}
