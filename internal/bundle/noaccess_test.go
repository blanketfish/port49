package bundle

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

const siteGrants = `
platform_set: 1.4.0
scopes:
  - {name: dc1, match: {site: dc1}, on_missing: exclude}
  - {name: dc2, match: {site: dc2}, on_missing: exclude}
  - {name: lab, match: {site: lab}, on_missing: exclude}
roles: [{name: r, privilege: readonly, permit: [show **]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: dc1, roles: [r]}, {subject: s, scope: dc2, roles: [r]}]
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]
`

func siteBundle(t *testing.T, raw string, devs ...admission.Device) *policy.Policy {
	t.Helper()
	p, err := Parse([]byte(raw), admission.Inventory{Devices: devs}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func site(name, addr, s string) admission.Device {
	return dev(name, addr, map[string]string{"site": s})
}

func TestADeviceThatLeavesItsLastGrantScopeHasNoAccess(t *testing.T) {
	old := siteBundle(t, siteGrants, site("mx1", "10.0.0.1", "dc1"), site("mx2", "10.0.0.2", "dc1"),
		site("mx3", "10.0.0.3", "lab"))
	new := siteBundle(t, siteGrants, site("mx1", "10.0.0.1", "lab"), site("mx2", "10.0.0.2", "dc2"),
		site("mx3", "10.0.0.3", "dc9"))
	// mx1 lost its only grant; mx2 moved between two grant scopes; mx3 never had one.
	if got := NoAccess(old, new, time.Now()); !slices.Equal(got, []string{"mx1"}) {
		t.Fatalf("%v", got)
	}
	if rep := Diff(old, new, time.Now()); !slices.Equal(rep.NoAccess, []string{"mx1"}) {
		t.Fatalf("the report: %v", rep.NoAccess)
	}
}

func TestAPolicyEditAloneTakesNoAccess(t *testing.T) {
	// The edit drops the dc1 grant, and mx1 moves out of dc1 in the same change: read under the new policy it had no
	// grant before, so it does not count. mx2 stays in dc1 and is not read.
	noDC1 := strings.Replace(siteGrants, "{subject: s, scope: dc1, roles: [r]}, ", "", 1)
	old := siteBundle(t, siteGrants, site("mx1", "10.0.0.1", "dc1"), site("mx2", "10.0.0.2", "dc1"))
	new := siteBundle(t, noDC1, site("mx1", "10.0.0.1", "lab"), site("mx2", "10.0.0.2", "dc1"))
	if got := NoAccess(old, new, time.Now()); len(got) != 0 {
		t.Fatalf("a policy edit counted: %v", got)
	}
	if rep := Diff(old, new, time.Now()); len(rep.NoAccess) != 0 {
		t.Fatalf("the report: %v", rep.NoAccess)
	}
}

func TestRemovedAndAddedDevicesAreNotNoAccess(t *testing.T) {
	old := siteBundle(t, siteGrants, site("mx1", "10.0.0.1", "dc1"))
	new := siteBundle(t, siteGrants, site("mx9", "10.0.0.9", "lab"))
	if got := NoAccess(old, new, time.Now()); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestAGrantThatExpiredIsNoAccessOnEitherSide(t *testing.T) {
	raw := strings.Replace(siteGrants, "{subject: s, scope: dc1, roles: [r]}",
		`{subject: s, scope: dc1, roles: [r], expires: "2026-01-01T00:00:00Z"}`, 1)
	old := siteBundle(t, raw, site("mx1", "10.0.0.1", "dc1"))
	new := siteBundle(t, raw, site("mx1", "10.0.0.1", "lab"))
	if got := NoAccess(old, new, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)); len(got) != 0 {
		t.Fatalf("an expired grant counted as access before: %v", got)
	}
	if got := NoAccess(old, new, time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)); len(got) != 1 {
		t.Fatalf("a live grant: %v", got)
	}
}

// A scope may pin devices by name. The name is the same in both records, but two devices with one platform and one set of
// attributes are still told apart by it.
func TestAScopeThatMatchesOnNameIsNotMemoisedAcrossNames(t *testing.T) {
	raw := strings.Replace(siteGrants, "  - {name: dc1, match: {site: dc1}, on_missing: exclude}\n",
		"  - {name: dc1, match: {name: mx1, site: dc1}, on_missing: exclude}\n", 1)
	old := siteBundle(t, raw, site("mx1", "10.0.0.1", "dc1"), site("mx2", "10.0.0.2", "dc1"))
	new := siteBundle(t, raw, site("mx1", "10.0.0.1", "lab"), site("mx2", "10.0.0.2", "lab"))
	// Only mx1 was selected by a grant (mx2 is in no scope with a grant: dc2 is another site).
	if got := NoAccess(old, new, time.Now()); !slices.Equal(got, []string{"mx1"}) {
		t.Fatalf("%v", got)
	}
}

func TestTheNoAccessLineNamesTenAndCountsTheRest(t *testing.T) {
	if got := NoAccessLine([]string{"mx1"}); got != "! nobody can log in to mx1 any more: no scope with a grant "+
		"selects it now. Check its platform and attributes in the source, or change the scope" {
		t.Fatalf("one: %s", got)
	}
	var many []string
	for i := 1; i <= 12; i++ {
		many = append(many, fmt.Sprintf("mx%02d", i))
	}
	got := NoAccessLine(many)
	if !strings.HasPrefix(got, "! nobody can log in to 12 devices any more") || !strings.Contains(got, "mx10 and 2 more)") ||
		strings.Contains(got, "mx11") {
		t.Fatalf("many: %s", got)
	}
}

// moveSites is n devices at 10.0.3.x, the first moved of them in site to; refusedBefore of the first are at an address no
// key group covers in both inventories, so port49d never served them.
func moveSites(t *testing.T, n, moved, refused int, to string) (old, new *policy.Policy) {
	t.Helper()
	var before, after []admission.Device
	for i := range n {
		addr := fmt.Sprintf("10.0.3.%d", i+1)
		if i < refused {
			addr = fmt.Sprintf("192.0.2.%d", i+1)
		}
		s := "dc1"
		if i < moved {
			s = to
		}
		before = append(before, site(fmt.Sprintf("mx%02d", i), addr, "dc1"))
		after = append(after, site(fmt.Sprintf("mx%02d", i), addr, s))
	}
	return siteBundle(t, siteGrants, before...), siteBundle(t, siteGrants, after...)
}

// A device the bundle in force refused was out of service already: nobody could log in to it before, so moving it out of
// its scope takes nothing. It counts neither in the line nor in the bound.
func TestADeviceAlreadyRefusedHasNoAccessToLose(t *testing.T) {
	old, new := moveSites(t, 10, 3, 3, "lab")
	if refused := NewlyRefused(old, new); len(refused) != 0 {
		t.Fatalf("the fixture is wrong, the devices are refused in both: %v", refused)
	}
	if got := NoAccess(old, new, time.Now()); len(got) != 0 {
		t.Fatalf("NoAccess: %v", got)
	}
	if rep := Diff(old, new, time.Now()); len(rep.NoAccess) != 0 {
		t.Fatalf("the report: %v", rep.NoAccess)
	}
	if err := Check(old, new, 10, time.Now()); err != nil {
		t.Fatalf("the bound: %v", err)
	}
}

// siteGroupGrants admits by attribute, so that a device with no address stays admitted, as port49d reads one: the address
// is what keeps it out of service, not the key group.
var siteGroupGrants = strings.Replace(siteGrants, "key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]",
	"key_groups: [{match: {attributes: {site: dc1}}, key_ref: prod_key}, {match: {attributes: {site: lab}}, key_ref: prod_key}]", 1)

// The same for a device with no address in either inventory.
func TestADeviceAlreadyWithoutAnAddressHasNoAccessToLose(t *testing.T) {
	var before, after []admission.Device
	for i := range 10 {
		addr, s := fmt.Sprintf("10.0.3.%d", i+1), "dc1"
		if i < 3 {
			addr, s = "", "lab"
		}
		before = append(before, site(fmt.Sprintf("mx%02d", i), addr, "dc1"))
		after = append(after, site(fmt.Sprintf("mx%02d", i), addr, s))
	}
	old, new := siteBundle(t, siteGroupGrants, before...), siteBundle(t, siteGroupGrants, after...)
	if r, _ := old.Admitted("mx00"); r.Refused != "" {
		t.Fatalf("the fixture is wrong, mx00 is refused, not only without an address: %s", r.Refused)
	}
	if got := Unaddressed(old, new); len(got) != 0 {
		t.Fatalf("the fixture is wrong, the devices have no address in both: %v", got)
	}
	if got := NoAccess(old, new, time.Now()); len(got) != 0 {
		t.Fatalf("NoAccess: %v", got)
	}
	if rep := Diff(old, new, time.Now()); len(rep.NoAccess) != 0 {
		t.Fatalf("the report: %v", rep.NoAccess)
	}
	if err := Check(old, new, 10, time.Now()); err != nil {
		t.Fatalf("the bound: %v", err)
	}
}

// A baseline kept in a file records which devices were refused and which had no address, so a start reads them as a swap does.
func TestAStartDoesNotCountADeviceThatWasAlreadyOutOfService(t *testing.T) {
	old, new := moveSites(t, 10, 3, 3, "lab")
	raw, err := json.Marshal(BaselineOf(old, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	var kept Baseline
	if err := json.Unmarshal(raw, &kept); err != nil {
		t.Fatal(err)
	}
	if rep := DiffFrom(kept, new, time.Now()); len(rep.NoAccess) != 0 {
		t.Fatalf("%v", rep.NoAccess)
	}
}

// A device that was out of service gets what it lacked in the same change, and moves out of its scope: nobody could log in
// to it before, so nothing is lost. The new inventory is no reason to say so.
func TestADeviceThatWasOutOfServiceAndComesBackWithoutAGrantLosesNothing(t *testing.T) {
	for name, c := range map[string]struct{ raw, was string }{"refused": {siteGrants, "192.0.2.1"},
		"no address": {siteGroupGrants, ""}} {
		old := siteBundle(t, c.raw, site("mx00", c.was, "dc1"), site("mx01", "10.0.3.2", "dc1"))
		new := siteBundle(t, c.raw, site("mx00", "10.0.3.1", "lab"), site("mx01", "10.0.3.2", "dc1"))
		if got := NoAccess(old, new, time.Now()); len(got) != 0 {
			t.Errorf("%s, NoAccess: %v", name, got)
		}
		if rep := Diff(old, new, time.Now()); len(rep.NoAccess) != 0 {
			t.Errorf("%s, the report: %v", name, rep.NoAccess)
		}
	}
}

// A scope that matches on two attributes reads both of them: a record that differs in either is another record. Without
// one in the memo's key, a device that never had a grant is named for the answer of one that did.
func TestEveryAttributeAGrantScopeReadsIsInTheMemoKey(t *testing.T) {
	raw := strings.Replace(siteGrants, "{name: dc1, match: {site: dc1}, on_missing: exclude}",
		"{name: dc1, match: {site: dc1, role: edge}, on_missing: exclude}", 1)
	rec := func(name, addr, site, role, serial string) admission.Device {
		return dev(name, addr, map[string]string{"site": site, "role": role, "serial": serial})
	}
	old := siteBundle(t, raw, rec("mx1", "10.0.0.1", "dc1", "edge", "a"), rec("mx2", "10.0.0.2", "dc1", "core", "b"),
		rec("mx3", "10.0.0.3", "dc1", "edge", "c"))
	new := siteBundle(t, raw, rec("mx1", "10.0.0.1", "lab", "edge", "a"), rec("mx2", "10.0.0.2", "lab", "core", "b"),
		rec("mx3", "10.0.0.3", "dc1", "edge", "d"))
	// mx1 lost its grant. mx2 never had one (its role is core). mx3 only has another serial number, which nothing reads.
	if got := NoAccess(old, new, time.Now()); !slices.Equal(got, []string{"mx1"}) {
		t.Fatalf("%v", got)
	}
}

// A scope that only attaches a role selects every device and gives nobody access: it must not hide a device that lost its
// last grant. AccessScopes counts it, GrantScopes does not.
func TestAScopeThatOnlyAttachesRolesIsNoGrant(t *testing.T) {
	raw := strings.Replace(siteGrants, "roles: [", "  - {name: everyone, match: {}, attached_roles: {humans: [r]}}\nroles: [", 1)
	old := siteBundle(t, raw, site("mx1", "10.0.0.1", "dc1"), site("mx2", "10.0.0.2", "dc1"))
	new := siteBundle(t, raw, site("mx1", "10.0.0.1", "lab"), site("mx2", "10.0.0.2", "dc1"))
	if !old.AccessScopes(time.Now())["everyone"] {
		t.Fatal("the fixture is wrong: AccessScopes does not count the attach-only scope, so this proves nothing")
	}
	if got := NoAccess(old, new, time.Now()); !slices.Equal(got, []string{"mx1"}) {
		t.Fatalf("NoAccess: %v", got)
	}
	if rep := Diff(old, new, time.Now()); !slices.Equal(rep.NoAccess, []string{"mx1"}) {
		t.Fatalf("the report: %v", rep.NoAccess)
	}
}

// Two different devices never share a memo key, whatever their values hold: a value that looks like another attribute
// is still one value.
func TestTwoDifferentRecordsNeverShareAMemoKey(t *testing.T) {
	raw := strings.Replace(siteGrants, "{name: dc1, match: {site: dc1}, on_missing: exclude}",
		"{name: dc1, match: {site: dc1, role: edge}, on_missing: exclude}", 1)
	// mx1 is in site dc1 with role edge. mx2 has no site, and a role whose value holds ", site: dc1".
	old := siteBundle(t, raw, dev("mx1", "10.0.0.1", map[string]string{"site": "dc1", "role": "edge"}),
		dev("mx2", "10.0.0.2", map[string]string{"role": "edge, site: dc1"}))
	new := siteBundle(t, raw, dev("mx1", "10.0.0.1", map[string]string{"site": "lab"}),
		dev("mx2", "10.0.0.2", map[string]string{"site": "lab"}))
	for range 20 { // map order decides which record is read first
		if got := NoAccess(old, new, time.Now()); !slices.Equal(got, []string{"mx1"}) {
			t.Fatalf("%v", got)
		}
	}
	if a, b := memoKey(admission.Device{Platform: "p", Attributes: map[string]string{"role": "edge, site: dc1"}}, false,
		[]string{"role", "site"}), memoKey(admission.Device{Platform: "p",
		Attributes: map[string]string{"site": "dc1", "role": "edge"}}, false, []string{"role", "site"}); a == b {
		t.Fatalf("one key for two records: %q", a)
	}
}

// A scope that matches on the platform reads it: the same attributes on another platform are another record. This is the
// case of a platform changed in the source (juniper_junos to junos_trial).
func TestAGrantScopeThatMatchesOnThePlatformReadsThePlatform(t *testing.T) {
	raw := strings.Replace(siteGrants, "{name: dc1, match: {site: dc1}, on_missing: exclude}",
		"{name: dc1, match: {platform: arista_eos}}", 1)
	raw = strings.Replace(raw, "{subject: s, scope: dc2, roles: [r]}", "{subject: s, scope: dc1, roles: [r]}, {subject: s, scope: dc2, roles: [r]}", 1)
	raw = strings.Replace(raw, "{subject: s, scope: dc1, roles: [r]}, {subject: s, scope: dc1", "{subject: s, scope: dc1", 1)
	on := func(name, addr, platform, serial string) admission.Device {
		d := dev(name, addr, map[string]string{"serial": serial})
		d.Platform = platform
		return d
	}
	// mx1 changes platform and loses its grant. mx2 was never on arista_eos and only changes an attribute.
	old := siteBundle(t, raw, on("mx1", "10.0.0.1", "arista_eos", "a"), on("mx2", "10.0.0.2", "cisco_nxos", "b"))
	new := siteBundle(t, raw, on("mx1", "10.0.0.1", "cisco_nxos", "a"), on("mx2", "10.0.0.2", "cisco_nxos", "c"))
	if got := NoAccess(old, new, time.Now()); !slices.Equal(got, []string{"mx1"}) {
		t.Fatalf("%v", got)
	}
}

// Only the length prefix keeps these two records apart: without it both read "=a=b=c".
func TestTheMemoKeyKeepsApartRecordsThatOnlyALengthPrefixDistinguishes(t *testing.T) {
	raw := strings.Replace(siteGrants, "{name: dc1, match: {site: dc1}, on_missing: exclude}",
		"{name: dc1, match: {role: \"a=b\", site: c}, on_missing: exclude}", 1)
	old := siteBundle(t, raw, dev("mx1", "10.0.0.1", map[string]string{"role": "a=b", "site": "c"}),
		dev("mx2", "10.0.0.2", map[string]string{"role": "a", "site": "b=c"}))
	new := siteBundle(t, raw, dev("mx1", "10.0.0.1", map[string]string{"role": "x", "site": "x"}),
		dev("mx2", "10.0.0.2", map[string]string{"role": "y", "site": "y"}))
	for range 20 {
		if got := NoAccess(old, new, time.Now()); !slices.Equal(got, []string{"mx1"}) {
			t.Fatalf("%v", got)
		}
	}
}

// A device that is newly refused, or left with no address, and also leaves its last grant scope is counted under that
// reason by the bound; the report's `!` line does not name it a second time.
func TestANewlyRefusedDeviceIsNotNamedAsLosingItsGrantToo(t *testing.T) {
	old := siteBundle(t, siteGrants, site("mx00", "10.0.3.1", "dc1"), site("mx01", "10.0.3.2", "dc1"))
	new := siteBundle(t, siteGrants, site("mx00", "192.0.2.1", "lab"), site("mx01", "10.0.3.2", "lab"))
	if got := NewlyRefused(old, new); len(got) != 1 {
		t.Fatalf("the fixture is wrong, mx00 is newly refused: %v", got)
	}
	if rep := Diff(old, new, time.Now()); !slices.Equal(rep.NoAccess, []string{"mx01"}) {
		t.Fatalf("the report names a refused device twice: %v", rep.NoAccess)
	}
	// The same for a device left with no address (admitted by attribute, so the address is what takes it out of service).
	old = siteBundle(t, siteGroupGrants, site("mx00", "10.0.3.1", "dc1"), site("mx01", "10.0.3.2", "dc1"))
	new = siteBundle(t, siteGroupGrants, site("mx00", "", "lab"), site("mx01", "10.0.3.2", "lab"))
	if got := Unaddressed(old, new); len(got) != 1 {
		t.Fatalf("the fixture is wrong, mx00 is left with no address: %v", got)
	}
	if rep := Diff(old, new, time.Now()); !slices.Equal(rep.NoAccess, []string{"mx01"}) {
		t.Fatalf("the report names a bare device twice: %v", rep.NoAccess)
	}
}
