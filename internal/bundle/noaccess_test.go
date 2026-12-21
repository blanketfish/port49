package bundle

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

const siteGrants = `
scopes:
  - {name: dc1, match: {site: dc1}, on_missing: exclude}
  - {name: dc2, match: {site: dc2}, on_missing: exclude}
  - {name: lab, match: {site: lab}, on_missing: exclude}
roles: [{name: r, privilege: readonly, permit: [show **]}]
subjects: [{name: s, identity: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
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
