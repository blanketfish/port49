package policy

import (
	"testing"

	"github.com/blanketfish/port49/internal/admission"
)

// An attribute the inventory leaves unset (two places of one name, spec §10 "Names that two places share") must select a device
// no further than the name would: a scope that grants access doesn't select it, and one that selects it anyway can only take
// access away (a grant or a permit on an on_missing: include scope with a match key is a load error: TestAGrantOnAnIncludeScopeIsRefusedAtLoad).
func TestAnUnsetAttributeSelectsNoFurtherThanItsNameDid(t *testing.T) {
	named := admission.Device{Name: "room-a", Attributes: map[string]string{"site": "Room 1", "role": "leaf"}}
	unset := admission.Device{Name: "room-a", Attributes: map[string]string{"role": "leaf"}}
	exclude := &Scope{Name: "a", OnMissing: "exclude", Match: map[string]matchValue{"site": {Equal: []string{"Room 1"}}}}
	for _, d := range []admission.Device{named, unset} {
		got, _ := exclude.selects(d)
		if want := d.Attributes["site"] != ""; got != want {
			t.Errorf("exclude, site %q: selected %v", d.Attributes["site"], got)
		}
	}
	// A match on another value never selects it, set or not: nothing is negated.
	other := &Scope{Name: "b", OnMissing: "exclude", Match: map[string]matchValue{"site": {Equal: []string{"Room 2"}}}}
	for _, d := range []admission.Device{named, unset} {
		if got, _ := other.selects(d); got {
			t.Errorf("exclude on another site selected %v", d.Attributes)
		}
	}
	// Include selects it, with every other key still holding.
	include := &Scope{Name: "c", OnMissing: "include", Match: map[string]matchValue{"site": {Equal: []string{"Room 1"}}, "role": {Equal: []string{"spine"}}}}
	if got, _ := include.selects(unset); got {
		t.Error("include selected a device whose role doesn't match")
	}
}
