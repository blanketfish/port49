package bundle

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

// lostGrants is the names, sorted, of the devices in both before and after whose record in before some scope of grants
// selects and whose record in after none does, every record read under scopes. Only a device whose platform or
// attributes differ is read: nothing else decides what a scope selects, a name being the same in both. Records are
// memoised by platform and attributes, and by name too when a grant's scope matches on the name.
func lostGrants(scopes []*policy.Scope, grants map[string]bool, before, after map[string]admission.Device) []string {
	var used []*policy.Scope
	byName := false
	for _, s := range scopes {
		if grants[s.Name] {
			used = append(used, s)
			if _, ok := s.Match["name"]; ok {
				byName = true
			}
		}
	}
	if len(used) == 0 {
		return nil
	}
	memo := map[string]bool{}
	has := func(d admission.Device) bool {
		key := d.Platform + "\x00" + attrs(d.Attributes)
		if byName {
			key = d.Name + "\x00" + key
		}
		if v, ok := memo[key]; ok {
			return v
		}
		v := slices.ContainsFunc(used, func(s *policy.Scope) bool { return s.Selects(d) })
		memo[key] = v
		return v
	}
	var out []string
	for name, o := range before {
		n, ok := after[name]
		if !ok || o.Platform == n.Platform && maps.Equal(o.Attributes, n.Attributes) {
			continue
		}
		if has(o) && !has(n) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// NoAccess is the devices that old and new both hold and that nobody can log in to any more because of new's inventory:
// a grant reached the device's record in old, and none reaches its record in new, both read under new's policy at now.
// A policy edit alone makes none.
//
// A device that old already refused, or gave no address, is out of service there: nobody could log in to it before, so it
// has no access to lose, as NewlyRefused and Unaddressed read it.
func NoAccess(old, new *policy.Policy, now time.Time) []string {
	before := byName(old.Devices())
	if old.AdmissionAssessed() {
		for name, d := range before {
			if r, ok := old.Admitted(name); ok && r.Refused != "" || len(d.Addresses) == 0 {
				delete(before, name)
			}
		}
	} else {
		for name, d := range before {
			if len(d.Addresses) == 0 {
				delete(before, name)
			}
		}
	}
	return lostGrants(new.Scopes(), new.GrantScopes(now), before, byName(new.Devices()))
}

// NoAccessLine is the one line that says names lost every grant, with the first ten names, marked as a security line.
func NoAccessLine(names []string) string {
	if len(names) == 1 {
		return fmt.Sprintf("! nobody can log in to %s any more: no scope with a grant selects it now. "+
			"Check its platform and attributes in the source, or change the scope", names[0])
	}
	return fmt.Sprintf("! nobody can log in to %d devices any more: no scope with a grant selects them now (%s). "+
		"Check their platform and attributes in the source, or change the scopes", len(names), tenNames(names))
}

// tenNames is up to ten names, and how many more.
func tenNames(ns []string) string {
	if len(ns) > 10 {
		return strings.Join(ns[:10], ", ") + fmt.Sprintf(" and %d more", len(ns)-10)
	}
	return strings.Join(ns, ", ")
}
