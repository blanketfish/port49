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
// memoised by what the scopes read of them, which is the platform, the name only when a scope matches on it, and the
// attributes that a scope matches on: a serial number that no scope reads gives no record of its own.
func lostGrants(scopes []*policy.Scope, grants map[string]bool, before, after map[string]admission.Device) []string {
	var used []*policy.Scope
	read := map[string]bool{}
	for _, s := range scopes {
		if grants[s.Name] {
			used = append(used, s)
			for k := range s.Match {
				read[k] = true
			}
		}
	}
	if len(used) == 0 {
		return nil
	}
	byName := read["name"]
	attributes := slices.Sorted(maps.Keys(read))
	attributes = slices.DeleteFunc(attributes, func(k string) bool { return k == "name" || k == "platform" })
	memo := map[string]bool{}
	has := func(d admission.Device) bool {
		key := memoKey(d, byName, attributes)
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

// memoKey is what the scopes read of d: its platform, its name if byName, and the value of each of attributes, or that
// it has none. Each part is length-prefixed, so no value can run into the next.
func memoKey(d admission.Device, byName bool, attributes []string) string {
	var b strings.Builder
	part := func(s string) { fmt.Fprintf(&b, "%d:%s", len(s), s) }
	part(d.Platform)
	if byName {
		part(d.Name)
	}
	for _, k := range attributes {
		if v, ok := d.Attributes[k]; ok {
			b.WriteByte('=')
			part(v)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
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
