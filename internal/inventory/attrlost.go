package inventory

import (
	"fmt"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/policy"
)

// lostAttribute is why next must not replace the list in force: a source whose devices had an attribute set that a scope or a key group
// in the policy names, and that is now set on none of its devices. Such a scope selects no device any more, so its grants stop, and a deny or a
// second factor on it stops applying. It is one place that gives a reason, so that a change of the way out only changes the caller. "" is
// no reason; a first sync has no list in force and passes. A source that has no device now is a removal, which the other limits judge.
func lostAttribute(prev *Published, next *policy.Policy, sources map[string][]string) (source, reason string) {
	if prev == nil || sources == nil {
		return "", ""
	}
	used := map[string][]string{} // attribute → the scopes and key groups that name it
	for _, sc := range next.Scopes() {
		for attr := range sc.Match {
			used[attr] = append(used[attr], "scope "+sc.Name)
		}
	}
	for _, g := range next.KeyGroups() {
		for attr := range g.Attributes {
			who := "key group " + g.KeyRef
			if !slices.Contains(used[attr], who) {
				used[attr] = append(used[attr], who)
			}
		}
	}
	if len(used) == 0 {
		return "", ""
	}
	set := func(names []string, devs map[string]map[string]string) map[string]bool {
		out := map[string]bool{}
		for _, n := range names {
			for attr, v := range devs[n] {
				if v != "" {
					out[attr] = true
				}
			}
		}
		return out
	}
	was, now := map[string]map[string]string{}, map[string]map[string]string{}
	for _, d := range prev.Inv.Devices {
		was[d.Name] = d.Attributes
	}
	for _, d := range next.Devices() {
		now[d.Name] = d.Attributes
	}
	names := make([]string, 0, len(prev.Doc.Sources))
	for name := range prev.Doc.Sources {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if len(sources[name]) == 0 {
			continue
		}
		before, after := set(prev.Doc.Sources[name], was), set(sources[name], now)
		var gone []string
		for attr := range used {
			if before[attr] && !after[attr] {
				gone = append(gone, attr)
			}
		}
		slices.Sort(gone)
		if len(gone) == 0 {
			continue
		}
		attr := gone[0]
		who := used[attr]
		slices.Sort(who)
		return name, fmt.Sprintf("no device of source %s has %s any more, and the policy uses it in %s. Those scopes and key groups would select no "+
			"device of this source: their grants stop, and so may a deny or a second factor that they carry. Put %s back in the source's map in "+
			"port49-inventory.yaml (a custom field, or the built-in line), or take %s out of those scopes and key groups first. If the change is meant, "+
			"set safety.max_removed_percent: 100 for source %s in port49-inventory.yaml and restart port49-inventory, and set it back after the sync",
			name, attr, strings.Join(who, ", "), attr, attr, name)
	}
	return "", ""
}
