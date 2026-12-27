package admission

import (
	"fmt"
	"slices"
	"strings"
)

func sortedCopy(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	out := slices.Clone(s)
	slices.Sort(out)
	return slices.Compact(out)
}

// ambiguousGroup is the error for a device whose attribute the inventory left unset because two places share its name, when a
// key group that names that attribute could match the device on the rest. Falling through to the address groups would give
// it the key of its network, which is another key than the one the name stood for, and whoever holds that key could speak as
// it. A pin on the record or by name was taken before this. A group that misses on another attribute doesn't count.
func ambiguousGroup(d Device, groups []KeyGroup) error {
	for _, g := range groups {
		var shared []string
		fits := true
		for k, v := range g.Attributes {
			if slices.Contains(d.Ambiguous, k) {
				shared = append(shared, k)
			} else if d.Attributes[k] != v {
				fits = false
			}
		}
		if len(shared) > 0 && fits {
			slices.Sort(shared)
			return fmt.Errorf("admission: device %q has no %s, because two places have the same name for it, and the key group "+
				"%s may be meant for it. port49 doesn't choose a key between that group and the others. Map the attribute to "+
				"another location type in port49-inventory.yaml, rename one of the places, or name the device in a key group",
				d.Name, strings.Join(shared, " or "), g)
		}
	}
	return nil
}
