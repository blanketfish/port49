package inventory

import (
	"fmt"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

// lostAttribute is the reason next must not replace the list in force: too many devices of a source lost an attribute that a scope or a
// key group in the policy names. Such a scope selects those devices no more, so their grants stop, and a deny or a second factor on it
// stops applying, which no other limit sees. It counts the devices that are in the list in force and in the new one and had the
// attribute set and have it unset now. fresh is the new list as the sources gave it, before devices are held, since a held device
// keeps its old attributes and would hide the loss. A device belongs to the source that had it in the list in force, so renaming a
// source hides nothing; a source the configuration no longer names, or an unknown one, takes the default limit. A changed value is no
// loss. A source is refused when the count is over its limit by the rule of the other limits, which lets one device go while another stays
// (and not with a limit of 0), so one cleared flag passes.
// The first sync has no list in force and passes. One function gives the reason, so that an approval can replace the way out.
func lostAttribute(prev *Published, next *policy.Policy, fresh []deviceAttrs, bounds map[string]int, def int) (source, reason string) {
	if prev == nil || len(fresh) == 0 {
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
			if who := "key group " + g.KeyRef; !slices.Contains(used[attr], who) {
				used[attr] = append(used[attr], who)
			}
		}
	}
	if len(used) == 0 {
		return "", ""
	}
	now := make(map[string]map[string]string, len(fresh))
	for _, d := range fresh {
		now[d.Name] = d.Attributes
	}
	was := make(map[string]map[string]string, len(prev.Inv.Devices))
	for _, d := range prev.Inv.Devices {
		was[d.Name] = d.Attributes
	}
	names := make([]string, 0, len(prev.Doc.Sources))
	for name := range prev.Doc.Sources {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		b, ok := bounds[name]
		if !ok {
			b = def
		}
		held := prev.Doc.Sources[name]
		if b >= 100 || len(held) == 0 {
			continue
		}
		lost := map[string]int{} // attribute → devices that lost it
		devices := 0
		for _, dev := range held {
			after, there := now[dev]
			if !there {
				continue // removed: a removal, which the other limits count
			}
			any := false
			for attr := range used {
				if was[dev][attr] != "" && after[attr] == "" {
					lost[attr]++
					any = true
				}
			}
			if any {
				devices++
			}
		}
		if !bundle.OverLimit(devices, len(held), b, true) {
			continue
		}
		return name, lostReason(name, devices, len(held), b, ok, lost, used)
	}
	return "", ""
}

// deviceAttrs is what the check reads of a device: its name and attributes.
type deviceAttrs struct {
	Name       string
	Attributes map[string]string
}

func lostReason(source string, devices, of, limit int, named bool, lost map[string]int, used map[string][]string) string {
	attrs := make([]string, 0, len(lost))
	for attr := range lost {
		attrs = append(attrs, attr)
	}
	slices.Sort(attrs)
	var parts []string
	for _, attr := range attrs {
		who := slices.Clone(used[attr])
		slices.Sort(who)
		list := strings.Join(who[:min(len(who), 3)], ", ")
		if more := len(who) - 3; more > 0 {
			list += fmt.Sprintf(" and %d more", more)
		}
		parts = append(parts, fmt.Sprintf("%s on %d devices, used in %s", attr, lost[attr], list))
	}
	way := fmt.Sprintf("set safety.max_removed_percent: 100 for source %s in port49-inventory.yaml", source)
	if !named {
		way = fmt.Sprintf("source %s is not in port49-inventory.yaml any more, so set the top-level safety.max_removed_percent: 100 (a limit for the new name "+
			"does not count for devices the list in force had from %s)", source, source)
	}
	return fmt.Sprintf("the list in force stays. Most likely map in port49-inventory.yaml has `site: none`, or a field that is wrong: correct that line. "+
		"%d of %d devices of source %s would lose an attribute that the policy uses (%s), more than its safety.max_removed_percent (%d%%). "+
		"Those scopes and key groups would select these devices no more: their grants stop, and so may a deny or a second factor that they carry. "+
		"If the change is meant, take the attribute out of those scopes and key groups first, or %s, restart port49-inventory, and set it back after the sync",
		devices, of, source, strings.Join(parts, "; "), limit, way)
}
