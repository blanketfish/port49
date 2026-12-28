package inventory

import (
	"fmt"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

// attrLoss is a source whose devices lost an attribute that a scope or a key group in the policy names: the devices, in the order of the
// list in force, and whether they are more than the source's limit lets go. Reason says it in the words of a person who has to decide.
type attrLoss struct {
	Source  string
	Devices []string
	Over    bool
	Reason  string
}

// lostAttributes is each source with devices that lost an attribute that a scope or a key group in the policy names. Such a scope
// selects those devices no more, so their grants stop, and a deny or a second factor on it stops applying, which no other limit sees.
// It counts the devices that are in the list in force and in the new one and had the attribute set and have it unset now. fresh is the
// new list as the sources gave it, before devices are held, since a held device keeps its old attributes and would hide the loss. A
// device belongs to the source that had it in the list in force, so renaming a source hides nothing; a source the configuration no
// longer names, or an unknown one, takes the default limit. A changed value is no loss. A source is over when the count is over its
// limit by the rule of the other limits, which lets one device go while another stays (and not with a limit of 0), so one cleared
// flag passes. The first sync has no list in force and passes.
func lostAttributes(prev *Published, next *policy.Policy, fresh []deviceAttrs, bounds map[string]int, def int) []attrLoss {
	if prev == nil || len(fresh) == 0 {
		return nil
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
		return nil
	}
	var out []attrLoss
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
		var gone []string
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
				gone = append(gone, dev)
			}
		}
		if len(gone) == 0 {
			continue
		}
		out = append(out, attrLoss{Source: name, Devices: gone, Over: bundle.OverLimit(len(gone), len(held), b, true),
			Reason: lostReason(name, len(gone), len(held), lost, used)})
	}
	return out
}

// deviceAttrs is what the check reads of a device: its name and attributes.
type deviceAttrs struct {
	Name       string
	Attributes map[string]string
}

func lostReason(source string, devices, of int, lost map[string]int, used map[string][]string) string {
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
	return fmt.Sprintf("%d of %d devices of source %s lost an attribute that the policy uses (%s), so those scopes and key groups select "+
		"them no more: their grants stop, and so may a deny or a second factor that they carry. Most likely map in port49-inventory.yaml has "+
		"`site: none`, or a field that is wrong: correct that line, or approve it if the change is meant", devices, of, source, strings.Join(parts, "; "))
}
