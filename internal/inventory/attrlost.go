package inventory

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/policy"
)

// attrLoss is a source whose devices lost an attribute that a scope or a key group in the policy names: the devices, in the order of the
// list in force. Reason says it in the words of a person who has to decide.
type attrLoss struct {
	Source  string
	Devices []string
	Reason  string
}

// lostAttributes is each source with devices that lost an attribute that a scope or a key group in the policy names. Such a scope
// selects those devices no more, so their grants stop, and a deny or a second factor on it stops applying, which no other limit sees.
// It counts the devices that are in the list in force and in the new one and had the attribute set and have it unset now. fresh is the
// new list as the sources gave it, before devices are held, since a held device keeps its old attributes and would hide the loss. A
// device belongs to the source that had it in the list in force, so renaming a source hides nothing; a source the configuration no
// longer names, or an unknown one, takes the default limit. A changed value is no loss. The first sync has no list in force and passes.
// Whether a count is over the limit is the caller's to say, since devices that wait count in none.
func lostAttributes(prev *Published, next *policy.Policy, fresh []deviceAttrs, limit int) []attrLoss {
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
		b := limit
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
		out = append(out, attrLoss{Source: name, Devices: gone,
			Reason: lostReason(name, len(gone), len(held), lost, used)})
	}
	return out
}

// platformCounts is how many devices get each new platform, the most first, with the names of the devices where there are three or fewer.
func platformCounts(to map[string][]string) string {
	names := slices.SortedFunc(maps.Keys(to), func(a, b string) int {
		return cmp.Or(len(to[b])-len(to[a]), strings.Compare(a, b))
	})
	parts := make([]string, len(names))
	for i, name := range names {
		parts[i] = fmt.Sprintf("%d to %s", len(to[name]), name)
		if len(to[name]) <= 3 {
			parts[i] += " (" + strings.Join(to[name], ", ") + ")"
		}
	}
	return strings.Join(parts, ", ")
}

// deviceAttrs is what the check reads of a device: its name, attributes and platform.
type deviceAttrs struct {
	Name       string
	Attributes map[string]string
	Platform   string
}

// changedPlatforms is each source whose devices went from a platform that port49 knows to any other name, known or not, in the order of
// the list in force. The grants, the privilege and the roles a device gets follow its platform, so a device on another platform gets
// what that one gets, or nothing if port49 doesn't know it. A device that had an unknown platform doesn't count, so correcting a
// wrong name asks nothing. A device is known by the policy in force now, the same for the old name and the new one. fresh is as in
// lostAttributes. The first sync has no list in force and passes.
func changedPlatforms(prev *Published, next *policy.Policy, fresh []deviceAttrs, limit int) []attrLoss {
	if prev == nil || len(fresh) == 0 || limit >= 100 {
		return nil
	}
	now := make(map[string]string, len(fresh))
	for _, d := range fresh {
		now[d.Name] = d.Platform
	}
	was := make(map[string]string, len(prev.Inv.Devices))
	for _, d := range prev.Inv.Devices {
		was[d.Name] = d.Platform
	}
	names := make([]string, 0, len(prev.Doc.Sources))
	for name := range prev.Doc.Sources {
		names = append(names, name)
	}
	slices.Sort(names)
	var out []attrLoss
	for _, name := range names {
		held := prev.Doc.Sources[name]
		var gone []string
		to := map[string][]string{} // new platform → the devices that get it
		for _, dev := range held {
			after, there := now[dev]
			before := was[dev]
			if !there || before == "" || after == "" || before == after || next.PlatformSource(before) == "generic" {
				continue
			}
			gone = append(gone, dev)
			to[after] = append(to[after], dev)
		}
		if len(gone) > 0 {
			out = append(out, attrLoss{Source: name, Devices: gone, Reason: fmt.Sprintf("%d of %d devices of source %s would get another platform: %s",
				len(gone), len(held), name, platformCounts(to))})
		}
	}
	return out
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
		parts = append(parts, fmt.Sprintf("%s on %s, used in %s", attr, countOf(lost[attr]), list))
	}
	return fmt.Sprintf("%d of %d devices of source %s lost an attribute that the policy uses (%s), so those scopes and key groups select "+
		"them no more: their grants stop, and so may a deny or a second factor that they carry. Most likely map in port49-inventory.yaml has "+
		"`site: none`, or a field that is wrong: correct that line, or approve it if the change is meant", devices, of, source, strings.Join(parts, "; "))
}
