package inventory

import (
	"fmt"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/sot"
)

// Addresser is a Source that reads its devices' addresses from a place of its own (sot.Source):
// AddressWanted is what a device needs there, such as "a primary IP".
type Addresser interface {
	AddressWanted() string
}

var _ Addresser = (*sot.Source)(nil)

const (
	// namedInSummary is how many devices a summary line names.
	namedInSummary = 3
	// maxLostNamed is how many lost devices one sync names.
	maxLostNamed = 20
	// noAddress is the group of the devices that are published with no address.
	noAddress = ""
	// oldAddressHeld is the group of the new devices that have the old address of a held device.
	oldAddressHeld = "has the old address of a device whose change is held"
	// noKey is the key of a device known only by its place in the list, which moves when another
	// device comes or goes: such devices are counted, and not told apart.
	noKey = ""
)

// unserved is the devices of one source that port49 can't serve for one reason: why is
// bundle.DeviceProblem's text, or noAddress.
type unserved struct {
	source, why string
	// names is how a line shows each device, and keys, in the same order, what tells it from another.
	names, keys []string
	// wanted is the address a device of the source needs.
	wanted string
	// withheld is the first of the devices, for a group that the source left out.
	withheld *admission.Withheld
	// blind is whether no inventory is published, so that nobody knows whether port49 served the devices.
	blind bool
	// changed is whether the devices are others than when last said, and fresh the names of the new
	// ones: none when all are, as on the first sync after a start.
	changed bool
	fresh   []string
}

// id is what the group is known by from one sync to the next.
func (g unserved) id() string { return g.source + "\x00" + g.why }

// group adds a device to groups' entry for src and why, made when it is the first.
func group(groups []unserved, src Source, why, name, key string) []unserved {
	i := slices.IndexFunc(groups, func(g unserved) bool { return g.source == src.Name() && g.why == why })
	if i < 0 {
		wanted := "an address in the source"
		if a, ok := src.(Addresser); ok {
			wanted = a.AddressWanted()
		}
		groups = append(groups, unserved{source: src.Name(), why: why, wanted: wanted})
		i = len(groups) - 1
	}
	groups[i].names = append(groups[i].names, name)
	groups[i].keys = append(groups[i].keys, key)
	return groups
}

// groupWithheld is group for a device that src left out: one group for each set of fields, and for a check that failed.
func groupWithheld(groups []unserved, src Source, w admission.Withheld, name, key string) []unserved {
	why := "hidden\x00"
	if w.Cause != "" {
		why = "unchecked\x00"
	}
	why += strings.Join(w.Fields, "\x00")
	groups = group(groups, src, why, name, key)
	i := slices.IndexFunc(groups, func(g unserved) bool { return g.source == src.Name() && g.why == why })
	if groups[i].withheld == nil {
		groups[i].withheld = &w
	}
	return groups
}

// withheldText is why w is left out; whose is "its" or "their".
func withheldText(w admission.Withheld, whose string) string {
	fields := whose + " " + strings.Join(w.Fields, " and ")
	if w.Cause != "" {
		return fmt.Sprintf("is left out, because port49 couldn't check whether the token can see %s (%s)", fields, w.Cause)
	}
	return "is left out, because the token can't see " + fields
}

// withheldLine is line for such a group.
func (g unserved) withheldLine() string {
	n, w := len(g.names), *g.withheld
	devices, text, logins := "1 device ", withheldText(w, "its"), "Its logins through port49 fail"
	if n > 1 {
		devices, text = fmt.Sprintf("%d devices ", n), "are"+strings.TrimPrefix(withheldText(w, "their"), "is")
		logins = "Their logins through port49 fail"
	}
	permissions := strings.Join(w.Permissions, " and ")
	do := fmt.Sprintf("The token's user may not see every %s: in %s, widen the permission on %s so that it covers %s", strings.Join(w.Fields, " and "),
		w.Product, permissions, map[bool]string{true: "this one", false: "these"}[n == 1])
	if w.Cause != "" {
		do = fmt.Sprintf("port49 checks again at each sync. If this goes on, find out why %s doesn't answer port49's REST requests", w.Product)
	}
	if g.blind {
		logins += ". port49-inventory has no earlier inventory, so some of these may have worked until now"
		if n == 1 {
			logins = "Its logins through port49 fail. port49-inventory has no earlier inventory, so this one may have worked until now"
		}
	}
	named := firstOf(g.names)
	if f := len(g.fresh); f > 0 {
		named = fmt.Sprintf("%s (new on this list: %s)", named, firstOf(g.fresh))
	}
	if n > namedInSummary {
		named += ". port49-inventory sync --show-left-out lists them"
	}
	return fmt.Sprintf("source %s: %s%s: %s. %s. %s. The other devices go on as usual", g.source, devices, text, named, logins, do)
}

// compare sets changed and fresh against said, the sorted keys of each group last said. The order
// of the devices doesn't count.
func (g *unserved) compare(said map[string][]string) {
	old, known := said[g.id()]
	g.changed = !known || !slices.Equal(old, slices.Sorted(slices.Values(g.keys)))
	if !known {
		return
	}
	for i, key := range g.keys {
		if _, was := slices.BinarySearch(old, key); !was && key != noKey {
			g.fresh = append(g.fresh, g.names[i])
		}
	}
	if len(g.fresh) == len(g.keys) {
		g.fresh = nil
	}
}

// line is the one line that says g. It names the new devices where some are, since those are what
// changed, and otherwise the first. It offers no filter: the page says what one can break.
func (g unserved) line() string {
	const list = "port49-inventory sync --show-left-out lists them"
	if g.withheld != nil {
		return g.withheldLine()
	}
	n := len(g.names)
	devices, are, have, them, each := fmt.Sprintf("%d devices", n), "are", "have", "them", "each"
	ignore, give, correct := "Ignore the ones nobody needs to log in to. ", "Give each of the others ",
		"Correct that in the source for the others"
	if n == 1 {
		devices, are, have, them, each = "1 device", "is", "has", "it", "it"
		ignore, give, correct = "If nobody needs to log in to it, ignore this. ", "Otherwise give it ",
			"Otherwise correct that in the source"
	}
	var fault, advice string
	switch g.why {
	case noAddress:
		fault, advice = fmt.Sprintf("%s no address, so port49 can't serve %s", have, them), give+g.wanted
	default:
		fault, advice = fmt.Sprintf("%s left out, so port49 can't serve %s, because %s %s", are, them, each, g.why), correct
		switch g.why {
		case bundle.NoPlatform:
			advice = give + "a platform"
		case sameNameNoAddress:
			advice = give + "a name of its own and " + g.wanted
		case oldAddressHeld:
			ignore, advice = "", "Allow or undo that change, and port49 serves "+them
		}
	}
	named := ": " + firstOf(g.names)
	if n > namedInSummary {
		named += " (" + list + ")"
	}
	if f := len(g.fresh); f > 0 {
		are := "are"
		if f == 1 {
			are = "is"
		}
		named = fmt.Sprintf(". %d of them %s new: %s (%s all)", f, are, firstOf(g.fresh), list)
	}
	return fmt.Sprintf("source %s: %s %s%s. %s%s", g.source, devices, fault, named, ignore, advice)
}

// firstOf is the first names of names, and how many more there are.
func firstOf(names []string) string {
	s := strings.Join(names[:min(len(names), namedInSummary)], ", ")
	if more := len(names) - namedInSummary; more > 0 {
		s += fmt.Sprintf(" and %d more", more)
	}
	return s
}

// summaries is each group's line.
func summaries(groups []unserved) []string {
	var out []string
	for _, g := range groups {
		out = append(out, g.line())
	}
	return out
}

// sayLeftOut says each group whose devices changed since it was last said.
func (s *Syncer) sayLeftOut(res Result) {
	said := map[string][]string{}
	for _, g := range res.groups {
		said[g.id()] = slices.Sorted(slices.Values(g.keys))
		if g.changed {
			fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, g.line())
		}
	}
	s.leftOutSaid = said
}

// problem is why a source's device was left out.
type problem struct{ source, why string }

// lost is a line for each device port49 could serve under old and can't under new, because it has
// no address left or was left out, by name, and how many there are. source is the source of each
// device new holds; problems is why each name was left out. At most maxLostNamed are named.
func lost(old, new *policy.Policy, source map[string]string, problems map[string]problem) ([]string, int) {
	bare := map[string]bool{}
	for _, d := range new.Devices() {
		bare[d.Name] = len(d.Addresses) == 0
	}
	line := map[string]string{}
	for _, d := range old.Devices() {
		if r, ok := old.Admitted(d.Name); !ok || r.Refused != "" || len(d.Addresses) == 0 {
			continue // not served before
		}
		src, still := source[d.Name]
		p, out := problems[d.Name]
		switch {
		case still && bare[d.Name]:
			// Whether or not new still admits it: a key group by address no longer does, one by
			// attribute does, and port49d finds a device by its address either way.
			line[d.Name] = fmt.Sprintf("%s lost its address, so port49 no longer serves it. If nobody meant that, put its "+
				"address back in source %s", d.Name, src)
		case !still && out:
			line[d.Name] = fmt.Sprintf("%s is left out because it %s, so port49 no longer serves it. If nobody meant that, "+
				"correct it in source %s", d.Name, p.why, p.source)
		}
	}
	names := make([]string, 0, len(line))
	for name := range line {
		names = append(names, name)
	}
	slices.Sort(names)
	var out []string
	for _, name := range names[:min(len(names), maxLostNamed)] {
		out = append(out, line[name])
	}
	if more := len(names) - maxLostNamed; more > 0 {
		out = append(out, fmt.Sprintf("and %d more devices that port49 served before: port49-inventory sync "+
			"--show-left-out lists every device it can't serve", more))
	}
	return out, len(names)
}

// maxSourceNotes is the most lines of what the sources would say that a dry run carries.
const maxSourceNotes = 20
