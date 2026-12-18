package inventory

import (
	"fmt"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/sot"
)

// Adviser is a Source with a filter of its own (sot.Source): NoAddressAdvice is what to do about
// its devices that have no address, one sentence without its full stop.
type Adviser interface {
	NoAddressAdvice() string
}

var _ Adviser = (*sot.Source)(nil)

const (
	// namedInSummary is how many devices a summary line names.
	namedInSummary = 3
	// maxLostNamed is how many lost devices one sync names.
	maxLostNamed = 20
	// noAddress is the group of the devices that are published with no address.
	noAddress = ""
)

// unserved is the devices of one source that port49 can't serve for one reason: why is
// bundle.DeviceProblem's text, or noAddress.
type unserved struct {
	source, why string
	names       []string
	adviser     Adviser
}

// group adds name to groups' entry for src and why, made when it is the first.
func group(groups []unserved, src Source, why, name string) []unserved {
	i := slices.IndexFunc(groups, func(g unserved) bool { return g.source == src.Name() && g.why == why })
	if i < 0 {
		adviser, _ := src.(Adviser)
		groups = append(groups, unserved{source: src.Name(), why: why, adviser: adviser})
		i = len(groups) - 1
	}
	groups[i].names = append(groups[i].names, name)
	return groups
}

// line is the one line that says g.
func (g unserved) line() string {
	n := len(g.names)
	devices, them, each := fmt.Sprintf("%d devices", n), "them", "each"
	are, have := "are", "have"
	if n == 1 {
		devices, them, each, are, have = "1 device", "it", "it", "is", "has"
	}
	named := strings.Join(g.names[:min(n, namedInSummary)], ", ")
	if n > namedInSummary {
		named += fmt.Sprintf(" and %d more (port49 inventory sync --show-left-out lists them)", n-namedInSummary)
	}
	if g.why == noAddress {
		advice := "Give each an address in the source, or take it out of the source"
		if g.adviser != nil {
			advice = g.adviser.NoAddressAdvice()
		}
		return fmt.Sprintf("source %s: %s %s no address, so port49 can't serve %s: %s. %s", g.source, devices, have, them,
			named, advice)
	}
	advice := "Correct that in the source"
	if g.adviser != nil {
		advice += ", or leave them out with filter.tags"
	}
	return fmt.Sprintf("source %s: %s %s left out, so port49 can't serve %s, because %s %s: %s. %s", g.source, devices,
		are, them, each, g.why, named, advice)
}

// summaries is each group's line.
func summaries(groups []unserved) []string {
	var out []string
	for _, g := range groups {
		out = append(out, g.line())
	}
	return out
}

// sayLeftOut says each group whose devices changed since it was last said. A line names few of
// them, so the whole set is compared.
func (s *Syncer) sayLeftOut(res Result) {
	said := map[string]string{}
	for _, g := range res.groups {
		key, set := g.source+"\x00"+g.why, strings.Join(g.names, "\x00")
		said[key] = set
		if s.leftOutSaid[key] != set {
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
		out = append(out, fmt.Sprintf("and %d more devices that port49 served before: port49 inventory sync "+
			"--show-left-out lists every device it can't serve", more))
	}
	return out, len(names)
}
