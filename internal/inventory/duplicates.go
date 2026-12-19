package inventory

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
)

const (
	// maxDuplicatesNamed is how many names and addresses one line gives, and maxRecordsNamed how many records of each.
	maxDuplicatesNamed = 5
	maxRecordsNamed    = 3
	// sameNameNoAddress is why a device is left out that twinsWithoutAddress gives.
	sameNameNoAddress = "has no address that port49 can use and shares its name with another such device"
)

// owned is one record that a source gives.
type owned struct {
	src string
	d   admission.Device
	// place is where the record is in its source's list, counted from 0, and -1 where that says nothing: the source wasn't read.
	place int
	// out is whether its source left it out, so that it is only here for the checks for duplicates.
	out bool
}

// comparedForDuplicates is whether a withheld device counts as a holder of its name and address.
func comparedForDuplicates(w admission.Withheld) bool {
	return bundle.DeviceNameOK(w.Device.Name) && (w.Cause == "" || w.Device.Platform != "")
}

// twinsWithoutAddress is each name that more than one record has and none of them with an address. Those are left out, all of them:
// to publish one would pick at random whose site and role count. Where one of the records has an address, the name stays a
// duplicate that refuses the sync. If the others were left out there, the address could go from one record to another between
// two syncs, and the name would mean another device, which looks like a device with a new address. A withheld
// device counts as one with an address, since the token may not see it.
func twinsWithoutAddress(lists []admission.Inventory) map[string]bool {
	count, addressed := map[string]int{}, map[string]bool{}
	for _, l := range lists {
		for _, d := range l.Devices {
			if bundle.DeviceProblem(d) != "" {
				continue
			}
			if count[d.Name]++; len(d.Addresses) > 0 {
				addressed[d.Name] = true
			}
		}
		for _, w := range l.Withheld {
			if comparedForDuplicates(w) {
				addressed[w.Device.Name] = true
			}
		}
	}
	twins := map[string]bool{}
	for name, n := range count {
		if n > 1 && !addressed[name] {
			twins[name] = true
		}
	}
	return twins
}

// duplicate is a name, or an address, that more than one record has.
type duplicate struct {
	name    string
	address netip.Addr // valid for an address
	records []owned
}

func (d duplicate) what() string {
	if d.address.IsValid() {
		return d.address.String()
	}
	return d.name
}

// findDuplicates is every name and then every address that more than one record has, each sorted. An address that only records of one
// name share is left to the name.
func findDuplicates(kept []owned) []duplicate {
	names, addresses := map[string][]owned{}, map[netip.Addr][]owned{}
	for _, k := range kept {
		names[k.d.Name] = append(names[k.d.Name], k)
		for _, a := range k.d.Addresses {
			addresses[a] = append(addresses[a], k)
		}
	}
	var byName, byAddress []duplicate
	for name, records := range names {
		if len(records) > 1 {
			byName = append(byName, duplicate{name: name, records: records})
		}
	}
	for a, records := range addresses {
		if slices.ContainsFunc(records, func(r owned) bool { return r.d.Name != records[0].d.Name }) {
			byAddress = append(byAddress, duplicate{address: a, records: records})
		}
	}
	slices.SortFunc(byName, func(a, b duplicate) int { return cmp.Compare(a.name, b.name) })
	slices.SortFunc(byAddress, func(a, b duplicate) int { return a.address.Compare(b.address) })
	return append(byName, byAddress...)
}

// sourcesOf is the sources with a record in dups, in the order first met.
func sourcesOf(dups []duplicate) []string {
	var out []string
	for _, d := range dups {
		for _, r := range d.records {
			if !slices.Contains(out, r.src) {
				out = append(out, r.src)
			}
		}
	}
	return out
}

// text is how to find the record: "leaf-01, source a, ID 12, site dc1, no address". The name and the source are given where the
// line doesn't have them already.
func (k owned) text(withName, withSource bool) string {
	var parts []string
	if withName {
		parts = append(parts, k.d.Name)
	}
	if withSource {
		parts = append(parts, "source "+k.src)
	}
	switch {
	case k.d.SourceID != "":
		parts = append(parts, "ID "+k.d.SourceID)
	case k.place >= 0:
		parts = append(parts, fmt.Sprintf("#%d", k.place))
	}
	// Nothing has checked a withheld device's attributes, and one with a line break would write a line of its own into the log.
	if site := k.d.Attributes["site"]; site != "" && bundle.TextOK(site) {
		parts = append(parts, "site "+site)
	}
	if len(k.d.Addresses) == 0 && !k.out {
		parts = append(parts, "no address")
	}
	return strings.Join(parts, ", ")
}

// duplicatesLine is the one line that says dups, and what to do.
func (s *Syncer) duplicatesLine(dups []duplicate) string {
	sources := sourcesOf(dups)
	var names, addresses int
	var shown []string
	cut := len(dups) > maxDuplicatesNamed
	for i, d := range dups {
		if d.address.IsValid() {
			addresses++
		} else {
			names++
		}
		if i >= maxDuplicatesNamed {
			continue
		}
		var records []string
		for _, r := range d.records[:min(len(d.records), maxRecordsNamed)] {
			records = append(records, r.text(d.address.IsValid(), len(sources) > 1))
		}
		if more := len(d.records) - maxRecordsNamed; more > 0 {
			records = append(records, fmt.Sprintf("and %d more", more))
			cut = true
		}
		shown = append(shown, fmt.Sprintf("%s (%s)", d.what(), strings.Join(records, "; ")))
	}
	var what, own []string
	if names > 0 {
		what, own = append(what, plural(names, "device name", "device names")), append(own, "name")
	}
	if addresses > 0 {
		what, own = append(what, plural(addresses, "address", "addresses")), append(own, "address")
	}
	are := "are"
	if len(dups) == 1 {
		are = "is"
	}
	list := strings.Join(shown, ", ")
	if more := len(dups) - maxDuplicatesNamed; more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	if cut {
		list += " (port49-inventory sync --show-left-out lists them all)"
	}
	in := "source " + strings.Join(sources, " and source ")
	line := fmt.Sprintf("%s: %s %s there more than once, so port49 can't tell the devices apart: %s. Give each device its own %s",
		in, strings.Join(what, " and "), are, list, strings.Join(own, " and "))
	if slices.ContainsFunc(dups, func(d duplicate) bool { return !d.address.IsValid() && len(sourcesOf([]duplicate{d})) > 1 }) {
		line += ", or, if it is one device in two sources, take it out of one"
	}
	if slices.ContainsFunc(s.Sources, func(src Source) bool {
		_, filters := src.(Addresser)
		return filters && slices.Contains(sources, src.Name())
	}) {
		line += ". Or keep the ones nobody logs in to out with filter.tags: first tag every device that port49 should serve, because " +
			"one without the tag loses its logins"
	}
	return line
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// duplicateLines is every record of dups, a line each.
func duplicateLines(dups []duplicate) []string {
	var out []string
	for _, d := range dups {
		for _, r := range d.records {
			out = append(out, d.what()+": "+r.text(d.address.IsValid(), true))
		}
	}
	return out
}
