package sot

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/blanketfish/port49/internal/bundle"
)

// locationType begins a map path that names a type of location, such as location_type.Site: the attribute is the name of
// the nearest location of that type, from the device's own upwards (Nautobot 2 and 3, L99).
const locationType = "location_type."

// typeOf is the type of location path names, and whether it names one.
func typeOf(path string) (string, bool) {
	name, ok := strings.CutPrefix(path, locationType)
	return name, ok && name != "" && bundle.TextOK(name)
}

// fieldOf is where path sits in a device on p, and whether p reads it. A type of location starts from the device's own.
func (p Profile) fieldOf(path string) (field, bool) {
	if _, ok := typeOf(path); ok {
		own := append(slices.Clone(p.kind().place), "id")
		return field{own, own}, p.locations
	}
	if _, _, ok := treePath(path); ok {
		// A tree is read through the device's site, by its id (L99).
		return field{[]string{"site", "id"}, []string{"site", "id"}}, p.regions
	}
	f, ok := p.fields[path]
	return f, ok
}

// ownLocation is the id of the location raw itself is in, "" for none.
func (p Profile) ownLocation(raw map[string]any) string {
	return keyOf(asMap(lookup(raw, p.kind().place)), "id")
}

// placeKey is what tells raw's own location from others': its id, or for location.name an answer that gives a name and no id (the
// query asks for both, so a product gives both) the name.
func (p Profile) placeKey(api, path string, raw map[string]any) string {
	if own := p.ownLocation(raw); own != "" || path != "location.name" {
		return own
	}
	if name := str(lookup(raw, p.fields[path].over(api))); name != "" {
		return "name " + name
	}
	return ""
}

// location is one of the source's locations.
type location struct {
	name, parent, typ string
}

func locationsOf(raws []map[string]any, into map[string]location) {
	for _, raw := range raws {
		into[keyOf(raw, "id")] = location{name: str(raw["name"]), parent: keyOf(asMap(raw["parent"]), "id"),
			typ: keyOf(asMap(raw["location_type"]), "id")}
	}
}

// placeRead is one attribute the map fills from a place.
type placeRead struct {
	attr, path string
	// raw is location.name: the name is the device's own location's, as the device gives it.
	raw bool
	// ids is the ids of the location types of that name.
	ids map[string]bool
	// helper is a read of the type Site that gives no attribute: it only tells which devices sit at their site, so that location is
	// unset for them when site is read another way or left out. It stops nothing: a Nautobot without that type has no such device.
	helper bool
}

// stillWorks is what every stop says last: what keeps working, and what waits until the cause is gone.
func stillWorks(p Profile) string {
	return fmt.Sprintf(" The list in force stays, so everyone on it keeps the access they have. New devices don't arrive, and a device removed from %s, "+
		"such as a stolen one, stays in port49 until this is fixed. On a first install there is no list yet, and no device is served until this is fixed",
		productName(p.Product))
}

// noType is the stop for a location type that the map names, or the built-in site reads, that the token doesn't see. It prints the
// pattern of the line to write and lists the types the token sees, and never picks one: a wrong pick gives every device another place's
// name. It never suggests location.name, whose value may be a room named like a site.
func noType(p Profile, attr, name string, seen []string, written bool) error {
	product := productName(p.Product)
	lead := fmt.Sprintf("%s has no location type %s that the token sees, so this sync changed nothing.", product, strconv.Quote(name))
	if !written {
		lead = fmt.Sprintf("%s has no location type %s that the token sees, so port49 can't tell which location is a site, and this sync changed nothing.",
			product, strconv.Quote(name))
	}
	var how string
	switch {
	case !BuiltIn(attr):
		how = fmt.Sprintf("Remove the line %s: %s from map in port49-inventory.yaml, or write the type that exists in it", attr, "location_type."+name)
		if len(seen) > 0 {
			how += fmt.Sprintf(" (the token sees %s)", someOf(seen))
		}
		how += ", and restart port49-inventory. If the type is there and the token can't see it, give the token's user view permission " +
			"on dcim.locationtype, for all types."
	case len(seen) == 0:
		how = fmt.Sprintf("The token sees no location type at all. In %s, give the token's user view permission on dcim.locationtype, for all types. "+
			"Only if no scope and no key group in the policy names %[2]s, `%[2]s: none` in map in port49-inventory.yaml leaves it out; a scope that names it then "+
			"selects no device, and port49 refuses the sync that makes a source lose it until safety.max_removed_percent is 100.", product, attr)
	default:
		how = fmt.Sprintf("If the type was renamed in %s, write its new name. If it is there and the token can't see it, give the token's user view "+
			"permission on dcim.locationtype, for all types. Then write `%s: location_type.<type>` in map in port49-inventory.yaml, where <type> is "+
			"the location type of your %[2]s, one of the types the token sees (%s), and restart port49-inventory.", product, attr, someOf(seen))
	}
	return fmt.Errorf("map.%s: %s %s%s", attr, lead, how, stillWorks(p))
}

// placed is what places found: by attribute, the name each device's own location has for it.
type placed struct {
	names map[string]map[string]string
}

// places is, for each location_type path and each location.name in the map, the name each device location has for it: attribute
// → the id of the device's own location → name. The lists of types and locations are read once, only if the map names a type
// or a location read by name, and after the devices, so a location that is missing is asked for by its id before the token is
// said not to see it.
//
// A name that site would get, and that two locations of the type have, whether or not a device is in each, stops the sync: a
// policy that names the site would give the second one the first one's people and key (spec §10, "Names that two places share").
func (s *Source) places(ctx context.Context, p Profile, api string, raws []map[string]any) (*placed, error) {
	mp := s.cfg.Mapping.mapOf(p)
	var reads []placeRead
	for _, attr := range sortedKeys(mp) {
		if _, ok := typeOf(mp[attr]); ok {
			reads = append(reads, placeRead{attr: attr, path: mp[attr]})
		} else if mp[attr] == "location.name" && p.locations || mp[attr] == "location.slug" {
			reads = append(reads, placeRead{attr: attr, path: mp[attr], raw: true})
		}
	}
	if len(reads) == 0 {
		return nil, nil
	}
	if p.locations && slices.ContainsFunc(reads, func(r placeRead) bool { return r.attr == "location" && r.raw }) &&
		!slices.ContainsFunc(reads, func(r placeRead) bool { return r.attr == "site" && !r.raw }) {
		reads = append(reads, placeRead{attr: "site", path: "location_type.Site", helper: true})
	}
	slices.SortStableFunc(reads, func(a, b placeRead) int { // the site first: the location is judged against it
		first := func(r placeRead) string {
			if r.attr == "site" {
				return ""
			}
			return "a" + r.attr
		}
		return strings.Compare(first(a), first(b))
	})
	var locations map[string]location
	needList := slices.ContainsFunc(reads, func(r placeRead) bool {
		return p.locations && (!r.raw || watched(r) || p.fields[r.path].over(api) == nil)
	})
	if i := slices.IndexFunc(reads, func(r placeRead) bool { return !r.raw }); i >= 0 {
		types, _, err := s.c.restAll(ctx, restList{path: "/api/dcim/location-types/", one: "location type", many: "location types"}, s.cfg.PageSize)
		if err != nil && slices.ContainsFunc(reads, func(r placeRead) bool { return !r.raw && !r.helper }) {
			return nil, err
		}
		if err != nil {
			// Only the helper wanted the types: without them a device at its site keeps the site's name as its location, and nothing stops.
			reads = slices.DeleteFunc(reads, func(r placeRead) bool { return r.helper })
			types = nil
		}
		typeNames := map[string]bool{}
		for _, t := range types {
			typeNames[printable(str(t["name"]))] = true
		}
		for i := range reads {
			r := &reads[i]
			if r.raw {
				continue
			}
			name, _ := typeOf(r.path)
			r.ids = map[string]bool{}
			for _, t := range types {
				if str(t["name"]) == name {
					r.ids[keyOf(t, "id")] = true
				}
			}
			if len(r.ids) == 0 && r.helper {
				continue
			}
			if len(r.ids) == 0 {
				_, written := s.cfg.Mapping.Map[r.attr]
				return nil, noType(p, r.attr, name, sortedKeys(typeNames), written)
			}
		}
	}
	if needList {
		var err error
		if locations, err = s.allLocations(ctx); err != nil {
			if slices.ContainsFunc(reads, func(r placeRead) bool {
				return !r.helper && p.locations && (!r.raw || watched(r) || p.fields[r.path].over(api) == nil)
			}) {
				return nil, err
			}
			reads = slices.DeleteFunc(reads, func(r placeRead) bool { return r.helper }) // as above: only the helper wanted the list
			locations = nil
		}
	}

	kept := slices.DeleteFunc(slices.Clone(raws), func(raw map[string]any) bool { return !s.cfg.Mapping.keeps(p, api, raw) })
	out := &placed{names: map[string]map[string]string{}}
	siteOf := map[string]string{} // own location → the site above it
	for _, r := range reads {
		type entry struct {
			raw       map[string]any
			own, name string
			loc       string
		}
		var ents []entry
		if r.raw {
			at := p.fields[r.path].over(api)
			for _, raw := range kept {
				own, name := p.placeKey(api, r.path, raw), str(lookup(raw, at))
				if at == nil {
					// REST gives a machine's cluster's location by its id alone: the name is in the list.
					name = locations[own].name
				}
				if own != "" && name != "" {
					ents = append(ents, entry{raw, own, name, own})
				}
			}
		} else {
			for {
				// missing is each location the search reached and the list doesn't have, with the devices below it.
				missing := map[string][]map[string]any{}
				var none []map[string]any
				ents = ents[:0]
				for _, raw := range kept {
					own := p.ownLocation(raw)
					loc, lacks := nearest(locations, own, r.ids)
					switch {
					case lacks != "" && r.helper:
					case lacks != "":
						missing[lacks] = append(missing[lacks], raw)
					case loc == "" || locations[loc].name == "":
						none = append(none, raw)
					default:
						ents = append(ents, entry{raw, own, locations[loc].name, loc})
					}
				}
				if len(missing) == 0 {
					if !r.helper {
						s.sayWithout(p, r.attr, r.path, none)
					}
					break
				}
				if err := s.askLocations(ctx, p, r.attr, missing, locations); err != nil {
					return nil, err
				}
			}
		}
		if r.attr == "location" && r.raw {
			// A device that sits directly at its site has no location inside it.
			ents = slices.DeleteFunc(ents, func(e entry) bool { return siteOf[e.own] == e.own })
		}
		if watched(r) {
			var got []nameAt
			for _, e := range ents {
				got = append(got, nameAt{e.name, e.loc})
			}
			if err := s.refuseShared(p, r, got, locations); err != nil {
				return nil, err
			}
		}
		found := map[string]string{}
		for _, e := range ents {
			found[e.own] = e.name
			if r.attr == "site" && !r.raw {
				siteOf[e.own] = e.loc
			}
		}
		if !r.helper {
			out.names[r.attr] = found
		}
	}
	return out, nil
}

// watched is whether the attribute r fills must not be a name that two places share: the site, and any attribute that reads the
// location type Site.
func watched(r placeRead) bool {
	name, _ := typeOf(r.path)
	return !r.helper && (r.attr == "site" || name == "Site")
}

// nameAt is a name a device got, and the id of the location it came from.
type nameAt struct{ name, id string }

// allLocations is every location the token sees.
func (s *Source) allLocations(ctx context.Context) (map[string]location, error) {
	list, _, err := s.c.restAll(ctx, restList{path: "/api/dcim/locations/", one: "location", many: "locations"}, s.cfg.PageSize)
	if err != nil {
		return nil, err
	}
	locations := make(map[string]location, len(list))
	locationsOf(list, locations)
	return locations, nil
}

// refuseShared is the error for a name that the devices get for r, and that more than one location of the type has, or, where the
// locations are not listed (NetBox's location.slug), that more than one of the devices' own locations has.
func (s *Source) refuseShared(p Profile, r placeRead, got []nameAt, locations map[string]location) error {
	have := map[string]map[string]bool{} // name → ids
	for _, g := range got {
		have[g.name] = map[string]bool{g.id: true}
	}
	if locations != nil {
		for id, l := range locations {
			if have[l.name] != nil && (r.raw || r.ids[l.typ]) {
				have[l.name][id] = true
			}
		}
	} else {
		for _, g := range got {
			have[g.name][g.id] = true
		}
	}
	var shared []string
	for name, ids := range have {
		if len(ids) > 1 {
			shared = append(shared, name)
		}
	}
	if len(shared) == 0 {
		return nil
	}
	slices.Sort(shared)
	var lines []string
	for _, name := range shared[:min(len(shared), 3)] {
		var where []string
		hows := map[string]string{}
		count := map[string]int{}
		for _, id := range sortedKeys(have[name]) {
			if l, ok := locations[id]; ok {
				hows[id] = l.how(locations)
			}
			count[hows[id]]++
		}
		for _, id := range sortedKeys(have[name]) {
			// Two places in one parent, or none known: the id is what tells them apart.
			if how := hows[id]; how != "" && count[how] == 1 {
				where = append(where, how)
			} else if how != "" {
				where = append(where, how+", id "+printable(id))
			} else {
				where = append(where, "id "+printable(id))
			}
		}
		slices.Sort(where)
		text := strings.Join(where[:min(len(where), 3)], ", ")
		if more := len(where) - 3; more > 0 {
			text += fmt.Sprintf(" and %d more", more)
		}
		lines = append(lines, fmt.Sprintf("%s (%d places: %s)", strconv.Quote(printable(name)), len(where), text))
	}
	list := strings.Join(lines, "; ")
	if more := len(shared) - 3; more > 0 {
		list += fmt.Sprintf("; and %d more names", more)
	}
	var fix string
	switch {
	case p.Product == "netbox" && r.raw:
		fix = fmt.Sprintf("In NetBox, rename the locations so that no two have one slug, or write `%s: site.slug` in map in port49-inventory.yaml to read the site instead of the location", r.attr)
	case p.Product == "netbox":
		fix = "In NetBox, rename all but one of them"
	case r.raw:
		fix = fmt.Sprintf("In Nautobot, rename all but one of them, or write `%s: location_type.<type>` in map in port49-inventory.yaml, where <type> is the location type of your sites", r.attr)
	default:
		fix = "In Nautobot, rename all but one of them. If another location type is your site, write `" + r.attr + ": location_type.<type>` in map in port49-inventory.yaml"
	}
	return fmt.Errorf("map.%s: the %s of more than one place in %s is the same, %s, so port49 can't tell which one a device is in, "+
		"and this sync changed nothing. %s.%s", r.attr, nameWord(r.path), productName(p.Product), list, fix, stillWorks(p))
}

// nameWord is what a path's value is called in a line.
func nameWord(path string) string {
	if path == "location.slug" {
		return "slug"
	}
	return "name"
}

// how is where l is, as a line says it to tell it from a place of its name.
func (l location) how(locations map[string]location) string {
	if l.parent == "" {
		return "at the top"
	}
	if up, ok := locations[l.parent]; ok {
		return "in " + printable(up.name)
	}
	return ""
}

// nearest is the id of the first location of one of types, from id upwards, or the id of one on the way that isn't in
// locations. Both are "" if there is none. No types is every type: the location itself. Locations that name each other as
// parent end the search.
func nearest(locations map[string]location, id string, types map[string]bool) (found, missing string) {
	for been := map[string]bool{}; id != "" && !been[id]; {
		been[id] = true
		l, ok := locations[id]
		if !ok {
			return "", id
		}
		if types == nil || types[l.typ] {
			return id, ""
		}
		id = l.parent
	}
	return "", ""
}

// askLocations adds the locations in missing to locations, asked for by their ids: they were made after the list was
// read. One that REST doesn't give is one the token can't see, which is the error.
func (s *Source) askLocations(ctx context.Context, p Profile, attr string, missing map[string][]map[string]any, locations map[string]location) error {
	for ids := range slices.Chunk(sortedKeys(missing), p.idsPerRequest) {
		_, got, err := s.c.restListAt(ctx, "/api/dcim/locations/", url.Values{"id": ids, "limit": {strconv.Itoa(p.idsPerRequest)}})
		if err != nil {
			return err
		}
		locationsOf(got, locations)
		var below []map[string]any
		for _, id := range ids {
			if _, ok := locations[id]; !ok {
				below = append(below, missing[id]...)
			}
		}
		if len(below) > 0 {
			return fmt.Errorf("the token can't see a location above %s, so port49 can't tell the %s there, and this "+
				"sync changed nothing. In %s, give the token's user view permission on dcim.location, for every location.%s",
				devicesText(p, below, len(below)), attr, productName(p.Product), stillWorks(p))
		}
	}
	return nil
}

// withoutChanged is the key a line about the devices without a value for attr is said under, forgotten if they are others
// than when last said.
func (s *Source) withoutChanged(attr string, devs []map[string]any) string {
	key, names := "without "+attr, strings.Join(safeNames(devs), " ")
	s.mu.Lock()
	changed := s.without[attr] != names
	if s.without == nil {
		s.without = map[string]string{}
	}
	s.without[attr] = names
	s.mu.Unlock()
	if changed {
		s.forget(key)
	}
	return key
}

// sayWithout says how many devices have no location of the type path names, when they are others than when last said.
func (s *Source) sayWithout(p Profile, attr, path string, devs []map[string]any) {
	key := s.withoutChanged(attr, devs)
	if len(devs) == 0 {
		return
	}
	have, them := "have", "them"
	if len(devs) == 1 {
		have, them = "has", "it"
	}
	name, _ := typeOf(path)
	s.noteAs(key, fmt.Sprintf("%s %s no location of the type %s above it, so %s is not set there, and a policy scope's "+
		"on_missing decides about %s", devicesText(p, devs, len(devs)), have, strconv.Quote(name), attr, them))
}

// someOf is names as a list, cut after ten.
func someOf(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	text := strings.Join(names[:min(len(names), 10)], ", ")
	if more := len(names) - 10; more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	return text
}

// sayUnknownFields says each custom field the map names that no device has. Every release gives a field that exists on
// every device, empty or not (L99), so its key is wrong, or it isn't a field of devices.
func (s *Source) sayUnknownFields(p Profile, api string, raws []map[string]any) {
	mp, where := s.cfg.Mapping.mapOf(p), "Name"
	if p.Product == "nautobot" {
		where = "Key"
	}
	for _, attr := range sortedKeys(mp) {
		if !customKey.MatchString(mp[attr]) || len(raws) == 0 {
			continue
		}
		key, note := strings.TrimPrefix(mp[attr], "custom_fields."), "unknown field "+attr
		if slices.ContainsFunc(raws, func(raw map[string]any) bool {
			_, ok := asMap(lookup(raw, p.customFields.over(api)))[key]
			return ok
		}) {
			s.forget(note)
			continue
		}
		s.noteAs(note, fmt.Sprintf("no %s has a custom field %s, so the attribute %s is never set there. Compare map.%[3]s in "+
			"port49-inventory.yaml with the field's %s in %s, which is not its label, and check that the field is for %s",
			p.kind().one, key, attr, where, productName(p.Product), p.kind().many))
	}
}
