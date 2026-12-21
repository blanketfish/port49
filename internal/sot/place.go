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

// places is, for each location_type path in the map, the name each device location has for it: path → the id of the
// device's own location → name. The lists are read only if the map names a type, and after the devices, so a location
// that is missing is asked for by its id before the token is said not to see it.
func (s *Source) places(ctx context.Context, p Profile, api string, raws []map[string]any) (map[string]map[string]string, error) {
	mp := s.cfg.Mapping.mapOf(p)
	var attrs []string
	for _, attr := range sortedKeys(mp) {
		if _, ok := typeOf(mp[attr]); ok {
			attrs = append(attrs, attr)
		}
	}
	if len(attrs) == 0 {
		return nil, nil
	}
	types, _, err := s.c.restAll(ctx, restList{path: "/api/dcim/location-types/", one: "location type", many: "location types"}, s.cfg.PageSize)
	if err != nil {
		return nil, err
	}
	wanted := map[string]map[string]bool{} // attr → the ids of the types of that name
	for _, attr := range attrs {
		name, _ := typeOf(mp[attr])
		ids, names := map[string]bool{}, map[string]bool{}
		for _, t := range types {
			names[printable(str(t["name"]))] = true
			if str(t["name"]) == name {
				ids[keyOf(t, "id")] = true
			}
		}
		if len(ids) == 0 {
			return nil, fmt.Errorf("map.%s: %s has no location type %s, so this sync changed nothing. The token can see %s. "+
				"Correct map in port49-inventory.yaml, in the same upper and lower case, and restart port49-inventory. If the "+
				"type is there, give the token's user view permission on dcim.locationtype", attr, productName(p.Product),
				strconv.Quote(name), someOf(sortedKeys(names)))
		}
		wanted[attr] = ids
	}
	list, _, err := s.c.restAll(ctx, restList{path: "/api/dcim/locations/", one: "location", many: "locations"}, s.cfg.PageSize)
	if err != nil {
		return nil, err
	}
	locations := make(map[string]location, len(list))
	locationsOf(list, locations)

	kept := slices.DeleteFunc(slices.Clone(raws), func(raw map[string]any) bool { return !s.cfg.Mapping.keeps(p, api, raw) })
	out := map[string]map[string]string{}
	for _, attr := range attrs {
		found := map[string]string{}
		for {
			// missing is each location the search reached and the list doesn't have, with the devices below it.
			missing := map[string][]map[string]any{}
			var none []map[string]any
			for _, raw := range kept {
				own := p.ownLocation(raw)
				name, lacks := nearest(locations, own, wanted[attr])
				switch {
				case lacks != "":
					missing[lacks] = append(missing[lacks], raw)
				case name == "":
					none = append(none, raw)
				default:
					found[own] = name
				}
			}
			if len(missing) == 0 {
				s.sayWithout(p, attr, mp[attr], none)
				break
			}
			if err := s.askLocations(ctx, p, attr, missing, locations); err != nil {
				return nil, err
			}
		}
		out[mp[attr]] = found
	}
	return out, nil
}

// nearest is the name of the first location of one of types, from id upwards, or the id of one on the way that isn't in
// locations. Both are "" if there is none. Locations that name each other as parent end the search.
func nearest(locations map[string]location, id string, types map[string]bool) (name, missing string) {
	for been := map[string]bool{}; id != "" && !been[id]; {
		been[id] = true
		l, ok := locations[id]
		if !ok {
			return "", id
		}
		if types[l.typ] {
			return l.name, ""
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
			product := productName(p.Product)
			return fmt.Errorf("the token can't see a location above %s, so port49 can't tell the %s there, and this "+
				"sync changed nothing. A device removed from %s also stays in port49 until this is fixed. In %[3]s, give the "+
				"token's user view permission on dcim.location, for every location", devicesText(p, below, len(below)),
				attr, product)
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
