package sot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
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
	// ids is the ids of the location types of that name; any is the built-in site on a Nautobot that has no type named Site,
	// which is the device's own location.
	ids map[string]bool
	any bool
}

// noTypeSite is the key the line about a Nautobot without the type Site is said under.
func noTypeSite(attr string) string { return "no location type for " + attr }

// placed is what places found: by attribute, the name each device's own location has for it, and, for the repeated-room line,
// the id of the site above each own location and of the location that gave the value of location.
type placed struct {
	names     map[string]map[string]string
	site, loc map[string]string
	locations map[string]location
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
	s.forgetTypes(mp)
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
	var typeIDs map[string]bool
	needList := slices.ContainsFunc(reads, func(r placeRead) bool {
		return p.locations && (!r.raw || watched(r) || p.fields[r.path].over(api) == nil)
	})
	if i := slices.IndexFunc(reads, func(r placeRead) bool { return !r.raw }); i >= 0 {
		types, _, err := s.c.restAll(ctx, restList{path: "/api/dcim/location-types/", one: "location type", many: "location types"}, s.cfg.PageSize)
		if err != nil {
			return nil, err
		}
		if len(types) == 0 {
			return nil, fmt.Errorf("map.%s: the token sees no location type in %s, so this sync changed nothing. In %[2]s, give "+
				"the token's user view permission on dcim.locationtype. If %[2]s has none, map site to a custom field or to "+
				"location.name", reads[i].attr, productName(p.Product))
		}
		typeIDs = map[string]bool{}
		names := map[string]bool{}
		for _, t := range types {
			typeIDs[keyOf(t, "id")] = true
			names[printable(str(t["name"]))] = true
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
			if len(r.ids) > 0 {
				s.forget(noTypeSite(r.attr))
				s.typeSeen(r.attr, name)
				continue
			}
			if _, written := s.cfg.Mapping.Map[r.attr]; written {
				return nil, fmt.Errorf("map.%s: %s has no location type %s, so this sync changed nothing. The token can see %s. "+
					"Correct map in port49-inventory.yaml, in the same upper and lower case, and restart port49-inventory. If the "+
					"type is there, give the token's user view permission on dcim.locationtype", r.attr, productName(p.Product),
					strconv.Quote(name), someOf(sortedKeys(names)))
			}
			if s.typeSeen(r.attr, "") == name {
				return nil, fmt.Errorf("map.%s: this sync can't see the location type %s that it saw before, so it changed nothing and "+
					"every device keeps the access it had. The token can see %s. If the type was renamed or removed in %s, undo that; "+
					"if the token lost its permission, give its user view permission on dcim.locationtype. If %[4]s really has no such "+
					"type now, write %[1]s in map in port49-inventory.yaml, such as %[1]s: location.name, and restart port49-inventory; the "+
					"next sync that works forgets the type", r.attr, strconv.Quote(name), someOf(sortedKeys(names)), productName(p.Product))
			}
			if s.typeLost() {
				return nil, fmt.Errorf("map.%s: %s has no location type %s, and port49 can't tell whether it had one before, because "+
					"place_types.json in state_dir is missing or can't be read. So this sync changed nothing and every device keeps the "+
					"access it had: reading %[1]s as the device's own location could give a room a site's name. If %[2]s really never had "+
					"the type, write %[1]s in map in port49-inventory.yaml, such as %[1]s: location.name; if the file was lost, restore it",
					r.attr, productName(p.Product), strconv.Quote(name))
			}
			// The built-in site: this Nautobot has no site, so the nearest place of any type is the device's own.
			r.ids, r.any = nil, true
			s.noteAs(noTypeSite(r.attr), fmt.Sprintf("this %s has no location type %s (it has %s), so %s is the name of the device's own "+
				"location. To read the site above a room, add a location type %[2]s in %[1]s, or map %[4]s to another type",
				productName(p.Product), strconv.Quote(name), someOf(sortedKeys(names)), r.attr))
		}
	}
	if needList {
		var err error
		if locations, err = s.allLocations(ctx); err != nil {
			return nil, err
		}
		if typeIDs != nil {
			// A type the list of types doesn't have is one the token can't see: the site would then fall to a place of another kind.
			var hidden int
			for _, l := range locations {
				if l.typ != "" && !typeIDs[l.typ] {
					hidden++
				}
			}
			if hidden > 0 {
				return nil, fmt.Errorf("the token can't see the type of %d of the locations in %s, so port49 can't tell the sites from the "+
					"rooms and this sync changed nothing. In %[2]s, give the token's user view permission on dcim.locationtype, "+
					"for every type", hidden, productName(p.Product))
			}
		}
	}

	kept := slices.DeleteFunc(slices.Clone(raws), func(raw map[string]any) bool { return !s.cfg.Mapping.keeps(p, api, raw) })
	out := &placed{names: map[string]map[string]string{}, site: map[string]string{}, loc: map[string]string{}, locations: locations}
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
					case lacks != "":
						missing[lacks] = append(missing[lacks], raw)
					case loc == "" || locations[loc].name == "":
						none = append(none, raw)
					default:
						ents = append(ents, entry{raw, own, locations[loc].name, loc})
					}
				}
				if len(missing) == 0 {
					if !r.any {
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
			ents = slices.DeleteFunc(ents, func(e entry) bool { return out.site[e.own] == e.own })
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
			switch {
			case r.attr == "site" && !r.raw:
				out.site[e.own] = e.loc
			case r.attr == "location":
				out.loc[e.own] = e.loc
			}
		}
		out.names[r.attr] = found
	}
	return out, nil
}

// watched is whether the attribute r fills must not be a name that two places share: the site, and any attribute that reads the
// location type Site.
func watched(r placeRead) bool {
	name, _ := typeOf(r.path)
	return r.attr == "site" || name == "Site"
}

// id is the id of the location that gave the value of location to the device whose own location is own.
func (pl *placed) id(own string) string {
	if id, ok := pl.loc[own]; ok {
		return id
	}
	return own
}

// nameAt is a name a device got, and the id of the location it came from.
type nameAt struct{ name, id string }

// typeSeen remembers that attr was read from the location type name, or, with no name, says which type it was last read from.
func (s *Source) typeSeen(attr, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if name != "" {
		if s.typed == nil {
			s.typed = map[string]string{}
		}
		s.typed[attr] = name
	}
	return s.typed[attr]
}

// typeLost is whether what was kept of the types can't be told.
func (s *Source) typeLost() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.typedLost
}

// forgetTypes drops the memory of an attribute that map no longer reads from a location type: written another way, it is no
// longer a site read from a type, and a type that is gone then stops no sync.
func (s *Source) forgetTypes(mp map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for attr := range s.typed {
		if _, ok := typeOf(mp[attr]); !ok {
			delete(s.typed, attr)
		}
	}
}

// SiteTypes gives the source what the service kept with the published list: by attribute, the type it was read from. known is false
// when that can't be told (the file is missing beside a published list, or unreadable): a Nautobot with no type Site then stops the
// sync, since it may be one whose type was just renamed.
func (s *Source) SiteTypes(seen map[string]string, known bool) {
	for _, src := range []*Source{s, s.machines} {
		if src == nil {
			continue
		}
		src.mu.Lock()
		src.typed, src.typedLost = maps.Clone(seen), !known
		if src.typed == nil {
			src.typed = map[string]string{}
		}
		src.mu.Unlock()
	}
}

// TypesSeen is, by attribute, the type it was read from in the last read, for the service to keep.
func (s *Source) TypesSeen() map[string]string {
	out := map[string]string{}
	for _, src := range []*Source{s, s.machines} {
		if src == nil {
			continue
		}
		src.mu.Lock()
		maps.Copy(out, src.typed)
		src.mu.Unlock()
	}
	return out
}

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
			if have[l.name] != nil && (r.any || r.raw || r.ids[l.typ]) {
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
	return fmt.Errorf("map.%s: the %s of more than one place in %s is the same, %s, so port49 can't tell which one a device is in, "+
		"and this sync changed nothing, so nobody gains or loses access. In %[3]s, rename all but one of them, or map %[1]s to "+
		"another location type in port49-inventory.yaml", r.attr, nameWord(r.path), productName(p.Product), list)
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

// say says text, once for each time it is called.
func (s *Source) say(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintf(s.cfg.Log, "port49-inventory: source %s: %s\n", s.cfg.Name, text)
}

// sharedState is what was last said about the location names that repeat inside a site: a hash of the places, and one entry
// for each name.
type sharedState struct {
	sig   string
	names []string
}

// placeUse is where a device is, for the line about names that two places inside one site have.
type placeUse struct {
	// site is the site's name, "" for none, and siteID what tells it from another site of its name, "" where its name is that.
	site, siteID, name, id string
}

// sayRepeats says, in one line, the location names that more than one place has inside one site. The location may repeat, and a
// policy can still tell the places apart by what is above them, so nothing is unset: the line is for the one who writes a scope on
// location and finds that it covers both. It is said when the names change, not on a sync that changes nothing.
func (s *Source) sayRepeats(ctx context.Context, p Profile, uses []placeUse) {
	if p.machines {
		return
	}
	type key struct{ site, name string }
	siteName := map[string]string{}
	ids := map[key]map[string]bool{}
	for _, u := range uses {
		if u.site == "" && u.siteID == "" {
			continue // a device with no site above it is in no site
		}
		k := key{u.siteID, u.name}
		if u.siteID == "" {
			k.site = u.site
		}
		siteName[k.site] = u.site
		if ids[k] == nil {
			ids[k] = map[string]bool{}
		}
		ids[k][u.id] = true
	}
	var repeated []key
	for k, set := range ids {
		if len(set) > 1 {
			repeated = append(repeated, k)
		}
	}
	slices.SortFunc(repeated, func(a, b key) int { return strings.Compare(a.site+"\x00"+a.name, b.site+"\x00"+b.name) })
	h := sha256.New()
	for _, k := range repeated {
		fmt.Fprintf(h, "%q %q", k.site, k.name)
		for _, id := range sortedKeys(ids[k]) {
			fmt.Fprintf(h, " %s", id)
		}
	}
	now := hex.EncodeToString(h.Sum(nil))
	s.mu.Lock()
	was := s.inSite
	s.inSite = sharedState{sig: now, names: make([]string, len(repeated))}
	if len(repeated) == 0 {
		s.inSite = sharedState{}
	}
	s.mu.Unlock()
	if was.sig == s.inSite.sig {
		return
	}
	if len(repeated) == 0 {
		s.say("no location name is used by more than one place inside one site now")
		return
	}
	var locations map[string]location
	if list, _, err := s.c.restAll(ctx, restList{path: "/api/dcim/locations/", one: "location", many: "locations"}, s.cfg.PageSize); err == nil {
		locations = make(map[string]location, len(list))
		locationsOf(list, locations)
	}
	var shown []string
	for _, k := range repeated[:min(len(repeated), 3)] {
		var how []string
		for _, id := range sortedKeys(ids[k]) {
			d := locations[id].how(locations)
			if d == "" {
				d = "id " + printable(id)
			}
			how = append(how, d)
		}
		slices.Sort(how)
		extra := ""
		if more := len(how) - 3; more > 0 {
			how, extra = how[:3], fmt.Sprintf(" and %d more", more)
		}
		shown = append(shown, fmt.Sprintf("%s in %s (%s%s)", strconv.Quote(printable(k.name)), printable(siteName[k.site]),
			strings.Join(how, "; "), extra))
	}
	text := strings.Join(shown, ", ")
	if more := len(repeated) - len(shown); more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	advice := "If a policy needs to tell them apart, map an attribute to a custom field that does"
	if p.Product == "nautobot" {
		advice = "If a policy needs to tell them apart, add building: location_type.Building to map, with the type of the level that differs"
	}
	names := fmt.Sprintf("%d location names are", len(repeated))
	if len(repeated) == 1 {
		names = "1 location name is"
	}
	s.say(fmt.Sprintf("%s used by more than one place inside one site, so a scope that matches location covers all of them: %s. %s",
		names, text, advice))
}
