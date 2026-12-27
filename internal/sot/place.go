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

// sharedName is one name that some location has among the devices and machines of a source, and the places that have it.
type sharedName struct {
	// ids is each location of that name, with how it differs from the others ("in Building A"), "" if that isn't known.
	ids       map[string]string
	devs, vms []map[string]any
}

// seenNames is, by attribute, each name a place gave to a device or machine of the source, and whose it is.
type nameSet map[string]*sharedName

type seenNames map[string]nameSet

func (s seenNames) clone() seenNames {
	out := seenNames{}
	for attr, names := range s {
		out[attr] = nameSet{}
		for name, n := range names {
			out[attr][name] = &sharedName{ids: maps.Clone(n.ids), devs: slices.Clone(n.devs), vms: slices.Clone(n.vms)}
		}
	}
	return out
}

// shared is the names that two or more locations have.
func (n nameSet) shared() []string {
	var out []string
	for name, s := range n {
		if len(s.ids) > 1 {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// noTypeSite is the key the line about a Nautobot without the type Site is said under.
func noTypeSite(attr string) string { return "no location type for " + attr }

// places is, for each location_type path and each location.name in the map, the name each device location has for it: path →
// the id of the device's own location → name. A name that two or more locations have, among these devices and prior (the
// devices the source read before its machines), is given to none. The lists of types and locations are read once, only
// if the map names a type, and after the devices, so a location that is missing is asked for by its id before the token is
// said not to see it. location.name needs no list, unless two places share a name and the line should say how they differ.
func (s *Source) places(ctx context.Context, p Profile, api string, raws []map[string]any, prior seenNames) (map[string]map[string]string, map[string]map[string]bool, seenNames, error) {
	mp := s.cfg.Mapping.mapOf(p)
	var reads []placeRead
	for _, attr := range sortedKeys(mp) {
		if _, ok := typeOf(mp[attr]); ok {
			reads = append(reads, placeRead{attr: attr, path: mp[attr]})
		} else if mp[attr] == "location.name" && p.locations {
			reads = append(reads, placeRead{attr: attr, path: mp[attr], raw: true})
		}
	}
	if len(reads) == 0 {
		return nil, nil, nil, nil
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
	if i := slices.IndexFunc(reads, func(r placeRead) bool { return !r.raw }); i >= 0 {
		types, _, err := s.c.restAll(ctx, restList{path: "/api/dcim/location-types/", one: "location type", many: "location types"}, s.cfg.PageSize)
		if err != nil {
			return nil, nil, nil, err
		}
		if len(types) == 0 {
			return nil, nil, nil, fmt.Errorf("map.%s: the token sees no location type in %s, so this sync changed nothing. In %[2]s, give "+
				"the token's user view permission on dcim.locationtype. If %[2]s has none, map site to a custom field or to "+
				"location.name", reads[i].attr, productName(p.Product))
		}
		for i := range reads {
			r := &reads[i]
			if r.raw {
				continue
			}
			name, _ := typeOf(r.path)
			r.ids = map[string]bool{}
			names := map[string]bool{}
			for _, t := range types {
				names[printable(str(t["name"]))] = true
				if str(t["name"]) == name {
					r.ids[keyOf(t, "id")] = true
				}
			}
			if len(r.ids) > 0 {
				s.forget(noTypeSite(r.attr))
				continue
			}
			if _, written := s.cfg.Mapping.Map[r.attr]; written {
				return nil, nil, nil, fmt.Errorf("map.%s: %s has no location type %s, so this sync changed nothing. The token can see %s. "+
					"Correct map in port49-inventory.yaml, in the same upper and lower case, and restart port49-inventory. If the "+
					"type is there, give the token's user view permission on dcim.locationtype", r.attr, productName(p.Product),
					strconv.Quote(name), someOf(sortedKeys(names)))
			}
			// The built-in site: this Nautobot has no site, so the nearest place of any type is the device's own.
			r.ids, r.any = nil, true
			s.noteAs(noTypeSite(r.attr), fmt.Sprintf("this %s has no location type %s (it has %s), so %s is the name of the device's own "+
				"location. To read the site above a room, add a location type %[2]s in %[1]s, or map %[4]s to another type",
				productName(p.Product), strconv.Quote(name), someOf(sortedKeys(names)), r.attr))
		}
		list, _, err := s.c.restAll(ctx, restList{path: "/api/dcim/locations/", one: "location", many: "locations"}, s.cfg.PageSize)
		if err != nil {
			return nil, nil, nil, err
		}
		locations = make(map[string]location, len(list))
		locationsOf(list, locations)
	}

	kept := slices.DeleteFunc(slices.Clone(raws), func(raw map[string]any) bool { return !s.cfg.Mapping.keeps(p, api, raw) })
	loaded := locations != nil
	known := func(ctx context.Context) map[string]location {
		if !loaded {
			loaded = true
			if list, _, err := s.c.restAll(ctx, restList{path: "/api/dcim/locations/", one: "location", many: "locations"}, s.cfg.PageSize); err == nil {
				locations = make(map[string]location, len(list))
				locationsOf(list, locations)
			}
		}
		return locations
	}
	seen := prior.clone()
	out, dropped := map[string]map[string]string{}, map[string]map[string]bool{}
	siteOf := map[string]string{} // own location → the site above it, of devices that have one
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
					name = known(ctx)[own].name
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
					return nil, nil, nil, err
				}
			}
		}
		found, lost := map[string]string{}, map[string]bool{}
		if r.attr == "location" && r.raw {
			// A device that sits directly at its site has no location inside it.
			ents = slices.DeleteFunc(ents, func(e entry) bool { return siteOf[e.own] == e.own })
		}
		if r.attr != "site" {
			// Only the site must be one place: a policy can say site with location, and "Room 1" is a room in many.
			for _, e := range ents {
				found[e.own] = e.name
			}
			out[r.attr], dropped[r.attr] = found, lost
			continue
		}
		if seen[r.attr] == nil {
			seen[r.attr] = nameSet{}
		}
		names := seen[r.attr]
		for _, e := range ents {
			n := names[e.name]
			if n == nil {
				n = &sharedName{ids: map[string]string{}}
				names[e.name] = n
			}
			n.ids[e.loc] = ""
			if p.machines {
				n.vms = append(n.vms, e.raw)
			} else {
				n.devs = append(n.devs, e.raw)
			}
		}
		for _, e := range ents {
			if !r.raw {
				siteOf[e.own] = e.loc // also when its name is shared: it is still the device's site
			}
			if len(names[e.name].ids) == 1 {
				found[e.own] = e.name
			} else {
				lost[e.own] = true
			}
		}
		for _, name := range names.shared() {
			for id, how := range names[name].ids {
				if l, ok := known(ctx)[id]; how == "" && ok {
					names[name].ids[id] = l.how(locations)
				}
			}
		}
		out[r.attr], dropped[r.attr] = found, lost
	}
	out[siteKey] = siteOf
	return out, dropped, seen, nil
}

// siteKey is where places leaves each own location's site, by id, in the map it returns: not an attribute's name.
const siteKey = "\x00site"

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

// maxSharedSaid is the most shared names one change says one by one.
const maxSharedSaid = 10

// sharedState is what was last said about the names an attribute can't take: what they were, and a hash of the places and
// devices, so that a change in either is said and a sync that changes nothing is not.
type sharedState struct {
	sig   string
	names []string
}

// sayShared says each name that two or more locations have, when they or their devices are not what was last said, and each
// that is not shared any longer. A sync that changes nothing says nothing.
func (s *Source) sayShared(p Profile, seen seenNames) {
	s.mu.Lock()
	attrs := sortedKeys(s.shared)
	s.mu.Unlock()
	for attr := range seen {
		if !slices.Contains(attrs, attr) {
			attrs = append(attrs, attr)
		}
	}
	slices.Sort(attrs)
	for _, attr := range attrs {
		names := seen[attr].shared()
		h := sha256.New()
		for _, name := range names {
			n := seen[attr][name]
			fmt.Fprintf(h, "%q", name)
			for _, id := range sortedKeys(n.ids) {
				fmt.Fprintf(h, "|%s", id)
			}
			for _, list := range [][]map[string]any{n.devs, n.vms} {
				for _, d := range list {
					fmt.Fprintf(h, "|%s", keyOf(d, "id"))
				}
				fmt.Fprint(h, "/")
			}
		}
		now := sharedState{sig: hex.EncodeToString(h.Sum(nil)), names: names}
		s.mu.Lock()
		old := s.shared[attr]
		if len(names) == 0 {
			delete(s.shared, attr)
		} else {
			if s.shared == nil {
				s.shared = map[string]sharedState{}
			}
			s.shared[attr] = now
		}
		s.mu.Unlock()
		if len(names) > 0 && old.sig == now.sig {
			continue
		}
		var lines []string
		for _, name := range names {
			lines = append(lines, sharedLine(p, attr, name, seen[attr][name]))
		}
		for _, name := range old.names {
			if !slices.Contains(names, name) {
				lines = append(lines, fmt.Sprintf("the name %s is no longer used by more than one location, so %s is set on its devices again",
					strconv.Quote(printable(name)), attr))
			}
		}
		for i, line := range lines {
			if i == maxSharedSaid {
				s.say(fmt.Sprintf("and %d more names are shared by locations, so %s is not set on their devices either", len(lines)-i, attr))
				break
			}
			s.say(line)
		}
	}
}

// say says text, once for each time it is called.
func (s *Source) say(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintf(s.cfg.Log, "port49-inventory: source %s: %s\n", s.cfg.Name, text)
}

// sharedLine is what is said of one shared name: which places have it, which devices lose the attribute, and what to do.
func sharedLine(p Profile, attr, name string, n *sharedName) string {
	var how []string
	count := map[string]int{}
	for _, d := range n.ids {
		count[d]++
	}
	withID := false
	for _, id := range sortedKeys(n.ids) {
		d := n.ids[id]
		switch {
		case d == "":
			how = append(how, "one with id "+printable(id))
			withID = true
		case count[d] > 1:
			how = append(how, "one "+d+", id "+printable(id))
			withID = true
		default:
			how = append(how, "one "+d)
		}
	}
	slices.Sort(how)
	sep := ", "
	if withID {
		sep = "; "
	}
	text := strings.Join(how[:min(len(how), 3)], sep)
	if more := len(how) - 3; more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	var who []string
	if len(n.devs) > 0 {
		who = append(who, devicesText(p, n.devs, len(n.devs)))
	}
	if len(n.vms) > 0 {
		who = append(who, devicesText(p.virtualMachines(), n.vms, len(n.vms)))
	}
	return fmt.Sprintf("the name %s is used by %d locations (%s), so %s is not set on %s, and a policy scope's on_missing decides about "+
		"them. Give the locations different names in %s", strconv.Quote(printable(name)), len(n.ids), text, attr,
		strings.Join(who, " and "), productName(p.Product))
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
		site := printable(siteName[k.site])
		if site == "" {
			site = "a site whose name is shared"
		}
		shown = append(shown, fmt.Sprintf("%s in %s (%s)", strconv.Quote(printable(k.name)), site, strings.Join(how, "; ")))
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
