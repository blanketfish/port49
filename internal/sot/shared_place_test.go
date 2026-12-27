package sot

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// The fixtures hold seven locations: emea (Region), dc1 and dc2 (Site, both in emea), Building A and B (one in each site) and a
// Room 1 in each building. leaf-01, leaf-02 and pdu-01 are in dc1, region-a in emea, room-a and room-b in the two rooms.

func builtIn(stack string) Mapping {
	return Mapping{Map: map[string]string{"platform": "platform.name"}, Addresses: Addresses{Primary: true}}
}

// locationNamed is the recorded location called name, the first of them.
func locationNamed(t *testing.T, f *recordedFields, name string) map[string]any {
	t.Helper()
	i := slices.IndexFunc(f.locations, func(o map[string]any) bool { return o["name"] == name })
	if i < 0 {
		t.Fatalf("no location %s", name)
	}
	return f.locations[i]
}

// withoutSiteType is a Nautobot that never had the type Site: no such type, and what were sites are regions.
func withoutSiteType(t *testing.T, f *recordedFields) {
	t.Helper()
	var site, region any
	for _, ty := range f.types {
		switch ty["name"] {
		case "Site":
			site = ty["id"]
		case "Region":
			region = ty["id"]
		}
	}
	for _, l := range f.locations {
		if ty, ok := l["location_type"].(map[string]any); ok && ty["id"] == site {
			l["location_type"] = map[string]any{"id": region}
		}
	}
	f.types = drop(f.types, "Site")
}

// The built-in site on Nautobot is the site above the room, not the room. A device with no site above it has none: its own
// location's name could be that of a site, and would then give it that site's people.
func TestTheBuiltInSiteIsTheSiteAboveTheRoom(t *testing.T) {
	for _, stack := range []string{"nautobot-2", "nautobot-3"} {
		for _, api := range []string{"graphql", "rest"} {
			f := readFields(t, stack)
			src, out := f.source(t, api, 3, builtIn(stack))
			inv, err := src.Fetch(t.Context())
			if got := attribute(inv, "site"); err != nil || got != "leaf-01=dc1 leaf-02=dc1 pdu-01=dc1 region-a= room-a=dc1 room-b=dc2" {
				t.Errorf("%s %s: %q, %v", stack, api, got, err)
			}
			if !strings.Contains(out.String(), "1 device (region-a) has no location of the type \"Site\" above it, so site is not set there") ||
				strings.Contains(out.String(), "no location type") {
				t.Errorf("%s %s: said %q", stack, api, out)
			}
		}
	}
}

// A region that is named as a site is still no site: the device in it gets nothing, and the real site keeps its name.
func TestADeviceWithoutASiteIsNotGivenItsLocationsName(t *testing.T) {
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		locationNamed(t, f, "emea")["name"] = "dc1"
		for _, l := range [][]map[string]any{f.graphql, f.rest, f.depth1} {
			for _, d := range l {
				if d["name"] == "region-a" {
					d["location"].(map[string]any)["name"] = "dc1"
				}
			}
		}
		src, _ := f.source(t, api, 50, builtIn("nautobot-2"))
		inv, err := src.Fetch(t.Context())
		if got := attribute(inv, "site"); err != nil || got != "leaf-01=dc1 leaf-02=dc1 pdu-01=dc1 region-a= room-a=dc1 room-b=dc2" {
			t.Errorf("%s: %q, %v", api, got, err)
		}
	}
}

// Two sites of one name stop the sync, whatever the token sees, with the name, both places and what to do. Nothing is read from it:
// the last good list stays in force. REST and GraphQL say the same.
func TestTwoSitesOfOneNameStopTheSync(t *testing.T) {
	var said []string
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		locationNamed(t, f, "dc2")["name"] = "dc1"
		src, _ := f.source(t, api, 3, builtIn(""))
		inv, err := src.Fetch(t.Context())
		if err == nil || len(inv.Devices) != 0 {
			t.Fatalf("%s: %d devices, %v", api, len(inv.Devices), err)
		}
		want(t, api, err, `map.site: the name of more than one place in Nautobot is the same, "dc1" (2 places: in emea, id `,
			"this sync changed nothing", "In Nautobot, rename all but one of them. If another location type is your site, write `site: location_type.<type>` in map",
			"so everyone on it keeps the access they have", "On a first install there is no list yet", "a device removed from Nautobot, such as a stolen one, stays in port49 until this is fixed")
		said = append(said, err.Error())
	}
	if said[0] != said[1] {
		t.Errorf("GraphQL and REST differ:\n%s\n%s", said[0], said[1])
	}
}

// A second site of the name with no device in it, and the first with none either, are still two sites: the name goes to neither.
// Else the second would take the first one's people and key when the devices of the first are filtered out.
func TestASiteWithNoDeviceCountsAsAPlace(t *testing.T) {
	f := readFields(t, "nautobot-2")
	locationNamed(t, f, "dc2")["name"] = "dc1"
	f.graphql, f.rest, f.depth1 = drop(f.graphql, "room-b"), drop(f.rest, "room-b"), drop(f.depth1, "room-b")
	for _, api := range []string{"graphql", "rest"} {
		src, _ := f.source(t, api, 50, builtIn(""))
		if _, err := fetch(src); err == nil {
			t.Errorf("%s: the second dc1 has no device, and the first one's devices would be given its name", api)
		}
	}
	// And the other way: the devices of the first are gone, those of the second stay.
	f = readFields(t, "nautobot-2")
	locationNamed(t, f, "dc2")["name"] = "dc1"
	for _, n := range []string{"leaf-01", "leaf-02", "pdu-01", "room-a"} {
		f.graphql, f.rest, f.depth1 = drop(f.graphql, n), drop(f.rest, n), drop(f.depth1, n)
	}
	src, _ := f.source(t, "graphql", 50, builtIn(""))
	if inv, err := src.Fetch(t.Context()); err == nil {
		t.Errorf("room-b is given %q", attribute(inv, "site"))
	}
}

// Rooms of one name are ordinary, and so is the same name in two sites; only what the site is built from can be shared.
func TestRoomsOfOneNameDoNotStopTheSync(t *testing.T) {
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		src, _ := f.source(t, api, 50, builtIn(""))
		if _, err := fetch(src); err != nil {
			t.Errorf("%s: %v", api, err)
		}
		// Not the site: an attribute other than site that reads the room.
		m := builtIn("")
		m.Map["room"] = "location_type.Room"
		src, _ = f.source(t, api, 50, m)
		if inv, err := src.Fetch(t.Context()); err != nil || attribute(inv, "room") != "leaf-01= leaf-02= pdu-01= region-a= room-a=Room 1 room-b=Room 1" {
			t.Errorf("%s: %v %q", api, err, attribute(inv, "room"))
		}
	}
}

// The site is built from whatever map says: a room by its type or its name, the device's own location, and any attribute that
// reads the type Site.
func TestEverySiteMappingIsJudgedByEveryLocation(t *testing.T) {
	for name, c := range map[string]struct {
		set  map[string]string
		edit func(*recordedFields)
		in   string
	}{
		"site is a room by type":     {map[string]string{"site": "location_type.Room"}, nil, `"Room 1" (2 places: in Building A, in Building B)`},
		"site is a location's name":  {map[string]string{"site": "location.name"}, nil, `"Room 1" (2 places: in Building A, in Building B)`},
		"another name for the sites": {map[string]string{"site": NoAttribute, "main_site": "location_type.Site"}, func(f *recordedFields) { locationNamed(t, f, "dc2")["name"] = "dc1" }, `"dc1" (2 places`},
	} {
		for _, api := range []string{"graphql", "rest"} {
			f := readFields(t, "nautobot-2")
			if c.edit != nil {
				c.edit(f)
			}
			m := builtIn("")
			for k, v := range c.set {
				m.Map[k] = v
			}
			src, _ := f.source(t, api, 50, m)
			_, err := fetch(src)
			want(t, name+" "+api, err, c.in, "this sync changed nothing")
		}
	}
}

// A Nautobot with no location type Site stops the sync, on every read: nothing is read as the device's own location, whose name may
// be a site's. The message gives the line to write with this Nautobot's own types, and says what still works and what waits. The way out
// works: `site: location_type.<one of them>`, and `site: none` for someone who does not use site.
func TestWithoutATypeNamedSiteTheSyncStopsAndSaysWhatToWrite(t *testing.T) {
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		withoutSiteType(t, f)
		src, _ := f.source(t, api, 50, builtIn("nautobot-2"))
		inv, err := src.Fetch(t.Context())
		want(t, api, err, `map.site: Nautobot has no location type "Site" that the token sees, so port49 can't tell which location is a site, and this sync changed nothing`,
			"If the type was renamed in Nautobot, write its new name. If it is there and the token can't see it, give the token's user view permission on dcim.locationtype",
			"and there is nothing to write. Otherwise write `site: location_type.<type>` in map", "one of the types the token sees (Building, Region, Room)",
			"The list in force stays, so everyone on it keeps the access they have. New devices don't arrive, and a device removed from Nautobot, such as a stolen one, stays in port49 until this is fixed",
			"On a first install there is no list yet, and no device is served until this is fixed")
		if strings.Contains(err.Error(), "site: none") || strings.Contains(err.Error(), "location_type.Region") {
			t.Errorf("%s: the message offers none, or picks a type: %v", api, err)
		}
		if len(inv.Devices) != 0 || strings.Contains(err.Error(), "location.name") {
			t.Errorf("%d devices; the message advises location.name: %v", len(inv.Devices), err)
		}

		// The first line works, with the site above the room, and the second leaves site out.
		m := builtIn("nautobot-2")
		m.Map["site"] = "location_type.Region"
		src, _ = f.source(t, api, 50, m)
		if inv, err := src.Fetch(t.Context()); err != nil || attribute(inv, "site") != "leaf-01=dc1 leaf-02=dc1 pdu-01=dc1 region-a=emea room-a=dc1 room-b=dc2" {
			t.Errorf("%s: %q, %v", api, attribute(inv, "site"), err)
		}
		m.Map["site"] = NoAttribute
		src, _ = f.source(t, api, 50, m)
		inv, err = src.Fetch(t.Context())
		if err != nil || len(inv.Devices) == 0 || attribute(inv, "site") != "leaf-01= leaf-02= pdu-01= region-a= room-a= room-b=" {
			t.Errorf("%s: none: %q, %v", api, attribute(inv, "site"), err)
		}
	}

	// A type written in map that isn't there says the same, and a missing type that is only hidden says how to see it.
	f := readFields(t, "nautobot-2")
	withoutSiteType(t, f)
	m := builtIn("nautobot-2")
	m.Map["site"] = "location_type.Site"
	src, _ := f.source(t, "graphql", 50, m)
	_, err := fetch(src)
	want(t, "written", err, `map.site: Nautobot has no location type "Site" that the token sees, so this sync changed nothing`, "Building, Region, Room",
		"so everyone on it keeps the access they have", "On a first install there is no list yet")

	// An attribute of your own gets "remove the line": none is refused for it, and the service would not start.
	f = readFields(t, "nautobot-2")
	m = builtIn("nautobot-2")
	m.Map["building"] = "location_type.Building2"
	src, _ = f.source(t, "graphql", 50, m)
	_, err = fetch(src)
	want(t, "own", err, "map.building:", "Remove the line building: location_type.Building2 from map")
	if err != nil && strings.Contains(err.Error(), "building: none") {
		t.Errorf("the message offers none for an attribute of your own: %v", err)
	}
}

// A token that sees no location type at all stops the sync, whatever map says, and says which permission. The same for a token that
// sees only some types, none of them Site: the type may be there and hidden, and the message says so.
func TestATokenThatSeesNoLocationTypeStopsTheSync(t *testing.T) {
	for name, edit := range map[string]func(*recordedFields){
		"none given":    func(f *recordedFields) { f.types = nil },
		"none allowed":  func(f *recordedFields) { f.refused = []string{"/api/dcim/location-types/"} },
		"no locations":  func(f *recordedFields) { f.refused = []string{"/api/dcim/locations/"} },
		"locations 500": func(f *recordedFields) { f.failing = []string{"/api/dcim/locations/"} },
	} {
		f := readFields(t, "nautobot-2")
		edit(f)
		src, _ := f.source(t, "graphql", 50, builtIn("nautobot-2"))
		inv, err := src.Fetch(t.Context())
		if err == nil || len(inv.Devices) != 0 {
			t.Errorf("%s: %d devices, %v", name, len(inv.Devices), err)
			continue
		}
		if name == "none given" {
			want(t, name, err, "The token sees no location type at all. In Nautobot, give the token's user view permission on dcim.locationtype",
				"`site: none` in map", "so everyone on it keeps the access they have", "On a first install there is no list yet")
		}
	}
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		f.types = drop(f.types, "Site") // the sites' type is one the token can't see
		src, _ := f.source(t, api, 50, builtIn("nautobot-2"))
		inv, err := src.Fetch(t.Context())
		want(t, api, err, "If it is there and the token can't see it", "dcim.locationtype")
		if len(inv.Devices) != 0 {
			t.Errorf("%s: %d devices", api, len(inv.Devices))
		}
	}
}

// The locations are read once, and the types once.
func TestLocationsAreReadOnce(t *testing.T) {
	count := func(f *recordedFields, part string) int {
		n := 0
		for _, p := range f.asked {
			if strings.HasPrefix(p, part) && !strings.Contains(p, "id=") {
				n++
			}
		}
		return n
	}
	f := readFields(t, "nautobot-2")
	src, _ := f.source(t, "graphql", 3, builtIn("nautobot-2")) // three a page: seven locations take three requests
	if _, err := fetch(src); err != nil {
		t.Fatal(err)
	}
	if types, locs := count(f, "/api/dcim/location-types/"), count(f, "/api/dcim/locations/"); types != 2 || locs != 3 {
		t.Errorf("%d reads of types and %d of locations: %v", types, locs, f.asked)
	}
}

// REST gives a machine's location by id, so its name comes from the list, and a list that can't be read is no reason to leave the
// attribute unset: the sync stops.
func TestAFailedListOfLocationsStopsTheReadOfAMachinesLocation(t *testing.T) {
	f := readFields(t, "nautobot-2")
	f.only = tagged49()
	f.failing = []string{"/api/dcim/locations/"}
	m := vmMap("nautobot-2")
	m.Map["site"] = NoAttribute
	src, _ := f.source(t, "rest", 50, m)
	inv, err := src.Fetch(t.Context())
	if err == nil || len(inv.Devices) != 0 {
		t.Errorf("%d devices, %v", len(inv.Devices), err)
	}
}

// A machine's cluster is in a place too: a second site with the machine's site's name stops the sync, though no device is in it.
func TestASiteOfTheNameOfAMachinesSiteStopsTheSync(t *testing.T) {
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		f.only = tagged49()
		dc2 := locationNamed(t, f, "dc2")
		dc2["name"] = "dc1"
		f.graphql, f.rest, f.depth1 = drop(f.graphql, "room-b"), drop(f.rest, "room-b"), drop(f.depth1, "room-b")
		src, _ := f.source(t, api, 50, builtIn("nautobot-2"))
		_, err := fetch(src)
		want(t, api, err, `"dc1" (2 places`)
	}
}

// A line break in a name is not printed.
func TestNoPlaceNameIsSaidForADevicePrintedWithControlCharacters(t *testing.T) {
	f := readFields(t, "nautobot-2")
	for _, l := range f.locations {
		if l["name"] == "Room 1" {
			l["name"] = "Room\n1"
		}
	}
	src, _ := f.source(t, "graphql", 50, Mapping{Map: map[string]string{"platform": "platform.name", "site": "location_type.Room"},
		Addresses: Addresses{Primary: true}})
	_, err := fetch(src)
	if err == nil || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), "Room") {
		t.Errorf("%q", err)
	}
}

// asRecorded is m with the site written out as the built-in map read it when the lab runs a test replays were recorded, which
// have no list of location types. Recordings are not edited; this says what they were read with.
func asRecorded(product string, m Mapping) Mapping {
	out := maps.Clone(m.Map)
	if out == nil {
		out = map[string]string{}
	}
	if product == "netbox" {
		out["location"] = NoAttribute
		m.Map = out
		return m
	}
	if m.Map["site"] != "" {
		return m
	}
	out["site"] = NoAttribute
	m.Map = out
	return m
}

// location is the place inside the site, and may repeat: Room 1 in two sites is two rooms, and the policy adds site.
func TestTheBuiltInLocationIsThePlaceInsideTheSite(t *testing.T) {
	for _, stack := range []string{"nautobot-2", "nautobot-3"} {
		for _, api := range []string{"graphql", "rest"} {
			f := readFields(t, stack)
			src, out := f.source(t, api, 3, builtIn(stack))
			inv, err := src.Fetch(t.Context())
			// A device at its site has no location inside it; one with no site above it is in its own.
			if got := attribute(inv, "location"); err != nil ||
				got != "leaf-01= leaf-02= pdu-01= region-a=emea room-a=Room 1 room-b=Room 1" {
				t.Errorf("%s %s: %q, %v", stack, api, got, err)
			}
			if strings.Contains(out.String(), `"Room 1"`) {
				t.Errorf("%s %s: a repeated room is no fault of the site: %s", stack, api, out)
			}
		}
	}
}

// What a dry run's copy says goes to the log it was given, and the source itself says it again after.
func TestADryRunCopySaysItsNotesToItsOwnLog(t *testing.T) {
	f := readFields(t, "nautobot-2")
	src, out := f.source(t, "graphql", 50, builtIn("nautobot-2"))
	const said = `has no location of the type "Site" above it`
	var dry strings.Builder
	if _, err := src.Copy(&dry).Fetch(t.Context()); err != nil || out.Len() != 0 || !strings.Contains(dry.String(), said) {
		t.Fatalf("%v, source: %q, copy: %q", err, out, dry.String())
	}
	if _, err := fetch(src); err != nil || !strings.Contains(out.String(), said) {
		t.Errorf("%s", out)
	}
}

// A device directly at its site has no location, and the shared-site stop leaves no way to read one.
func TestNetBoxsLocationSlugsOfTwoPlacesStopASiteMappedToThem(t *testing.T) {
	p := profiles[NetBox4]
	s := &Source{cfg: Config{Name: "lab", Log: &strings.Builder{}}}
	err := s.refuseShared(p, placeRead{attr: "site", path: "location.slug", raw: true},
		[]nameAt{{"room-1", "7"}, {"room-1", "9"}, {"lab", "3"}}, nil)
	want(t, "slugs", err, "map.site: the slug of more than one place in NetBox is the same", `"room-1" (2 places: id 7, id 9)`)
	if err := s.refuseShared(p, placeRead{attr: "site", path: "location.slug", raw: true}, []nameAt{{"room-1", "7"}, {"room-1", "7"}}, nil); err != nil {
		t.Errorf("one place: %v", err)
	}
}

// The line about devices with no site above them is said once for the devices and once for the machines, naming each.
func TestTheLineAboutNoSiteIsSaidOncePerKind(t *testing.T) {
	f := readFields(t, "nautobot-2")
	f.only = tagged49()
	src, out := f.source(t, "graphql", 50, vmMap("nautobot-2"))
	for range 2 {
		if _, err := fetch(src); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(out.String(), "no location of the type"); n > 2 {
		t.Errorf("said %d times: %s", n, out)
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.Contains(l, "no location of the type") && strings.Count(out.String(), l) != 1 {
			t.Errorf("said twice: %s", l)
		}
	}
}
