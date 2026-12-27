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
			"this sync changed nothing, so nobody gains or loses access", "rename all but one of them, or map site to another location type")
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
		"a Nautobot with no Site":    {nil, func(f *recordedFields) { withoutSiteType(t, f) }, `"Room 1" (2 places: in Building A, in Building B)`},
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

// With no location type named Site the built-in site is the device's own location, once, and the same stop applies to it: two Room 1
// are two places with one name. A site written in map has no such way out.
func TestWithoutATypeNamedSiteTheBuiltInSiteIsTheLocation(t *testing.T) {
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		withoutSiteType(t, f)
		first := locationNamed(t, f, "Room 1")["id"]
		for _, l := range f.locations {
			if l["name"] == "Room 1" && l["id"] != first {
				l["name"] = "Room 2"
			}
		}
		src, out := f.source(t, api, 50, builtIn("nautobot-2"))
		for range 2 {
			if _, err := fetch(src); err != nil {
				t.Fatalf("%s: %v", api, err)
			}
		}
		if n := strings.Count(out.String(), `this Nautobot has no location type "Site"`); n != 1 ||
			!strings.Contains(out.String(), "site is the name of the device's own location") {
			t.Errorf("%s: said %d times: %s", api, n, out)
		}
	}

	f := readFields(t, "nautobot-2")
	withoutSiteType(t, f)
	m := builtIn("nautobot-2")
	m.Map["site"] = "location_type.Site"
	src, _ := f.source(t, "graphql", 50, m)
	_, err := fetch(src)
	want(t, "written", err, `map.site: Nautobot has no location type "Site"`, "Building, Region, Room")
}

// A token that sees no location type at all is no token that sees none called Site: the sync stops, whatever map says. The same for
// a token that sees some types and not the one that locations have, and for a type that is gone after it was seen: the site would
// fall to a place of another kind, whose name may be a site's.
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
			want(t, name, err, "map.site: the token sees no location type in Nautobot, so this sync changed nothing",
				"dcim.locationtype")
		}
	}

	// The token sees the types of Building and Room only: the sites are locations of a type it can't see. Falling back to the
	// device's own location would give a room the name of a site.
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		f.types = drop(f.types, "Site")
		src, _ := f.source(t, api, 50, builtIn("nautobot-2"))
		inv, err := src.Fetch(t.Context())
		want(t, api, err, "the token can't see the type of 2 of the locations in Nautobot", "this sync changed nothing", "dcim.locationtype")
		if len(inv.Devices) != 0 {
			t.Errorf("%s: %d devices", api, len(inv.Devices))
		}
	}
}

// A location type that was there and is gone stops the sync, where a Nautobot that never had one falls back.
func TestATypeThatWasSeenAndIsGoneStopsTheSync(t *testing.T) {
	f := readFields(t, "nautobot-2")
	src, _ := f.source(t, "graphql", 50, builtIn("nautobot-2"))
	if _, err := fetch(src); err != nil {
		t.Fatal(err)
	}
	f.types = drop(f.types, "Site")
	inv, err := src.Fetch(t.Context())
	want(t, "gone", err, `map.site: this sync can't see the location type "Site" that it saw before`, "every device keeps the access it had",
		"dcim.locationtype", "write site in map")
	if len(inv.Devices) != 0 {
		t.Errorf("%d devices", len(inv.Devices))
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

// A room name used twice inside one site is no fault to fix: nothing is unset, and one line says so when it begins and when it
// ends. The same name in two sites is ordinary, and no line.
func TestARoomNameRepeatedInsideASiteIsSaidOnce(t *testing.T) {
	f := readFields(t, "nautobot-2")
	src, out := f.source(t, "graphql", 50, builtIn("nautobot-2"))
	if _, err := fetch(src); err != nil || strings.Contains(out.String(), "inside one site") {
		t.Fatalf("%v: %s", err, out)
	}
	// Building B moves into dc1: both Room 1 are in dc1.
	locationNamed(t, f, "Building B")["parent"] = map[string]any{"id": locationNamed(t, f, "dc1")["id"]}
	for range 2 {
		inv, err := src.Fetch(t.Context())
		if err != nil || !strings.Contains(attribute(inv, "location"), "room-a=Room 1 room-b=Room 1") {
			t.Fatalf("%v %q", err, attribute(inv, "location"))
		}
	}
	line := `1 location name is used by more than one place inside one site, so a scope that matches location covers all of them: ` +
		`"Room 1" in dc1 (in Building A; in Building B). If a policy needs to tell them apart, add building: location_type.Building to map`
	if n := strings.Count(out.String(), line); n != 1 {
		t.Errorf("said %d times: %s", n, out)
	}
	// Ends.
	locationNamed(t, f, "Building B")["parent"] = map[string]any{"id": locationNamed(t, f, "dc2")["id"]}
	fetch(src)
	if !strings.Contains(out.String(), "no location name is used by more than one place inside one site now") {
		t.Errorf("%s", out)
	}
}

// Devices that have no site above them are in no site: the same room name there is not a repeat inside a site. The location a
// device is read by is the one that gave the value: rooms of two buildings are told by their building when location is the building.
func TestTheRepeatedRoomLineSkipsNoSiteAndComparesTheLocationThatGaveTheValue(t *testing.T) {
	f := readFields(t, "nautobot-2")
	// Both rooms under the region, with no site above: nothing is said.
	locationNamed(t, f, "Building A")["parent"] = map[string]any{"id": locationNamed(t, f, "emea")["id"]}
	locationNamed(t, f, "Building B")["parent"] = map[string]any{"id": locationNamed(t, f, "emea")["id"]}
	src, out := f.source(t, "graphql", 50, builtIn("nautobot-2"))
	if _, err := fetch(src); err != nil || strings.Contains(out.String(), "inside one site") {
		t.Errorf("%v: %s", err, out)
	}

	// location is the building: two rooms of one building are one place, and say nothing.
	f = readFields(t, "nautobot-2")
	for _, l := range f.locations {
		if l["name"] == "Room 1" {
			l["parent"] = map[string]any{"id": locationNamed(t, f, "Building A")["id"]}
		}
	}
	m := builtIn("nautobot-2")
	m.Map["location"] = "location_type.Building"
	src, out = f.source(t, "graphql", 50, m)
	inv, err := src.Fetch(t.Context())
	if err != nil || strings.Contains(out.String(), "inside one site") || !strings.Contains(attribute(inv, "location"), "room-a=Building A room-b=Building A") {
		t.Errorf("%v: %q %s", err, attribute(inv, "location"), out)
	}
}

// What a dry run's copy says goes to the log it was given, and the source itself says it again after.
func TestADryRunCopySaysItsNotesToItsOwnLog(t *testing.T) {
	f := readFields(t, "nautobot-2")
	locationNamed(t, f, "Building B")["parent"] = map[string]any{"id": locationNamed(t, f, "dc1")["id"]}
	src, out := f.source(t, "graphql", 50, builtIn("nautobot-2"))
	const said = "used by more than one place inside one site"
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

// The service keeps which type the site was read from, and gives it back after a restart: a Nautobot whose type Site was renamed does not
// give the devices their room's name, whether or not this process saw the type.
func TestATypeKeptByTheServiceStopsTheSyncAfterARestart(t *testing.T) {
	f := readFields(t, "nautobot-2")
	first, _ := f.source(t, "graphql", 50, builtIn("nautobot-2"))
	if _, err := fetch(first); err != nil {
		t.Fatal(err)
	}
	kept := first.TypesSeen()
	if len(kept) != 1 || kept["site"] != "Site" {
		t.Fatalf("kept %v", kept)
	}
	// The type is renamed, and the service restarts: a new source is given what was kept.
	for _, ty := range f.types {
		if ty["name"] == "Site" {
			ty["name"] = "Campus"
		}
	}
	restarted, _ := f.source(t, "graphql", 50, builtIn("nautobot-2"))
	restarted.SiteTypes(kept, true)
	inv, err := restarted.Fetch(t.Context())
	want(t, "restart", err, `this sync can't see the location type "Site" that it saw before`, "write site in map", "location.name")
	if len(inv.Devices) != 0 {
		t.Errorf("%d devices", len(inv.Devices))
	}
}

// A record that can't be told stops a Nautobot with no type Site, and says why and what to do; one that is known empty falls back.
// The record is learned again by a read that finds the type.
func TestALostRecordOfTypesGuessesNothing(t *testing.T) {
	f := readFields(t, "nautobot-2")
	withoutSiteType(t, f)
	for _, api := range []string{"graphql", "rest"} {
		lost, _ := f.source(t, api, 50, builtIn("nautobot-2"))
		lost.SiteTypes(nil, false)
		_, err := lost.Fetch(t.Context())
		want(t, api, err, `Nautobot has no location type "Site", and port49 can't tell whether it had one before`, "place_types.json in state_dir",
			"every device keeps the access it had", "location.name")
	}
	first := locationNamed(t, f, "Room 1")["id"]
	for _, l := range f.locations {
		if l["name"] == "Room 1" && l["id"] != first {
			l["name"] = "Room 2"
		}
	}
	known, _ := f.source(t, "graphql", 50, builtIn("nautobot-2"))
	known.SiteTypes(nil, true)
	if inv, err := known.Fetch(t.Context()); err != nil || len(inv.Devices) == 0 {
		t.Errorf("a Nautobot that never had the type: %d devices, %v", len(inv.Devices), err)
	}
	if got := known.TypesSeen(); len(got) != 0 {
		t.Errorf("kept %v", got)
	}

	// With the type there, a lost record is learned again and nothing stops.
	g := readFields(t, "nautobot-2")
	again, _ := g.source(t, "graphql", 50, builtIn("nautobot-2"))
	again.SiteTypes(nil, false)
	if _, err := again.Fetch(t.Context()); err != nil || again.TypesSeen()["site"] != "Site" {
		t.Errorf("%v %v", err, again.TypesSeen())
	}
}

// Writing site in map forgets the type, so a Nautobot that really drops it is not stuck.
func TestWritingSiteInMapForgetsTheType(t *testing.T) {
	f := readFields(t, "nautobot-2")
	m := builtIn("nautobot-2")
	src, _ := f.source(t, "graphql", 50, m)
	src.SiteTypes(map[string]string{"site": "Site"}, true)
	withoutSiteType(t, f)
	if _, err := fetch(src); err == nil {
		t.Fatal("the type is gone and site is not written")
	}
	m.Map["site"] = "location_type.Building"
	written, _ := f.source(t, "graphql", 50, m)
	written.SiteTypes(map[string]string{"site": "Site"}, true)
	if _, err := fetch(written); err != nil {
		t.Fatal(err)
	}
	if got := written.TypesSeen(); got["site"] != "Building" {
		t.Errorf("kept %v", got)
	}
	m.Map["site"] = NoAttribute
	none, _ := f.source(t, "graphql", 50, m)
	none.SiteTypes(map[string]string{"site": "Site"}, true)
	if _, err := fetch(none); err != nil || len(none.TypesSeen()) != 0 {
		t.Errorf("%v %v", err, none.TypesSeen())
	}
}
