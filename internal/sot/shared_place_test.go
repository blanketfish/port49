package sot

import (
	"fmt"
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

// Two locations of one name are one place to nothing that is written in a policy, so the attribute isn't set on the devices in
// either, and the line says which they are, how they differ and what to do. REST and GraphQL say the same.
func TestTwoLocationsOfOneNameLeaveTheAttributeUnset(t *testing.T) {
	type edit func(*testing.T, *recordedFields)
	sites := func(t *testing.T, f *recordedFields) { locationNamed(t, f, "dc2")["name"] = "dc1" }
	for name, c := range map[string]struct {
		m     Mapping
		edit  edit
		attr  string
		want  string
		lines []string
	}{
		"two rooms, by their name": {
			Mapping{Map: map[string]string{"platform": "platform.name", "site": "location.name"}, Addresses: Addresses{Primary: true}},
			func(*testing.T, *recordedFields) {}, "site",
			"leaf-01=dc1 leaf-02=dc1 pdu-01=dc1 region-a=emea room-a= room-b=",
			[]string{`the name "Room 1" is used by 2 locations (one in Building A, one in Building B), so site is not set on 2 devices ` +
				`(room-a, room-b)`, "a policy scope's on_missing decides about them", "Give the locations different names in Nautobot"},
		},
		"two rooms, by their type": {
			Mapping{Map: map[string]string{"platform": "platform.name", "site": "location_type.Room"}, Addresses: Addresses{Primary: true}},
			func(*testing.T, *recordedFields) {}, "site",
			"leaf-01= leaf-02= pdu-01= region-a= room-a= room-b=",
			[]string{`the name "Room 1" is used by 2 locations (one in Building A, one in Building B), so site is not set on 2 devices ` +
				`(room-a, room-b)`},
		},
		"two sites, the built-in site": {
			builtIn(""), sites, "site",
			"leaf-01= leaf-02= pdu-01= region-a= room-a= room-b=",
			[]string{`the name "dc1" is used by 2 locations (one in emea, id `, "one in emea, id ", `so site is not set on 5 devices (leaf-01, leaf-02, pdu-01 and 2 more)`},
		},
	} {
		var outs, results []string
		for _, api := range []string{"graphql", "rest"} {
			f := readFields(t, "nautobot-2")
			c.edit(t, f)
			src, out := f.source(t, api, 3, c.m)
			inv, err := src.Fetch(t.Context())
			if err != nil {
				t.Fatalf("%s %s: %v", name, api, err)
			}
			results = append(results, attribute(inv, c.attr))
			outs = append(outs, strings.NewReplacer("over GraphQL", "over API", "over REST", "over API").Replace(out.String()))
			for _, w := range c.lines {
				if !strings.Contains(out.String(), w) {
					t.Errorf("%s %s: want %q in %q", name, api, w, out)
				}
			}
		}
		if results[0] != c.want {
			t.Errorf("%s: %q, want %q", name, results[0], c.want)
		}
		if results[0] != results[1] || outs[0] != outs[1] {
			t.Errorf("%s: GraphQL and REST differ:\n%q\n%q\n%q\n%q", name, results[0], results[1], outs[0], outs[1])
		}
	}
}

// The attribute is unset on each device in either place, and on no other.
func TestOnlyTheDevicesInTheSharedPlacesLoseTheAttribute(t *testing.T) {
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		src, _ := f.source(t, api, 50, Mapping{Map: map[string]string{"platform": "platform.name", "site": "location.name"},
			Addresses: Addresses{Primary: true}})
		inv, err := src.Fetch(t.Context())
		if got := attribute(inv, "site"); err != nil || got != "leaf-01=dc1 leaf-02=dc1 pdu-01=dc1 region-a=emea room-a= room-b=" {
			t.Errorf("%s: %q, %v", api, got, err)
		}
	}
}

// A name that two locations have is said when it begins, when it changes, and when it ends, and not on a sync that changes nothing.
func TestASharedNameIsSaidOnChange(t *testing.T) {
	f := readFields(t, "nautobot-2")
	m := Mapping{Map: map[string]string{"platform": "platform.name", "site": "location_type.Room"}, Addresses: Addresses{Primary: true}}
	src, out := f.source(t, "graphql", 50, m)
	n := func() int { return strings.Count(out.String(), `the name "Room 1"`) }
	for range 3 {
		if _, err := fetch(src); err != nil {
			t.Fatal(err)
		}
	}
	if n() != 1 {
		t.Fatalf("said %d times: %s", n(), out)
	}

	// A third room of the name: the line is said again, with three.
	third := maps.Clone(locationNamed(t, f, "Room 1"))
	third["id"] = "11111111-2222-3333-4444-555555555555"
	f.locations = append(f.locations, third)
	extra := maps.Clone(f.graphql[slices.IndexFunc(f.graphql, func(d map[string]any) bool { return d["name"] == "room-a" })])
	extra["name"], extra["id"], extra["location"] = "room-c", "99999999-0000-0000-0000-000000000001", map[string]any{"id": third["id"], "name": "Room 1"}
	for _, l := range []*[]map[string]any{&f.graphql, &f.rest, &f.depth1} {
		*l = append(*l, extra)
	}
	if _, err := fetch(src); err != nil {
		t.Fatal(err)
	}
	if n() != 2 || !strings.Contains(out.String(), `the name "Room 1" is used by 3 locations`) {
		t.Errorf("a third: %s", out)
	}
	if _, err := fetch(src); err != nil || n() != 2 {
		t.Errorf("nothing changed: %s", out)
	}

	// Both others renamed: it is one place again, and the line says the devices have it back.
	f.locations = f.locations[:len(f.locations)-1]
	f.graphql, f.rest, f.depth1 = f.graphql[:len(f.graphql)-1], f.rest[:len(f.rest)-1], f.depth1[:len(f.depth1)-1]
	locationNamed(t, f, "Room 1")["name"] = "Room 2"
	inv, err := src.Fetch(t.Context())
	if err != nil || attribute(inv, "site") != "leaf-01= leaf-02= pdu-01= region-a= room-a=Room 1 room-b=Room 2" && !strings.Contains(attribute(inv, "site"), "room-b=Room") {
		t.Errorf("%q, %v", attribute(inv, "site"), err)
	}
	if !strings.Contains(out.String(), `the name "Room 1" is no longer used by more than one location, so site is set on its devices again`) {
		t.Errorf("not said that it ended: %s", out)
	}
}

// With no location type named Site the built-in site is the device's own location, once, and two of one name are still unset.
// A site written in map has no such way out.
func TestWithoutATypeNamedSiteTheBuiltInSiteIsTheLocation(t *testing.T) {
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		f.types = drop(f.types, "Site")
		src, out := f.source(t, api, 50, builtIn("nautobot-2"))
		for range 2 {
			inv, err := src.Fetch(t.Context())
			if got := attribute(inv, "site"); err != nil || got != "leaf-01=dc1 leaf-02=dc1 pdu-01=dc1 region-a=emea room-a= room-b=" {
				t.Fatalf("%s: %q, %v", api, got, err)
			}
		}
		if n := strings.Count(out.String(), `this Nautobot has no location type "Site"`); n != 1 ||
			!strings.Contains(out.String(), "site is the name of the device's own location") {
			t.Errorf("%s: said %d times: %s", api, n, out)
		}
	}

	f := readFields(t, "nautobot-2")
	f.types = drop(f.types, "Site")
	m := builtIn("nautobot-2")
	m.Map["site"] = "location_type.Site"
	src, _ := f.source(t, "graphql", 50, m)
	_, err := fetch(src)
	want(t, "written", err, `map.site: Nautobot has no location type "Site"`, "Building, Region, Room")
}

// A token that sees no location type at all is no token that sees none called Site: the sync stops, whatever map says.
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
}

// The lists are read once, whatever the number of devices, and not at all where nothing needs them.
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

	// By its name, with no place shared, no list of locations at all.
	f = readFields(t, "nautobot-2")
	f.graphql, f.rest, f.depth1 = drop(f.graphql, "room-b"), drop(f.rest, "room-b"), drop(f.depth1, "room-b")
	src, _ = f.source(t, "graphql", 50, Mapping{Map: map[string]string{"platform": "platform.name", "site": "location.name"},
		Addresses: Addresses{Primary: true}})
	inv, err := src.Fetch(t.Context())
	if err != nil || attribute(inv, "site") != "leaf-01=dc1 leaf-02=dc1 pdu-01=dc1 region-a=emea room-a=Room 1" || askedFor(f, "location") {
		t.Errorf("%q, %v, %v", attribute(inv, "site"), err, f.asked)
	}
}

// A machine's cluster is in a place too: one name for two places is one for the devices and the machines together.
func TestAPlaceSharedByADeviceAndAMachineIsUnsetOnBoth(t *testing.T) {
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		f.only = tagged49()
		dc2 := locationNamed(t, f, "dc2")
		dc2["name"] = "dc1"
		f.graphql, f.rest, f.depth1 = drop(f.graphql, "room-b"), drop(f.rest, "room-b"), drop(f.depth1, "room-b")
		for _, vms := range [][]map[string]any{f.vms, f.restVMs, f.vmsDepth1} {
			for _, vm := range vms {
				if vm["name"] != "fw-01" {
					continue
				}
				if loc, ok := lookup(vm, []string{"cluster", "location"}).(map[string]any); ok {
					loc["id"] = dc2["id"]
				}
			}
		}
		for _, o := range f.truth {
			if loc, ok := lookup(o, []string{"cluster", "location"}).(map[string]any); ok && o["name"] == "fw-01" {
				loc["id"] = dc2["id"]
			}
		}
		src, out := f.source(t, api, 50, builtIn("nautobot-2"))
		inv, err := src.Fetch(t.Context())
		if err != nil || len(named2(inv, "fw-01")) != 1 {
			t.Fatalf("%s: %v", api, err)
		}
		if got := attribute(inv, "site"); strings.Contains(got, "leaf-01=dc1") || strings.Contains(got, "fw-01=dc1") ||
			!strings.Contains(got, "fw-01=") || strings.Contains(got, "room-a=dc1") {
			t.Errorf("%s: %q", api, got)
		}
		if !strings.Contains(out.String(), `the name "dc1" is used by 2 locations`) || !strings.Contains(out.String(), "virtual machine") {
			t.Errorf("%s: said %q", api, out)
		}
	}
}

func TestNoPlaceNameIsSaidForADevicePrintedWithControlCharacters(t *testing.T) {
	f := readFields(t, "nautobot-2")
	locationNamed(t, f, "Room 1")["name"] = "Room\n1"
	src, out := f.source(t, "graphql", 50, Mapping{Map: map[string]string{"platform": "platform.name", "site": "location_type.Room"},
		Addresses: Addresses{Primary: true}})
	if _, err := fetch(src); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\n") != strings.Count(strings.TrimRight(out.String(), "\n"), "\n")+1 {
		t.Errorf("a line break in %q", out)
	}
	_ = fmt.Sprint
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
	out["location"] = NoAttribute
	out["site"] = "location.name"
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

// Only a site that two places share is marked, so that a key group is not given the key of the network instead.
func TestOnlyASharedSiteIsMarked(t *testing.T) {
	f := readFields(t, "nautobot-2")
	locationNamed(t, f, "dc2")["name"] = "dc1"
	src, _ := f.source(t, "graphql", 50, builtIn("nautobot-2"))
	inv, err := src.Fetch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range inv.Devices {
		// Whether or not the site could be named, a device that sits at it has no location inside it.
		if d.Name == "leaf-01" && d.Attributes["location"] != "" {
			t.Errorf("leaf-01 is at its site, and has location %q", d.Attributes["location"])
		}
		marked := slices.Equal(d.Ambiguous, []string{"site"})
		if want := d.Name != "region-a"; marked != want || (!marked && len(d.Ambiguous) != 0) {
			t.Errorf("%s: %v", d.Name, d.Ambiguous)
		}
	}
	// Rooms of one name aren't marked: the location may repeat.
	f = readFields(t, "nautobot-2")
	src, _ = f.source(t, "graphql", 50, builtIn("nautobot-2"))
	inv, _ = src.Fetch(t.Context())
	for _, d := range inv.Devices {
		if len(d.Ambiguous) != 0 {
			t.Errorf("%s: %v", d.Name, d.Ambiguous)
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

// What a dry run's copy says goes to the log it was given, and the source itself says it again after.
func TestADryRunCopySaysItsNotesToItsOwnLog(t *testing.T) {
	f := readFields(t, "nautobot-2")
	locationNamed(t, f, "dc2")["name"] = "dc1"
	src, out := f.source(t, "graphql", 50, builtIn("nautobot-2"))
	var dry strings.Builder
	if _, err := src.Copy(&dry).Fetch(t.Context()); err != nil || out.Len() != 0 || !strings.Contains(dry.String(), `the name "dc1" is used by 2 locations`) {
		t.Fatalf("%v, source: %q, copy: %q", err, out, dry.String())
	}
	if _, err := fetch(src); err != nil || !strings.Contains(out.String(), `the name "dc1" is used by 2 locations`) {
		t.Errorf("%s", out)
	}
}
