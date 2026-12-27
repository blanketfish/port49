package sot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/sot/sottest"
)

// recordedFields is what one product answered to a token with every permission (tests/lab/sot/fields, L99): leaf-01,
// leaf-02 and pdu-01 in the site dc1, and on Nautobot 2 and 3 region-a in the region emea, and room-a and room-b in two
// rooms, both named Room 1, in two buildings of the sites dc1 and dc2. A test edits it to make the case it needs.
type recordedFields struct {
	stack                                   string
	graphql, rest, depth1, locations, types []map[string]any
	// vms, restVMs and vmsDepth1 are the first page of virtual machines; truth is what the source really holds, by list
	// and id, whatever the test hides from GraphQL.
	vms, restVMs, vmsDepth1 []map[string]any
	truth                   map[string]map[string]any
	// only is the filter on virtual machines a source reads them with; nil reads none.
	only *Filter
	// failing is the paths that answer 500.
	failing   []string
	failQuery bool
	// noTag is the filter of virtual machines by a tag answering 400, as for a tag there is none of.
	noTag bool
	// refused is the paths that answer 403 as for a missing permission.
	refused []string
	// added is locations that appear once the list was read.
	added []map[string]any
	asked []string
}

func readFields(t *testing.T, stack string) *recordedFields {
	t.Helper()
	f := &recordedFields{stack: stack}
	for _, file := range []string{"graphql.json", "rest.json"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "lab", "sot", "fields", stack, file))
		if err != nil {
			t.Fatal(err)
		}
		var steps []struct {
			Step   string          `json:"step"`
			Status int             `json:"status"`
			Body   json.RawMessage `json:"body"`
		}
		if err := json.Unmarshal(raw, &steps); err != nil {
			t.Fatal(err)
		}
		for _, s := range steps {
			var b struct {
				Data    map[string][]map[string]any `json:"data"`
				Results []map[string]any            `json:"results"`
			}
			dec := json.NewDecoder(bytes.NewReader(s.Body))
			dec.UseNumber()
			if s.Status != http.StatusOK || dec.Decode(&b) != nil {
				continue
			}
			switch {
			case file == "graphql.json" && strings.HasPrefix(s.Step, "devices_"):
				for _, l := range b.Data {
					f.graphql = l
				}
			case file == "graphql.json" && strings.HasPrefix(s.Step, "virtual_machines_") && !strings.HasPrefix(s.Step, "virtual_machines_2"):
				for _, l := range b.Data {
					f.vms = l[:min(len(l), 50)]
				}
			case s.Step == "rest_vms_0":
				f.restVMs = b.Results
			case s.Step == "rest_vms_depth1_0":
				f.vmsDepth1 = b.Results
			case s.Step == "rest_devices_0":
				f.rest = b.Results
			case s.Step == "rest_devices_depth1_0":
				f.depth1 = b.Results
			case s.Step == "rest_locations_0":
				f.locations = b.Results
			case s.Step == "rest_location_types_0":
				f.types = b.Results
			}
		}
	}
	if len(f.graphql) == 0 || len(f.rest) != len(f.graphql) {
		t.Fatalf("%s: %d devices over GraphQL and %d over REST", stack, len(f.graphql), len(f.rest))
	}
	f.truth = map[string]map[string]any{}
	for list, l := range map[string][]map[string]any{"/api/dcim/devices/": f.graphql, "/api/virtualization/virtual-machines/": f.vms} {
		for _, o := range l {
			f.truth[list+fmt.Sprint(o["id"])] = maps.Clone(o)
		}
	}
	return f
}

// source serves f, and reads it with m.
func (f *recordedFields) source(t *testing.T, api string, pageSize int, m Mapping) (*Source, *bytes.Buffer) {
	t.Helper()
	product := strings.SplitN(f.stack, "-", 2)[0]
	var status struct {
		Body json.RawMessage `json:"body"`
	}
	readRecording(t, f.stack, "status.json", &status)
	srv, ca := sottest.TLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.asked = append(f.asked, r.URL.Path+"?"+q.Encode())
		answer := func(status int, body any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(body)
		}
		if f.noTag && r.URL.Path == "/api/virtualization/virtual-machines/" && q.Has("tags") {
			answer(http.StatusBadRequest, map[string]any{"tags": []string{"Select a valid choice."}})
			return
		}
		if f.failQuery && r.URL.Path == "/api/virtualization/virtual-machines/" && len(q) > 1 {
			answer(500, nil)
			return
		}
		if slices.Contains(f.failing, r.URL.Path) {
			answer(http.StatusInternalServerError, nil)
			return
		}
		if slices.Contains(f.refused, r.URL.Path) {
			answer(http.StatusForbidden, map[string]string{"detail": notAllowed})
			return
		}
		var all []map[string]any
		switch r.URL.Path {
		case "/graphql/", "/api/graphql/":
			query, _ := io.ReadAll(r.Body)
			l, list := f.graphql, map[string]string{"netbox": "device_list", "nautobot": "devices"}[product]
			if strings.Contains(string(query), "virtual_machine") {
				l, list = f.vms, map[string]string{"netbox": "virtual_machine_list", "nautobot": "virtual_machines"}[product]
			}
			// One entry by its id: recorded for a device (limits), and assumed to be the same for a virtual machine.
			if m := regexp.MustCompile(`"\{ (device|virtual_machine)\(id: (?:\\")?([\w-]+)`).FindSubmatch(query); m != nil {
				var one any
				for _, o := range l {
					if fmt.Sprint(o["id"]) == string(m[2]) {
						one = o
					}
				}
				answer(http.StatusOK, map[string]any{"data": map[string]any{string(m[1]): one}})
				return
			}
			limit, offset := len(l), 0
			if m := regexp.MustCompile(`limit: (\d+)`).FindSubmatch(query); m != nil {
				limit, _ = strconv.Atoi(string(m[1]))
			}
			if m := regexp.MustCompile(`offset: (\d+)`).FindSubmatch(query); m != nil {
				offset, _ = strconv.Atoi(string(m[1]))
			}
			offset = min(offset, len(l))
			answer(http.StatusOK, map[string]any{"data": map[string]any{list: l[offset:min(offset+limit, len(l))]}})
			return
		case "/api/status/":
			answer(http.StatusOK, status.Body)
			return
		case "/api/dcim/devices/":
			if all = f.rest; q.Get("depth") == "1" {
				all = f.depth1
			}
		case "/api/virtualization/virtual-machines/":
			if all = f.restVMs; q.Get("depth") == "1" {
				all = f.vmsDepth1
			}
		case "/api/virtualization/interfaces/", "/api/dcim/interfaces/", "/api/ipam/ip-addresses/":
			all = []map[string]any{{"id": 1}}
		case "/api/dcim/locations/":
			all = f.locations
		case "/api/dcim/location-types/":
			all = f.types
		default:
			t.Errorf("%s: asked for %s", f.stack, r.URL)
		}
		var kept []map[string]any
		for _, o := range all {
			keep, real := true, f.truth[r.URL.Path+fmt.Sprint(o["id"])]
			for k, v := range q {
				switch k {
				case "limit", "offset", "depth":
				case "id":
					keep = keep && slices.Contains(v, fmt.Sprint(o["id"]))
				case "name":
					keep = keep && o["name"] == v[0]
				case "status":
					st := real["status"]
					if m, ok := st.(map[string]any); ok {
						st = m["name"]
					}
					keep = keep && slices.ContainsFunc(v, func(v string) bool { return strings.EqualFold(v, fmt.Sprint(st)) })
				case "tag", "tags":
					for _, want := range v {
						tags, _ := real["tags"].([]any)
						keep = keep && slices.ContainsFunc(tags, func(t any) bool {
							m, _ := t.(map[string]any)
							return m["slug"] == want || m["name"] == want
						})
					}
				case "location__isnull":
					keep = keep && lookup(real, []string{"cluster", "location"}) == nil
				default:
					name, _, _ := strings.Cut(strings.TrimSuffix(k, "_id"), "__isnull")
					if name == "has_primary_ip" {
						keep = keep && (v[0] == "true") == (real["primary_ip4"] != nil || real["primary_ip6"] != nil)
					} else {
						keep = keep && real[name] == nil
					}
				}
			}
			if keep {
				kept = append(kept, o)
			}
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit == 0 {
			limit = 50
		}
		offset, _ := strconv.Atoi(q.Get("offset"))
		end := min(offset+limit, len(kept))
		var next any
		if end < len(kept) {
			q.Set("offset", strconv.Itoa(end))
			next = (&url.URL{Scheme: "https", Host: r.Host, Path: r.URL.Path, RawQuery: q.Encode()}).String()
		}
		answer(http.StatusOK, map[string]any{"count": len(kept), "next": next, "previous": nil, "results": kept[offset:end]})
		if r.URL.Path == "/api/dcim/locations/" && !q.Has("id") && next == nil {
			f.locations, f.added = append(f.locations, f.added...), nil
		}
	}))
	out := &bytes.Buffer{}
	src, err := New(Config{Name: "sot", Product: product, URL: srv.URL, CAFile: ca, Token: NewSecret(token), API: api,
		PageSize: pageSize, Mapping: m, VirtualMachines: f.only, Log: out})
	if err != nil {
		t.Fatal(err)
	}
	return src, out
}

// drop takes the objects named name out of l.
func drop(l []map[string]any, name string) []map[string]any {
	return slices.DeleteFunc(slices.Clone(l), func(o map[string]any) bool { return o["name"] == name })
}

func attribute(inv admission.Inventory, attr string) string {
	var out []string
	for _, d := range inv.Devices {
		out = append(out, d.Name+"="+d.Attributes[attr])
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func siteMap(typeName string) Mapping {
	return Mapping{Map: map[string]string{"platform": "platform.name", "site": "location_type." + typeName, "room": "location.name"},
		Addresses: Addresses{Primary: true}}
}

// The tenant of a device, on every release and over both APIs.
func TestTheTenantIsRead(t *testing.T) {
	for stack, path := range map[string]string{"netbox-4": "tenant.slug", "nautobot-2": "tenant.name", "nautobot-3": "tenant.name"} {
		platform := "platform.slug"
		if path == "tenant.name" {
			platform = "platform.name"
		}
		for _, api := range []string{"graphql", "rest"} {
			src, _ := readFields(t, stack).source(t, api, 50, Mapping{Map: map[string]string{"platform": platform, "tenant": path},
				Addresses: Addresses{Primary: true}})
			inv, err := src.Fetch(t.Context())
			if err != nil || !strings.HasPrefix(attribute(inv, "tenant"), "leaf-01=blue leaf-02= pdu-01=") {
				t.Errorf("%s %s: %q, %v", stack, api, attribute(inv, "tenant"), err)
			}
		}
	}
}

// Nobody who doesn't map the tenant needs its permission, and who does is told when it is missing.
func TestAHiddenTenantFailsTheSync(t *testing.T) {
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		f := readFields(t, stack)
		for _, d := range f.graphql {
			d["tenant"] = nil
		}
		m := Mapping{Map: map[string]string{"platform": "platform.slug"}, Addresses: Addresses{Primary: true}}
		if stack == "nautobot-2" {
			m.Map["platform"] = "platform.name"
		}
		src, _ := f.source(t, "graphql", 50, m)
		if n, err := fetch(src); n != len(f.graphql) || err != nil {
			t.Errorf("%s, not mapped: %d, %v", stack, n, err)
		}
		m.Map["tenant"] = map[string]string{"netbox-4": "tenant.slug", "nautobot-2": "tenant.name"}[stack]
		src, _ = f.source(t, "graphql", 50, m)
		_, err := fetch(src)
		want(t, stack, err, "the tenant of 1 device (leaf-01)", "tenancy.tenant", "scopes that match on tenant")
	}
}

// The nearest location of the type named, from the device's own upwards: two rooms of one name are in two sites.
func TestTheSiteAboveARoom(t *testing.T) {
	for _, stack := range []string{"nautobot-2", "nautobot-3"} {
		for _, api := range []string{"graphql", "rest"} {
			for typeName, c := range map[string]string{
				"Site":     "leaf-01=dc1 leaf-02=dc1 pdu-01=dc1 region-a= room-a=dc1 room-b=dc2",
				"Building": "leaf-01= leaf-02= pdu-01= region-a= room-a=Building A room-b=Building B",
				"Region":   "leaf-01=emea leaf-02=emea pdu-01=emea region-a=emea room-a=emea room-b=emea",
			} {
				f := readFields(t, stack)
				src, out := f.source(t, api, 3, siteMap(typeName)) // three a page, so the seven locations take three
				inv, err := src.Fetch(t.Context())
				if err != nil || attribute(inv, "site") != c {
					t.Errorf("%s %s %s: %q, %v", stack, api, typeName, attribute(inv, "site"), err)
				}
				if room := attribute(inv, "room"); !strings.Contains(room, "room-a=Room 1 room-b=Room 1") {
					t.Errorf("%s: location.name beside it: %q", stack, room)
				}
				if typeName == "Site" && !strings.Contains(out.String(), "1 device (region-a) has no location of the type "+
					`"Site" above it, so site is not set there, and a policy scope's on_missing decides about it`+"\n") {
					t.Errorf("%s %s: said %q", stack, api, out)
				}
				if typeName == "Region" && strings.Contains(out.String(), "has no location") {
					t.Errorf("said %q", out)
				}
			}
		}
	}
}

// The devices without such a location are said once, and again when they are others.
func TestTheDevicesWithoutASiteAreSaidOnChange(t *testing.T) {
	f := readFields(t, "nautobot-2")
	src, out := f.source(t, "graphql", 50, siteMap("Site"))
	for range 2 {
		if _, err := fetch(src); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(out.String(), "no location of the type"); n != 1 {
		t.Errorf("said %d times: %s", n, out)
	}
	for _, d := range f.graphql {
		if d["name"] == "room-a" {
			d["location"] = f.graphql[slices.IndexFunc(f.graphql, func(d map[string]any) bool { return d["name"] == "region-a" })]["location"]
		}
	}
	fetch(src)
	if !strings.Contains(out.String(), "2 devices (region-a, room-a) have no location of the type") {
		t.Errorf("said %s", out)
	}
}

// With site left out, the types are read only to tell a device at its site (so that location is unset for it), and a token that
// can't read them still gets every device.
func TestASiteLeftOutStillReadsWhenTheTypesAreRefused(t *testing.T) {
	f := readFields(t, "nautobot-2")
	f.refused = []string{"/api/dcim/location-types/"}
	src, _ := f.source(t, "graphql", 50, Mapping{Map: map[string]string{"site": NoAttribute}, Addresses: Addresses{Primary: true}})
	if n, err := fetch(src); n != 6 || err != nil {
		t.Errorf("%d, %v, %v", n, err, f.asked)
	}
}

// With site left out, or read from a custom field, a device that sits at its site has no location: the site's name is not a place inside it.
func TestWithSiteLeftOutADeviceAtItsSiteHasNoLocation(t *testing.T) {
	for _, api := range []string{"graphql", "rest"} {
		f := readFields(t, "nautobot-2")
		m := builtIn("nautobot-2")
		m.Map["site"] = NoAttribute
		src, _ := f.source(t, api, 50, m)
		inv, err := src.Fetch(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", api, err)
		}
		got := attribute(inv, "location")
		if strings.Contains(got, "leaf-01=dc1") || !strings.Contains(got, "room-a=Room 1") {
			t.Errorf("%s: %s", api, got)
		}
		if strings.Contains(attribute(inv, "site"), "dc1") {
			t.Errorf("%s: site is left out, and has %s", api, attribute(inv, "site"))
		}
	}
}

// What the token can't see fails the sync, and is told from a type that doesn't exist.
func TestLocationsTheTokenCannotSee(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*recordedFields)
		typ  string
		err  []string
	}{
		"no such type": {func(*recordedFields) {}, "site", []string{`map.site: Nautobot has no location type "site"`,
			"Building, Region, Room, Site", "dcim.locationtype"}},
		"no permission on locations": {func(f *recordedFields) { f.refused = []string{"/api/dcim/locations/"} }, "Site",
			[]string{"lacks view permission on dcim.location"}},
		"no permission on types": {func(f *recordedFields) { f.refused = []string{"/api/dcim/location-types/"} }, "Site",
			[]string{"lacks view permission on dcim.locationtype"}},
		"a building hidden": {func(f *recordedFields) { f.locations = drop(f.locations, "Building A") }, "Site",
			[]string{"a location above 1 device (room-a)", "view permission on dcim.location", "changed nothing"}},
	} {
		f := readFields(t, "nautobot-2")
		c.edit(f)
		src, _ := f.source(t, "graphql", 50, siteMap(c.typ))
		n, err := fetch(src)
		if want(t, name, err, c.err...); n != 0 {
			t.Errorf("%s: %d devices", name, n)
		}
	}

	// A hidden location above the one wanted doesn't matter.
	f := readFields(t, "nautobot-2")
	f.locations = drop(f.locations, "emea")
	f.graphql = drop(f.graphql, "region-a")
	f.rest = drop(f.rest, "region-a")
	src, _ := f.source(t, "graphql", 50, siteMap("Site"))
	if n, err := fetch(src); n != 5 || err != nil {
		t.Errorf("a region hidden above the sites: %d, %v", n, err)
	}
}

// A location made after the list was read is asked for by its id, and isn't hidden.
func TestALocationThatWasJustAdded(t *testing.T) {
	f := readFields(t, "nautobot-2")
	i := slices.IndexFunc(f.locations, func(o map[string]any) bool { return o["name"] == "Building A" })
	f.added = []map[string]any{f.locations[i]}
	f.locations = drop(f.locations, "Building A")
	src, _ := f.source(t, "graphql", 50, siteMap("Site"))
	inv, err := src.Fetch(t.Context())
	if err != nil || !strings.Contains(attribute(inv, "site"), "room-a=dc1") {
		t.Errorf("%q, %v", attribute(inv, "site"), err)
	}
}

// Two locations that name each other as parent end the search, and don't hold the sync.
func TestLocationsInACircleEndTheSearch(t *testing.T) {
	f := readFields(t, "nautobot-2")
	byName := map[string]map[string]any{}
	for _, l := range f.locations {
		byName[fmt.Sprint(l["name"])] = l
	}
	byName["emea"]["parent"] = map[string]any{"id": byName["dc1"]["id"]}
	src, _ := f.source(t, "graphql", 50, siteMap("Region"))
	if n, err := fetch(src); n != 6 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
}

// A key no device has is a mistake in map; one that is empty everywhere isn't.
func TestAMisspelledCustomFieldIsSaid(t *testing.T) {
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		f := readFields(t, stack)
		platform := "platform.slug"
		if stack == "nautobot-2" {
			platform = "platform.name"
		}
		src, out := f.source(t, "graphql", 50, Mapping{Map: map[string]string{"platform": platform, "os_version": "custom_fields.os_version",
			"pci": "custom_fields.pcl"}, Addresses: Addresses{Primary: true}})
		for range 2 {
			if _, err := fetch(src); err != nil {
				t.Fatal(err)
			}
		}
		if n := strings.Count(out.String(), "no device has a custom field pcl"); n != 1 || strings.Contains(out.String(), "custom field os_version") {
			t.Errorf("%s: said %d times: %s", stack, n, out)
		}
	}
}
