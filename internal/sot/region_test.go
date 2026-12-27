package sot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/sot/sottest"
)

// recordedPlaces replays what L99's third run recorded on NetBox 4.7.1 (tests/lab/sot/places/netbox-4/places.json) for
// one case: devices leaf-01 (site dc1, no region), leaf-emea, leaf-netherlands, leaf-amsterdam in the regions
// emea > netherlands > amsterdam, leaf-twin in apac > amsterdam; the same for virtual machines. A test edits it to make
// the case it needs. Filtering and paging are not recorded: the replay does them (limit, offset, id, and <field>_id=null).
type recordedPlaces struct {
	t       *testing.T
	answers map[string]placeAnswer // by read, as the case answered it
	// late is what a list lacks and a read by id gives, as an object made after the list was read.
	late    map[string][]map[string]any
	asked   []string
	queries []string
}

type placeAnswer struct {
	status  int
	results []map[string]any
	// graphql is the list GraphQL gave, for a read of devices or virtual machines.
	graphql []map[string]any
}

// readPlaces is case's answers: a read that was the same as with every permission is that one.
func readPlaces(t *testing.T, name string) *recordedPlaces {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "lab", "sot", "places", "netbox-4", "places.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Cases []struct {
			Case    string `json:"case"`
			Answers []struct {
				Read   string          `json:"read"`
				Status int             `json:"status"`
				Same   bool            `json:"same_as_every_permission"`
				Body   json.RawMessage `json:"body"`
			} `json:"answers"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	read := func(caseName string) map[string]placeAnswer {
		for _, c := range rec.Cases {
			if c.Case != caseName {
				continue
			}
			out := map[string]placeAnswer{}
			for _, a := range c.Answers {
				var b struct {
					Results []map[string]any           `json:"results"`
					Data    map[string]json.RawMessage `json:"data"`
				}
				dec := json.NewDecoder(bytes.NewReader(a.Body))
				dec.UseNumber()
				if len(a.Body) > 0 && string(a.Body) != "null" {
					if err := dec.Decode(&b); err != nil {
						t.Fatal(err)
					}
				}
				pa := placeAnswer{status: a.Status, results: b.Results}
				for _, raw := range b.Data {
					var l []map[string]any
					if json.Unmarshal(raw, &l) == nil {
						pa.graphql = l
					}
				}
				out[a.Read] = pa
			}
			return out
		}
		t.Fatalf("no case %q recorded", name)
		return nil
	}
	every, got := read("every permission"), read(name)
	for k, v := range every {
		if g, ok := got[k]; !ok || (g.status == v.status && g.results == nil) {
			got[k] = v
		}
	}
	return &recordedPlaces{t: t, answers: got, late: map[string][]map[string]any{}}
}

// placePaths is the REST path each read is the answer to.
var placePaths = map[string]string{
	"/api/dcim/devices/": "rest_devices", "/api/virtualization/virtual-machines/": "rest_vms",
	"/api/dcim/sites/": "rest_sites", "/api/dcim/regions/": "rest_regions", "/api/dcim/site-groups/": "rest_site_groups",
}

// region is the object of read named name, as the list gives it.
func (r *recordedPlaces) object(read, name string) map[string]any {
	for _, o := range r.answers[read].results {
		if o["name"] == name || o["slug"] == name {
			return o
		}
	}
	r.t.Fatalf("%s has no %s", read, name)
	return nil
}

func (r *recordedPlaces) drop(read string, ids ...string) {
	r.answers[read] = placeAnswer{status: r.answers[read].status, results: slices.DeleteFunc(slices.Clone(r.answers[read].results),
		func(o map[string]any) bool { return slices.Contains(ids, fmt.Sprint(o["id"])) })}
}

func (r *recordedPlaces) add(read string, o map[string]any) {
	a := r.answers[read]
	a.results = append(slices.Clone(a.results), o)
	r.answers[read] = a
}

// source serves r over REST and reads it with m.
func (r *recordedPlaces) source(pageSize int, m Mapping, machines *Filter) (*Source, *bytes.Buffer) {
	r.t.Helper()
	var status struct {
		Body json.RawMessage `json:"body"`
	}
	readRecording(r.t, "netbox-4", "status.json", &status)
	srv, ca := sottest.TLS(r.t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		r.asked = append(r.asked, req.URL.Path+"?"+q.Encode())
		answer := func(status int, body any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(body)
		}
		if req.URL.Path == "/api/status/" {
			answer(http.StatusOK, status.Body)
			return
		}
		if req.URL.Path == "/graphql/" {
			r.graphql(req, answer)
			return
		}
		read, ok := placePaths[req.URL.Path]
		if !ok {
			r.t.Errorf("asked for %s", req.URL)
			answer(http.StatusNotFound, nil)
			return
		}
		a := r.answers[read]
		if a.status != http.StatusOK {
			answer(a.status, map[string]string{"detail": notAllowed})
			return
		}
		all := a.results
		if q.Has("id") {
			all = append(slices.Clone(all), r.late[read]...)
		}
		var kept []map[string]any
		for _, o := range all {
			keep := true
			for k, v := range q {
				switch {
				case k == "limit" || k == "offset":
				case k == "id":
					keep = keep && slices.Contains(v, fmt.Sprint(o["id"]))
				case strings.HasSuffix(k, "_id") && v[0] == "null":
					keep = keep && o[strings.TrimSuffix(k, "_id")] == nil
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
		offset = min(offset, len(kept))
		end := min(offset+limit, len(kept))
		var next any
		if end < len(kept) {
			q.Set("offset", strconv.Itoa(end))
			next = (&url.URL{Scheme: "https", Host: req.Host, Path: req.URL.Path, RawQuery: q.Encode()}).String()
		}
		answer(http.StatusOK, map[string]any{"count": len(kept), "next": next, "previous": nil, "results": kept[offset:end]})
	}))
	out := &bytes.Buffer{}
	src, err := New(Config{Name: "sot", Product: "netbox", URL: srv.URL, CAFile: ca, Token: NewSecret(token), API: "rest",
		PageSize: pageSize, Mapping: m, VirtualMachines: machines, Log: out})
	if err != nil {
		r.t.Fatal(err)
	}
	return src, out
}

func (r *recordedPlaces) askedFor(part string) int {
	n := 0
	for _, a := range r.asked {
		if strings.Contains(a, part) {
			n++
		}
	}
	return n
}

func regionMap(path string) Mapping {
	return Mapping{Map: map[string]string{"platform": "platform.slug", "region": path, "site": NoAttribute, "role": NoAttribute}, Addresses: Addresses{Primary: true}}
}

// The outermost region and the path, over pages of two so that every list takes several.
func TestTheOutermostRegionAndThePathAreRead(t *testing.T) {
	for path, want := range map[string]string{
		"site.region.top":  "leaf-01= leaf-02= leaf-amsterdam=emea leaf-emea=emea leaf-netherlands=emea leaf-twin=apac pdu-01=",
		"site.region.path": "leaf-01= leaf-02= leaf-amsterdam=emea/netherlands/amsterdam leaf-emea=emea leaf-netherlands=emea/netherlands leaf-twin=apac/amsterdam pdu-01=",
	} {
		r := readPlaces(t, "every permission")
		src, _ := r.source(2, regionMap(path), nil)
		inv, err := src.Fetch(t.Context())
		if err != nil || attribute(inv, "region") != want {
			t.Errorf("%s: %q, %v", path, attribute(inv, "region"), err)
		}
	}
}

func TestSiteGroupsAreReadAsRegionsAre(t *testing.T) {
	for path, want := range map[string]string{
		"site.group.top":  "leaf-01= leaf-02= leaf-amsterdam=production leaf-emea=production leaf-netherlands=production leaf-twin=test pdu-01=",
		"site.group.path": "leaf-01= leaf-02= leaf-amsterdam=production/edge/edge-small leaf-emea=production leaf-netherlands=production/edge leaf-twin=test/edge-small pdu-01=",
	} {
		r := readPlaces(t, "every permission")
		src, _ := r.source(2, regionMap(path), nil)
		inv, err := src.Fetch(t.Context())
		if err != nil || attribute(inv, "region") != want {
			t.Errorf("%s: %q, %v", path, attribute(inv, "region"), err)
		}
	}
}

// site-region-only is in netherlands and in no site group (the recording has it so): a device there has a region and no
// group, and the two trees are read apart.
func TestASiteWithARegionAndNoGroupHasNoGroup(t *testing.T) {
	for path, want := range map[string]string{"site.region.path": "leaf-emea=emea/netherlands", "site.group.path": "leaf-emea= "} {
		r := readPlaces(t, "every permission")
		for _, d := range r.answers["rest_devices"].results {
			if d["name"] == "leaf-emea" {
				d["site"] = map[string]any{"id": json.Number("6"), "slug": "site-region-only"}
			}
		}
		src, _ := r.source(50, regionMap(path), nil)
		inv, err := src.Fetch(t.Context())
		if err != nil || !strings.Contains(attribute(inv, "region")+" ", want) {
			t.Errorf("%s: %q, %v", path, attribute(inv, "region"), err)
		}
	}
}

// What a token that may view no region gets: REST lists nothing under a limit that matches none, and 403 without the
// permission. Neither is a device without a region.
func TestARegionTheTokenCantSeeFailsTheSyncAndNamesThePermission(t *testing.T) {
	r := readPlaces(t, "dcim.region limited to amsterdam")
	src, _ := r.source(50, regionMap("site.region.top"), nil)
	n, err := fetch(src)
	want(t, "limited", err, "the token can't see a region above", "leaf-amsterdam", "dcim.region", "this sync changed nothing")
	if n != 0 {
		t.Errorf("%d devices published", n)
	}
	if r.askedFor("/api/dcim/regions/?id=") == 0 {
		t.Errorf("a region the list lacks was not asked for by its id: %v", r.asked)
	}
}

func TestTheListOfRegionsRefusedFailsTheSync(t *testing.T) {
	r := readPlaces(t, "without dcim.region")
	src, _ := r.source(50, regionMap("site.region.top"), nil)
	_, err := fetch(src)
	want(t, "403", err, "dcim.region")
	// The site groups are not read, so a token without dcim.region reads them.
	src, _ = r.source(50, regionMap("site.group.top"), nil)
	if _, err := fetch(src); err != nil {
		t.Errorf("site groups, with the regions refused: %v", err)
	}
}

// A region made after the list was read is not a hidden one.
func TestARegionMadeAfterTheListIsAskedForByID(t *testing.T) {
	r := readPlaces(t, "every permission")
	netherlands := r.object("rest_regions", "netherlands")
	r.drop("rest_regions", fmt.Sprint(netherlands["id"]))
	r.late["rest_regions"] = []map[string]any{netherlands}
	src, _ := r.source(50, regionMap("site.region.path"), nil)
	inv, err := src.Fetch(t.Context())
	if err != nil || !strings.Contains(attribute(inv, "region"), "leaf-amsterdam=emea/netherlands/amsterdam") {
		t.Fatalf("%q, %v", attribute(inv, "region"), err)
	}
	if r.askedFor("/api/dcim/regions/?id=") != 1 {
		t.Errorf("by id: %v", r.asked)
	}
}

func TestTwoOutermostRegionsWithOneSlugFailTheSync(t *testing.T) {
	r := readPlaces(t, "every permission")
	r.add("rest_regions", map[string]any{"id": json.Number("99"), "slug": "emea", "name": "emea", "parent": nil})
	src, _ := r.source(50, regionMap("site.region.top"), nil)
	_, err := fetch(src)
	want(t, "twice", err, "two outermost regions", "\"emea\"", "99", "this sync changed nothing")
}

// A virtual machine with no site has no region, and the line says so once.
func TestAVirtualMachineWithNoSiteHasNoRegion(t *testing.T) {
	r := readPlaces(t, "every permission")
	// leaf-01 is a device and a virtual machine in the recording, and one name may not be both.
	for _, vm := range r.answers["rest_vms"].results {
		if vm["name"] == "leaf-01" {
			vm["name"] = "fw-leaf-01"
		}
	}
	src, out := r.source(50, regionMap("site.region.top"), &Filter{})
	inv, err := src.Fetch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := attribute(inv, "region")
	for _, w := range []string{"fw-amsterdam=emea", "fw-cluster-emea= ", "fw-01= ", "fw-02= ", "leaf-amsterdam=emea"} {
		if !strings.Contains(got+" ", w) {
			t.Errorf("want %q in %q", w, got)
		}
	}
	if _, err := src.Fetch(t.Context()); err != nil {
		t.Fatal(err)
	}
	line := "5 virtual machines (fw-01, fw-02, fw-03 and 2 more) have no region above their site, so region is not set there, " +
		"and a policy scope's on_missing decides about them"
	if n := strings.Count(out.String(), line); n != 1 {
		t.Errorf("said %d times:\n%s", n, out)
	}
}

func TestNoTreePathReadsNoTree(t *testing.T) {
	r := readPlaces(t, "every permission")
	src, _ := r.source(50, Mapping{Map: map[string]string{"platform": "platform.slug", "site": "site.slug"}, Addresses: Addresses{Primary: true}}, nil)
	if _, err := fetch(src); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/dcim/sites/", "/api/dcim/regions/", "/api/dcim/site-groups/"} {
		if n := r.askedFor(path); n != 0 {
			t.Errorf("%d requests to %s", n, path)
		}
	}
}

// Only the tree the map names is read, and only once for two attributes of it.
func TestOneTreeIsReadOnceForTwoAttributes(t *testing.T) {
	r := readPlaces(t, "every permission")
	m := regionMap("site.region.top")
	m.Map["region_path"] = "site.region.path"
	src, _ := r.source(50, m, nil)
	inv, err := src.Fetch(t.Context())
	if err != nil || !strings.Contains(attribute(inv, "region_path"), "leaf-amsterdam=emea/netherlands/amsterdam") {
		t.Fatalf("%v", err)
	}
	if n := r.askedFor("/api/dcim/regions/"); n != 1 {
		t.Errorf("%d requests for regions", n)
	}
	if n := r.askedFor("/api/dcim/site-groups/"); n != 0 {
		t.Errorf("%d requests for site groups", n)
	}
}

// A region that is its own ancestor, and a tree deeper than the bound: the sync fails, and no walk goes on for ever.
func TestALoopOrADeepTreeFailsTheSync(t *testing.T) {
	r := readPlaces(t, "every permission")
	emea := r.object("rest_regions", "emea")
	netherlands := r.object("rest_regions", "netherlands")
	emea["parent"] = map[string]any{"id": netherlands["id"]}
	src, _ := r.source(50, regionMap("site.region.top"), nil)
	_, err := fetch(src)
	want(t, "loop", err, "loops or is more than", "this sync changed nothing")

	r = readPlaces(t, "every permission")
	amsterdam := r.object("rest_regions", "amsterdam")
	parent := amsterdam["parent"]
	for i := 0; i < maxTreeDepth+5; i++ {
		id := json.Number(strconv.Itoa(1000 + i))
		r.add("rest_regions", map[string]any{"id": id, "slug": "r" + strconv.Itoa(i), "name": "r", "parent": parent})
		parent = map[string]any{"id": id}
	}
	for _, o := range r.answers["rest_regions"].results {
		if o["id"] == amsterdam["id"] && o["slug"] == "amsterdam" && o["parent"] != nil {
			o["parent"] = parent
		}
	}
	src, _ = r.source(50, regionMap("site.region.top"), nil)
	_, err = fetch(src)
	want(t, "deep", err, "loops or is more than")
}

// climb on its own: a long chain at the bound is read, one past it is a loop, and a node met twice is one.
func TestClimbStopsAtTheBoundAndAtARepeat(t *testing.T) {
	chain := func(n int) map[string]node {
		nodes := map[string]node{}
		for i := 1; i <= n; i++ {
			parent := ""
			if i < n {
				parent = strconv.Itoa(i + 1)
			}
			nodes[strconv.Itoa(i)] = node{slug: "r" + strconv.Itoa(i), parent: parent}
		}
		return nodes
	}
	if c := climb(chain(maxTreeDepth), "1"); len(c.slugs) != maxTreeDepth || c.missing != "" || c.looped != "" {
		t.Errorf("at the bound: %d, %q, %q", len(c.slugs), c.missing, c.looped)
	}
	if c := climb(chain(maxTreeDepth+1), "1"); c.looped == "" {
		t.Error("one past the bound is read")
	}
	if c := climb(map[string]node{"1": {slug: "a", parent: "2"}, "2": {slug: "b", parent: "1"}}, "1"); c.looped == "" {
		t.Error("a loop is read")
	}
	if c := climb(map[string]node{"1": {slug: "a", parent: "2"}}, "1"); c.missing != "2" {
		t.Errorf("missing %q", c.missing)
	}
}

// A path no attribute can hold fails the sync: an unset region would switch off a deny scope on it for that device, and
// no line would say which device. The outermost region alone, for the same tree, is still read.
func TestAPathTooLongForAnAttributeFailsTheSync(t *testing.T) {
	r := readPlaces(t, "every permission")
	for _, o := range r.answers["rest_regions"].results {
		if o["slug"] == "netherlands" {
			o["slug"] = strings.Repeat("n", 300)
		}
	}
	src, _ := r.source(50, regionMap("site.region.path"), nil)
	n, err := fetch(src)
	want(t, "path", err, "leaf-amsterdam", "more than the 255", "this sync changed nothing", "site.region.top",
		"shorten the slugs")
	if n != 0 {
		t.Errorf("%d devices published", n)
	}
	if err != nil && strings.Contains(err.Error(), "nnnnnnnnnn") {
		t.Errorf("the error carries the slug: %v", err)
	}
	src, _ = r.source(50, regionMap("site.region.top"), nil)
	inv, err := src.Fetch(t.Context())
	if err != nil || !strings.Contains(attribute(inv, "region"), "leaf-amsterdam=emea leaf-emea=emea") {
		t.Errorf("top of the same tree: %q, %v", attribute(inv, "region"), err)
	}
}

// A slug that is empty or has a slash in it fails the sync, naming the region by its ID and name. A slash matters: a
// region with the slug netherlands/amsterdam gives the same path as the real amsterdam inside netherlands.
func TestASlugThatIsEmptyOrHoldsASlashFailsTheSync(t *testing.T) {
	for name, slug := range map[string]any{"empty": "", "a slash": "netherlands/amsterdam", "none": nil} {
		r := readPlaces(t, "every permission")
		for _, o := range r.answers["rest_regions"].results {
			if o["slug"] == "netherlands" {
				if slug == nil {
					delete(o, "slug")
				} else {
					o["slug"] = slug
				}
			}
		}
		src, _ := r.source(50, regionMap("site.region.path"), nil)
		n, err := fetch(src)
		want(t, name, err, "region with ID 2", "\"netherlands\"", "this sync changed nothing", "leaf-amsterdam",
			"In NetBox, give it a slug of letters, digits, - and _ only")
		if n != 0 {
			t.Errorf("%s: %d devices published", name, n)
		}
	}
	// Why: without the check, two different regions give one path.
	if got := valueOf("path", []string{"emea", "netherlands/amsterdam"}); got != valueOf("path", []string{"emea", "netherlands", "amsterdam"}) {
		t.Fatalf("the collision the check prevents has changed: %q", got)
	}
}

// An answer that is not NetBox's can hold any text as an id: an error prints it on one line, without its control characters.
func TestAnIDInAnErrorIsPrintedSafely(t *testing.T) {
	const forged = "77\x1b[2J\nFAKE"
	for name, slug := range map[string]string{"bad slug": "a/b", "one slug twice": "emea"} {
		r := readPlaces(t, "every permission")
		r.add("rest_regions", map[string]any{"id": forged, "name": "x", "slug": slug, "parent": nil})
		for _, site := range r.answers["rest_sites"].results {
			site["region"] = map[string]any{"id": forged}
		}
		src, _ := r.source(50, regionMap("site.region.top"), nil)
		_, err := fetch(src)
		want(t, name, err, "77", "this sync changed nothing")
		if err != nil && strings.ContainsAny(err.Error(), "\x1b\n") {
			t.Errorf("%s: the id reached the error as NetBox sent it: %q", name, err)
		}
	}
}

// A site that the list lacks and REST doesn't give by id is one the token can't see: the sync fails and names the devices
// in it, where every other device would otherwise be left without a region.
func TestASiteTheTokenCantSeeFailsTheSync(t *testing.T) {
	r := readPlaces(t, "dcim.site limited to site-amsterdam")
	src, _ := r.source(50, regionMap("site.region.top"), nil)
	n, err := fetch(src)
	want(t, "site", err, "the token can't see the site of 6 devices (leaf-01", "dcim.site", "this sync changed nothing",
		"removed from NetBox also stays")
	if n != 0 {
		t.Errorf("%d devices published", n)
	}
	if r.askedFor("/api/dcim/sites/?id=") == 0 {
		t.Errorf("a site the list lacks was not asked for by its id: %v", r.asked)
	}
}

// graphql answers a list of devices or virtual machines as L99's third run recorded them (the site with its id, region
// and group), with the platform and the primary addresses the REST list gives for the same id, since that run read no
// platform over GraphQL.
func (r *recordedPlaces) graphql(req *http.Request, answer func(int, any)) {
	var body struct {
		Query string `json:"query"`
	}
	json.NewDecoder(req.Body).Decode(&body)
	r.queries = append(r.queries, body.Query)
	list, places, rest := "device_list", "devices_places", "rest_devices"
	if strings.Contains(body.Query, "virtual_machine_list") {
		list, places, rest = "virtual_machine_list", "virtual_machines_places", "rest_vms"
	}
	restOf := map[string]map[string]any{}
	for _, o := range r.answers[rest].results {
		restOf[fmt.Sprint(o["id"])] = o
	}
	var out []map[string]any
	for _, o := range r.answers[places].graphql {
		real := restOf[fmt.Sprint(o["id"])]
		g := map[string]any{"id": o["id"], "name": o["name"], "status": "active", "site": o["site"], "platform": nil,
			"primary_ip4": nil, "primary_ip6": nil}
		if plat := asMap(real["platform"]); plat != nil {
			g["platform"] = map[string]any{"slug": plat["slug"]}
		}
		for _, k := range []string{"primary_ip4", "primary_ip6"} {
			if ip := asMap(real[k]); ip != nil {
				g[k] = map[string]any{"address": ip["address"]}
			}
		}
		out = append(out, g)
	}
	offset, limit := 0, len(out)
	if m := regexp.MustCompile(`offset: (\d+)`).FindStringSubmatch(body.Query); m != nil {
		offset, _ = strconv.Atoi(m[1])
	}
	if m := regexp.MustCompile(`limit: (\d+)`).FindStringSubmatch(body.Query); m != nil {
		limit, _ = strconv.Atoi(m[1])
	}
	offset = min(offset, len(out))
	answer(http.StatusOK, map[string]any{"data": map[string]any{list: out[offset:min(offset+limit, len(out))]}})
}

// A virtual machine's region, over GraphQL and over REST, as a device's: through its site. One with no site has none.
func TestRegionsForVirtualMachinesOverGraphQLAndREST(t *testing.T) {
	for _, api := range []string{"graphql", "rest"} {
		r := readPlaces(t, "every permission")
		for _, vm := range r.answers["rest_vms"].results {
			if vm["name"] == "leaf-01" {
				vm["name"] = "fw-leaf-01"
			}
		}
		for _, o := range r.answers["virtual_machines_places"].graphql {
			if o["name"] == "leaf-01" {
				o["name"] = "fw-leaf-01"
			}
		}
		src, _ := r.source(50, regionMap("site.region.path"), &Filter{})
		src.cfg.API = api
		inv, err := src.Fetch(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", api, err)
		}
		got := attribute(inv, "region") + " "
		for _, w := range []string{"fw-amsterdam=emea/netherlands/amsterdam ", "fw-netherlands=emea/netherlands ", "fw-emea=emea ",
			"fw-cluster-emea= ", "fw-02= ", "fw-01= ", "leaf-twin=apac/amsterdam "} {
			if !strings.Contains(got, w) {
				t.Errorf("%s: want %q in %q", api, w, got)
			}
		}
		if api == "graphql" && !slices.ContainsFunc(r.queries, func(q string) bool { return strings.Contains(q, "virtual_machine_list") && strings.Contains(q, "site") }) {
			t.Errorf("GraphQL was not asked for the site of virtual machines: %v", r.queries)
		}
		if api == "graphql" && r.askedFor("/api/dcim/regions/") == 0 {
			t.Error("regions are read over REST")
		}
	}
}
