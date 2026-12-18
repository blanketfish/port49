package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// The fields session (spec §15 L99): tenants, the location tree, virtual machines, and what a token
// that can only view gets. It starts from seedFor's objects and records every answer in full, since
// the connector's tests replay them. Each permission run is recorded as what differs from the
// superuser's answer.

const (
	viewUser = "port49-view"
	// viewTokenEnv holds the view-only user's token where run.sh made it (Nautobot, whose API gives
	// a token only to its own user). Unset, the recorder asks the API for one (NetBox).
	viewTokenEnv  = "L99_VIEW_TOKEN"
	fieldsPage    = 50
	fieldsBulkVMs = 120
)

// fieldsProduct is one product's spelling: netbox, nautobot (2.x and 3.x) or nautobot1.
func (r *recorder) fieldsProduct() string {
	if r.product == "nautobot" && r.legacy {
		return "nautobot1"
	}
	return r.product
}

// withTypes is s with each content type in add beside the ones it names, so that a custom field, a
// tag and a role can be put on a virtual machine too.
func withTypes(s step, add ...any) step {
	body := map[string]any{}
	for k, v := range s.body {
		if have, ok := v.([]any); ok && (k == "content_types" || k == "object_types") {
			v = append(slices.Clone(have), add...)
		}
		body[k] = v
	}
	s.body = body
	return s
}

// fieldsSeed is the session's objects, in order. An older spelling that a release refuses is
// recorded like any other answer.
func fieldsSeed(kind string, base []step) []step {
	var out []step
	for _, s := range base {
		switch {
		case kind == "nautobot" && s.step == "location_type":
			// Region > Site > Building > Room. The types come first: a type's parent can't change
			// once a location has it.
			types := []any{"dcim.device", "virtualization.cluster"}
			out = append(out,
				step{"type_region", "POST", "/api/dcim/location-types/", map[string]any{"name": "Region", "content_types": types}},
				step{"location_type", "POST", "/api/dcim/location-types/", map[string]any{"name": "Site", "parent": "@type_region.id", "content_types": types}},
				step{"type_building", "POST", "/api/dcim/location-types/", map[string]any{"name": "Building", "parent": "@location_type.id", "content_types": types}},
				step{"type_room", "POST", "/api/dcim/location-types/", map[string]any{"name": "Room", "parent": "@type_building.id", "content_types": types}})
		case kind == "nautobot" && s.step == "location":
			at := func(name, step0, typ, parent string) step {
				body := map[string]any{"name": name, "location_type": "@" + typ + ".id", "status": "Active"}
				if parent != "" {
					body["parent"] = "@" + parent + ".id"
				}
				return step{step0, "POST", "/api/dcim/locations/", body}
			}
			out = append(out, at("emea", "region", "type_region", ""), at("dc1", "location", "location_type", "region"),
				at("dc2", "site_2", "location_type", "region"), at("Building A", "building_1", "type_building", "location"),
				at("Building B", "building_2", "type_building", "site_2"), at("Room 1", "room_1", "type_room", "building_1"),
				at("Room 1", "room_2", "type_room", "building_2"))
		case s.step == "role" || s.step == "tag" || strings.HasPrefix(s.step, "custom_field"):
			out = append(out, withTypes(s, "virtualization.virtualmachine"))
		default:
			out = append(out, s)
		}
	}

	active, leaf, where := "active", map[string]any{"role": "@role.id"}, "site"
	place := any("@site.id")
	switch kind {
	case "nautobot":
		active, where, place = "Active", "location", "@location.id"
	case "nautobot1":
		leaf, place = map[string]any{"device_role": "@role_v1.id"}, "@site_v1.id"
	}
	device := func(name, name0 string, at any, more map[string]any) step {
		body := map[string]any{"name": name, "device_type": "@device_type.id", "status": active, where: at}
		for _, m := range []map[string]any{leaf, more} {
			for k, v := range m {
				body[k] = v
			}
		}
		return step{name0, "POST", "/api/dcim/devices/", body}
	}
	platform := map[string]any{"platform": "@platform.id"}
	out = append(out,
		step{"tenant", "POST", "/api/tenancy/tenants/", map[string]any{"name": "blue", "slug": "blue"}},
		step{"leaf_tenant", "PATCH", "/api/dcim/devices/@device.id/", map[string]any{"tenant": "@tenant.id"}},
		device("leaf-02", "device_2", place, platform), // no tenant, and no address
		device("pdu-01", "device_bare", place, nil))    // no platform either
	if kind == "nautobot" {
		out = append(out, device("room-a", "device_room_1", "@room_1.id", platform),
			device("room-b", "device_room_2", "@room_2.id", platform),
			device("region-a", "device_region", "@region.id", platform))
	}

	cluster := func(name, name0 string, more map[string]any) step {
		// NetBox and Nautobot 1.6 say type; Nautobot 2.x says cluster_type.
		body := map[string]any{"name": name, "type": "@cluster_type.id"}
		if kind == "nautobot" {
			body = map[string]any{"name": name, "cluster_type": "@cluster_type.id"}
		}
		for k, v := range more {
			body[k] = v
		}
		return step{name0, "POST", "/api/virtualization/clusters/", body}
	}
	at := map[string]any{where: place}
	if kind == "netbox" {
		// 3.7 takes site, 4.x a scope. Each ignores the other's keys.
		at["scope_type"], at["scope_id"] = "dcim.site", place
	}
	vm := func(name, name0, cluster string, more map[string]any) step {
		body := map[string]any{"name": name, "status": active, "cluster": "@" + cluster + ".id"}
		for k, v := range more {
			body[k] = v
		}
		return step{name0, "POST", "/api/virtualization/virtual-machines/", body}
	}
	tag := any(map[string]any{"slug": "port49"})
	if kind != "netbox" {
		tag = "@tag.id"
	}
	role := "@role.id"
	if kind == "nautobot1" {
		role = "@role_v1.id"
	}
	out = append(out,
		step{"cluster_type", "POST", "/api/virtualization/cluster-types/", map[string]any{"name": "kvm", "slug": "kvm"}},
		cluster("cluster-dc1", "cluster", at),
		cluster("cluster-nowhere", "cluster_bare", nil),
		vm("fw-01", "vm", "cluster", map[string]any{"tenant": "@tenant.id", "role": role, "platform": "@platform.id",
			"tags": []any{tag}, "custom_fields": map[string]any{"os_version": "10.2"}}),
		vm("fw-02", "vm_bare", "cluster_bare", nil),
		vm("leaf-01", "vm_same_name", "cluster", platform))
	if kind == "netbox" {
		// NetBox alone gives a virtual machine a site of its own.
		out = append(out, step{"vm_site", "POST", "/api/virtualization/virtual-machines/",
			map[string]any{"name": "fw-03", "status": active, "site": place}})
	}
	for i, name := range []string{"mgmt", "loopback"} {
		iface, addr := "vm_"+name, fmt.Sprintf("10.0.2.%d/32", 5+i)
		body := map[string]any{"virtual_machine": "@vm.id", "name": name}
		ip := map[string]any{"address": addr, "status": active}
		if kind == "netbox" {
			delete(ip, "status")
		} else {
			body["status"] = active
		}
		if kind == "nautobot" {
			ip["parent"] = "@prefix.id"
		} else {
			ip["assigned_object_type"], ip["assigned_object_id"] = "virtualization.vminterface", "@"+iface+".id"
		}
		out = append(out, step{iface, "POST", "/api/virtualization/interfaces/", body},
			step{iface + "_ip", "POST", "/api/ipam/ip-addresses/", ip})
		if kind == "nautobot" {
			out = append(out, step{iface + "_bind", "POST", "/api/ipam/ip-address-to-interface/",
				map[string]any{"ip_address": "@" + iface + "_ip.id", "vm_interface": "@" + iface + ".id"}})
		}
	}
	return append(out, step{"vm_primary", "PATCH", "/api/virtualization/virtual-machines/@vm.id/",
		map[string]any{"primary_ip4": "@vm_mgmt_ip.id"}})
}

// read is one question the session asks, as the superuser and as the view-only user.
type read struct{ name, query, path string }

// fieldsQueries are the GraphQL queries: everything the connector reads or will read.
func fieldsQueries(kind string) []read {
	const addr = `primary_ip4 { address } primary_ip6 { address }`
	const ifaces = `interfaces { name ip_addresses { address } }`
	switch kind {
	case "nautobot":
		return []read{
			{name: "devices", query: `{ devices(limit: 50, offset: 0) { id name status { name } platform { name network_driver } role { name } tenant { id name } location { id name } ` + addr + ` _custom_field_data tags { name } ` + ifaces + ` } }`},
			{name: "locations", query: `{ locations(limit: 50, offset: 0) { id name location_type { id name } parent { id name } } }`},
			{name: "location_types", query: `{ location_types { id name parent { id name } } }`},
			{name: "virtual_machines", query: `{ virtual_machines(limit: 50, offset: 0) { id name status { name } platform { name network_driver } role { name } tenant { name } cluster { name location { id name } } ` + addr + ` _custom_field_data tags { name } ` + ifaces + ` } }`},
			{name: "virtual_machines_2", query: `{ virtual_machines(limit: 50, offset: 50) { id name } }`},
		}
	case "nautobot1":
		return []read{
			{name: "devices", query: `{ devices(limit: 50, offset: 0) { id name status { name slug } platform { slug network_driver } device_role { slug } tenant { id name slug } site { id slug } ` + addr + ` _custom_field_data tags { slug } ` + ifaces + ` } }`},
			{name: "virtual_machines", query: `{ virtual_machines(limit: 50, offset: 0) { id name status { name slug } platform { slug network_driver } role { slug } tenant { slug } cluster { name site { slug } } ` + addr + ` _custom_field_data tags { slug } ` + ifaces + ` } }`},
			{name: "virtual_machines_2", query: `{ virtual_machines(limit: 50, offset: 50) { id name } }`},
		}
	}
	return []read{
		{name: "devices", query: `{ device_list(pagination: {offset: 0, limit: 50}) { id name status platform { slug } role { slug } tenant { id name slug } site { slug } ` + addr + ` custom_fields tags { slug } ` + ifaces + ` } }`},
		{name: "virtual_machines", query: `{ virtual_machine_list(pagination: {offset: 0, limit: 50}) { id name status platform { slug } role { slug } tenant { slug } site { slug } cluster { name } ` + addr + ` custom_fields tags { slug } ` + ifaces + ` } }`},
		{name: "virtual_machines_2", query: `{ virtual_machine_list(pagination: {offset: 50, limit: 50}) { id name } }`},
		{name: "clusters_site", query: `{ cluster_list { id name site { slug } } }`},
		{name: "clusters_scope", query: `{ cluster_list { id name scope_type } }`},
	}
}

// fieldsPaths are the REST reads.
func fieldsPaths(kind string) []read {
	vms := "/api/virtualization/virtual-machines/"
	out := []read{
		{name: "rest_device", path: "/api/dcim/devices/?name=leaf-01"},
		{name: "rest_devices", path: "/api/dcim/devices/?limit=50"},
		{name: "rest_vms", path: vms + "?limit=50"},
		{name: "rest_vm_count", path: vms + "?limit=1"},
		{name: "rest_vm", path: vms + "?name=fw-01"},
		{name: "rest_clusters", path: "/api/virtualization/clusters/"},
	}
	if kind == "nautobot" {
		out = append(out, read{name: "rest_locations", path: "/api/dcim/locations/?limit=50"},
			read{name: "rest_location_types", path: "/api/dcim/location-types/"})
		for _, rd := range slices.Clone(out) {
			sep := "&"
			if !strings.Contains(rd.path, "?") {
				sep = "?"
			}
			out = append(out, read{name: rd.name + "_depth1", path: rd.path + sep + "depth=1"})
		}
	}
	return append(out, read{name: "rest_status", path: "/api/status/"})
}

// fieldsPermissions are the object types the view-only user may view.
func fieldsPermissions(kind string) []string {
	common := []string{"dcim.device", "dcim.platform", "dcim.interface", "ipam.ipaddress", "extras.tag", "tenancy.tenant",
		"virtualization.virtualmachine", "virtualization.vminterface", "virtualization.cluster"}
	switch kind {
	case "nautobot":
		return append(common, "extras.role", "extras.status", "dcim.location", "dcim.locationtype")
	case "nautobot1":
		return append(common, "dcim.devicerole", "extras.status", "dcim.site")
	}
	return append(common, "dcim.devicerole", "dcim.site")
}

var (
	refusedField  = regexp.MustCompile(`^Cannot query field|^Field .* must (not )?have a selection`)
	refusedArg    = regexp.MustCompile(`^Unknown argument`)
	nameAt        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*`)
	emptySelect   = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*\s*(\([^)]*\))?\s*\{\s*\}`)
	topLevelArgs  = regexp.MustCompile(`^(\{\s*[a-z_]+)\([^)]*\)`)
	repeatedSpace = regexp.MustCompile(`\s+`)
)

// withoutRefused is query without the fields and arguments that body, the product's answer to it,
// refuses by name; "" when it names none, or when nothing would be left to ask.
func withoutRefused(query string, body []byte) string {
	var answer struct {
		Errors []struct {
			Message   string
			Locations []struct{ Column int }
		}
	}
	if json.Unmarshal(body, &answer) != nil {
		return ""
	}
	var columns []int
	args := false
	for _, e := range answer.Errors {
		switch {
		case refusedArg.MatchString(e.Message):
			args = true
		case refusedField.MatchString(e.Message):
			for _, l := range e.Locations {
				columns = append(columns, l.Column-1)
			}
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(columns))) // from the end, so that each column still holds
	got := query
	for _, at := range slices.Compact(columns) {
		if at < 0 || at >= len(got) {
			continue
		}
		end := at + len(nameAt.FindString(got[at:]))
		if rest := strings.TrimLeft(got[end:], " "); strings.HasPrefix(rest, "{") {
			end = len(got) - len(rest)
			for depth := 0; end < len(got); {
				c := got[end]
				end++
				if c == '{' {
					depth++
				} else if c == '}' {
					if depth--; depth == 0 {
						break
					}
				}
			}
		}
		got = got[:at] + got[end:]
	}
	if args {
		got = topLevelArgs.ReplaceAllString(got, "$1")
	}
	for emptySelect.MatchString(got) {
		got = emptySelect.ReplaceAllString(got, "")
	}
	got = strings.TrimSpace(repeatedSpace.ReplaceAllString(got, " "))
	if got == query || strings.Trim(got, "{ }") == "" {
		return ""
	}
	return got
}

// ask sends rd's query with auth, and again without what the product refuses by name, at most five
// times. Every answer is returned: the last is the one the product took, if it took any.
func (r *recorder) ask(path string, rd read, auth string) []exchange {
	var out []exchange
	query := rd.query
	for i := 0; i < 5 && query != ""; i++ {
		x, _ := r.callAs(fmt.Sprintf("%s_%d", rd.name, i), "POST", path, map[string]any{"query": query}, auth, nil)
		out = append(out, x)
		query = withoutRefused(query, x.Body)
	}
	return out
}

// follow reads rd and every next after it, at most ten pages, with auth.
func (r *recorder) follow(rd read, auth string) []exchange {
	var out []exchange
	path := rd.path
	for i := 0; i < 10 && path != ""; i++ {
		x, _ := r.callAs(fmt.Sprintf("%s_%d", rd.name, i), "GET", path, nil, auth, nil)
		out = append(out, x)
		var page struct {
			Next *string `json:"next"`
		}
		path = ""
		// One answer is enough for the count and for one device.
		if json.Unmarshal(x.Body, &page) == nil && page.Next != nil && !strings.Contains(rd.path, "limit=1") {
			if u, err := url.Parse(*page.Next); err == nil && r.ownHost(u.Host) {
				path = u.RequestURI()
			}
		}
	}
	return out
}

// difference is what a permission run's answer lacks beside the superuser's: each path (a list's
// elements share one, "[]") with how many times it is missing, null, empty, changed or extra. A last_updated that moved
// is left out: a background job may save an object between two reads.
func difference(want, got json.RawMessage) map[string]map[string]int {
	var w, g any
	if json.Unmarshal(want, &w) != nil || json.Unmarshal(got, &g) != nil {
		return map[string]map[string]int{"": {"not_json": 1}}
	}
	out := map[string]map[string]int{}
	add := func(path, what string) {
		if out[path] == nil {
			out[path] = map[string]int{}
		}
		out[path][what]++
	}
	var walk func(path string, w, g any)
	walk = func(path string, w, g any) {
		switch wt := w.(type) {
		case map[string]any:
			gt, ok := g.(map[string]any)
			if !ok {
				break
			}
			for k, v := range wt {
				if gv, ok := gt[k]; ok {
					walk(path+"."+k, v, gv)
				} else {
					add(path+"."+k, "missing")
				}
			}
			for k := range gt {
				if _, ok := wt[k]; !ok {
					add(path+"."+k, "extra")
				}
			}
			return
		case []any:
			gt, ok := g.([]any)
			if !ok {
				break
			}
			if len(gt) == 0 && len(wt) > 0 {
				add(path, "empty")
				return
			}
			byID := map[string]any{}
			for i, v := range gt {
				byID[identity(v, i)] = v
			}
			for i, v := range wt {
				if gv, ok := byID[identity(v, i)]; ok {
					walk(path+"[]", v, gv)
					delete(byID, identity(v, i))
				} else {
					add(path+"[]", "missing")
				}
			}
			for range byID {
				add(path+"[]", "extra")
			}
			return
		}
		a, _ := json.Marshal(w)
		b, _ := json.Marshal(g)
		switch {
		case string(a) == string(b):
		case g == nil:
			add(path, "null")
		case g == "":
			add(path, "empty")
		case strings.HasSuffix(path, ".last_updated"):
		default:
			add(path, "changed")
		}
	}
	walk("", w, g)
	return out
}

// identity is what a list's element is matched by: its id, else its name, else its place.
func identity(v any, i int) string {
	if m, ok := v.(map[string]any); ok {
		for _, k := range []string{"id", "name"} {
			if m[k] != nil {
				return k + "=" + fmt.Sprint(m[k])
			}
		}
	}
	return fmt.Sprint("at ", i)
}

// listed is how many objects an answer lists, and the errors it gives.
func listed(body json.RawMessage) (int, any) {
	var page struct {
		Count   *int             `json:"count"`
		Results []any            `json:"results"`
		Data    map[string][]any `json:"data"`
		Errors  any              `json:"errors"`
	}
	_ = json.Unmarshal(body, &page)
	if page.Count != nil {
		return *page.Count, page.Errors
	}
	n := len(page.Results)
	for _, l := range page.Data {
		n += len(l)
	}
	return n, page.Errors
}

// permissionRun is what the reads answer while the view-only user lacks one permission.
type permissionRun struct {
	Without string             `json:"without"`
	Changes []int              `json:"permission_change_statuses"`
	Reads   []permissionAnswer `json:"reads"`
}

type permissionAnswer struct {
	Read       string                    `json:"read"`
	Status     int                       `json:"status"`
	Count      int                       `json:"count"`
	SameAsAll  bool                      `json:"same_as_superuser"`
	Errors     any                       `json:"errors,omitempty"`
	Body       json.RawMessage           `json:"body,omitempty"` // the whole answer, when it is not 200
	Difference map[string]map[string]int `json:"difference,omitempty"`
}

// compare reads each of reads once more with auth and says how it differs from the superuser's.
func (r *recorder) compare(gqlPath string, reads []read, super map[string]json.RawMessage, auth string) []permissionAnswer {
	var out []permissionAnswer
	for _, rd := range reads {
		var x exchange
		if rd.query != "" {
			x, _ = r.callAs(rd.name, "POST", gqlPath, map[string]any{"query": rd.query}, auth, nil)
		} else {
			x, _ = r.callAs(rd.name, "GET", rd.path, nil, auth, nil)
		}
		a := permissionAnswer{Read: rd.name, Status: x.Status}
		a.Count, a.Errors = listed(x.Body)
		a.Difference = difference(super[rd.name], x.Body)
		a.SameAsAll = len(a.Difference) == 0
		if x.Status != 200 {
			a.Body = x.Body
		}
		out = append(out, a)
	}
	return out
}

// viewOnly makes the view-only user and its token, and gives its id and Authorization value. The
// password and the token are redacted from every answer, and from the requests.
func (r *recorder) viewOnly() (id any, auth string, calls []exchange) {
	token := os.Getenv(viewTokenEnv)
	if token != "" {
		r.secrets = append(r.secrets, token, token[len(token)-6:])
		x := r.call("view_user", "GET", "/api/users/users/?username="+viewUser, nil)
		var page struct {
			Results []struct{ ID any } `json:"results"`
		}
		if json.Unmarshal(x.Body, &page) != nil || len(page.Results) != 1 {
			fail("the view-only user %s is not there, though run.sh made it: status %d", viewUser, x.Status)
		}
		return page.Results[0].ID, "Token " + token, []exchange{x}
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		fail("no random password: %v", err)
	}
	password := "Aa1-" + hex.EncodeToString(raw)
	r.secrets = append(r.secrets, password)
	user := r.call("view_user", "POST", "/api/users/users/", map[string]any{"username": viewUser, "password": password})
	r.remember(user)
	// A v1 token: NetBox 4.7 issues one on request, 3.7 has no other kind. It is in "token" on 4.x
	// and in "key" on 3.7, only in this answer.
	issued, got := r.callAs("view_token", "POST", "/api/users/tokens/",
		map[string]any{"user": "@view_user.id", "version": 1, "write_enabled": false, "description": "view only"},
		r.scheme+" "+r.token, []string{"token", "key"})
	token = got["token"]
	if token == "" {
		token = got["key"]
	}
	if token == "" {
		fail("no view-only token was issued: user %d, token %d", user.Status, issued.Status)
	}
	return r.ids["view_user.id"], "Token " + token, []exchange{user, issued}
}

// fields runs the session against the product and writes its answers.
func (r *recorder) fields(gqlPath, hookURL, secret string) (problems []string, hookCalls []exchange) {
	kind := r.fieldsProduct()
	var seeded []exchange
	do := func(steps []step) []exchange {
		var out []exchange
		for _, s := range steps {
			var body any
			if s.body != nil {
				body = s.body
			}
			x := r.call(s.step, s.method, s.path, body)
			r.remember(x)
			out = append(out, x)
			fmt.Printf("sot-record: %s %s: %d\n", s.step, s.method, x.Status)
		}
		return out
	}
	seeded = do(fieldsSeed(kind, seedFor(r.product, r)))
	r.write("seed.json", seeded)
	for _, need := range []string{"device", "tenant", "cluster", "vm", "vm_mgmt", "vm_mgmt_ip"} {
		if _, ok := r.lookup(need + ".id"); !ok {
			problems = append(problems, need+" was not created; its refusal is in seed.json")
		}
	}

	var bulk []any
	for i := 1; i <= fieldsBulkVMs; i++ {
		status := "active"
		if kind == "nautobot" {
			status = "Active"
		}
		bulk = append(bulk, map[string]any{"name": fmt.Sprintf("vm-%03d", i), "status": status, "cluster": "@cluster.id"})
	}
	many := r.call("bulk_vms", "POST", "/api/virtualization/virtual-machines/", bulk)
	var created []any
	_ = json.Unmarshal(many.Body, &created)
	r.write("seed-bulk.json", map[string]any{"status": many.Status, "sent": len(bulk), "created": len(created)})
	if len(created) != len(bulk) {
		problems = append(problems, fmt.Sprintf("%d of %d virtual machines were created in bulk", len(created), len(bulk)))
	}

	// As the superuser: every answer in full, and the queries the product took.
	admin := r.scheme + " " + r.token
	super := map[string]json.RawMessage{}
	var reads []read
	var gql, rest []exchange
	for _, rd := range fieldsQueries(kind) {
		answers := r.ask(gqlPath, rd, admin)
		gql = append(gql, answers...)
		last := answers[len(answers)-1]
		var sent struct{ Query string }
		_ = json.Unmarshal(last.Request, &sent)
		if n, errs := listed(last.Body); last.Status != 200 || errs != nil {
			problems = append(problems, "GraphQL "+rd.name+" was refused in every form; see graphql.json")
		} else {
			fmt.Printf("sot-record: GraphQL %s: %d after %d tries\n", rd.name, n, len(answers))
			super[rd.name], reads = last.Body, append(reads, read{name: rd.name, query: sent.Query})
		}
	}
	for _, rd := range fieldsPaths(kind) {
		answers := r.follow(rd, admin)
		rest = append(rest, answers...)
		if answers[0].Status != 200 {
			problems = append(problems, fmt.Sprintf("%s answered %d", rd.path, answers[0].Status))
			continue
		}
		super[rd.name], reads = answers[0].Body, append(reads, rd)
	}
	r.write("graphql.json", gql)
	r.write("rest.json", rest)

	problems = append(problems, r.permissions(kind, gqlPath, reads, super)...)
	return problems, do(r.vmWebhookSteps(kind, hookURL, secret))
}

// granted is one permission of the view-only user.
type granted struct {
	objectType string
	id         any
}

func (g granted) path() string { return fmt.Sprintf("/api/users/permissions/%v/", g.id) }

// grant gives user a permission to view each of types, one permission for each.
func (r *recorder) grant(types []string, user any) (have []granted, calls []exchange, problems []string) {
	for _, t := range types {
		x := r.call("grant "+t, "POST", "/api/users/permissions/", map[string]any{"name": "view " + t, "enabled": true,
			"object_types": []any{t}, "users": []any{user}, "actions": []any{"view"}})
		calls = append(calls, x)
		var made struct{ ID any }
		if _ = json.Unmarshal(x.Body, &made); x.Status != 201 || made.ID == nil {
			problems = append(problems, fmt.Sprintf("the permission to view %s was not made (%d), so its run is missing", t, x.Status))
			continue
		}
		have = append(have, granted{t, made.ID})
	}
	return have, calls, problems
}

// permissions makes the view-only user and records what it reads with every permission, without
// each, and with none, and that it can't write.
func (r *recorder) permissions(kind, gqlPath string, reads []read, super map[string]json.RawMessage) (problems []string) {
	user, auth, calls := r.viewOnly()
	if x, _ := r.callAs("view_status", "GET", "/api/status/", nil, auth, nil); x.Status == 401 {
		r.write("permissions.json", map[string]any{"calls": append(calls, x)})
		return []string{"the product doesn't know the view-only token (401), so no permission was measured"}
	}
	none := permissionRun{Without: "every permission", Reads: r.compare(gqlPath, reads, super, auth)}

	have, made, refused := r.grant(fieldsPermissions(kind), user)
	calls, problems = append(calls, made...), append(problems, refused...)
	all := permissionRun{Without: "nothing", Reads: r.compare(gqlPath, reads, super, auth)}
	runs := []permissionRun{all}
	for _, p := range have {
		path := p.path()
		off := r.call("off "+p.objectType, "PATCH", path, map[string]any{"enabled": false})
		run := permissionRun{Without: p.objectType, Reads: r.compare(gqlPath, reads, super, auth)}
		on := r.call("on "+p.objectType, "PATCH", path, map[string]any{"enabled": true})
		run.Changes = []int{off.Status, on.Status}
		runs = append(runs, run)
		if off.Status != 200 || on.Status != 200 {
			problems = append(problems, fmt.Sprintf("the permission to view %s could not be turned off and on (%d, %d); "+
				"the runs from there on are not to be trusted", p.objectType, off.Status, on.Status))
		}
		fmt.Printf("sot-record: without %s: recorded\n", p.objectType)
	}
	// The same as the first run, or a permission did not come back.
	last := permissionRun{Without: "nothing, again", Reads: r.compare(gqlPath, reads, super, auth)}
	a, _ := json.Marshal(all.Reads)
	if b, _ := json.Marshal(last.Reads); string(a) != string(b) {
		problems = append(problems, "the answers with every permission differ between the first run and the last")
	}
	runs = append(runs, last, none)

	write, _ := r.callAs("view_write", "PATCH", "/api/dcim/devices/@device.id/", map[string]any{"comments": "written"}, auth, nil)
	if write.Status != 403 {
		problems = append(problems, fmt.Sprintf("a write with the view-only token answered %d, not 403", write.Status))
	}
	r.write("permissions.json", map[string]any{"calls": calls, "runs": runs, "write": write})
	return problems
}

// vmWebhookSteps register a webhook for virtual machines, and change, create and delete one.
func (r *recorder) vmWebhookSteps(kind, hookURL, secret string) []step {
	var steps []step
	for _, s := range webhookSteps(r.product, hookURL, secret) {
		if strings.HasPrefix(s.step, "webhook") || strings.HasPrefix(s.step, "event_rule") {
			for _, k := range []string{"content_types", "object_types"} {
				if _, ok := s.body[k]; ok {
					s.body[k] = []any{"virtualization.virtualmachine"}
				}
			}
			steps = append(steps, s)
		}
	}
	status := "active"
	if kind == "nautobot" {
		status = "Active"
	}
	vms := "/api/virtualization/virtual-machines/"
	return append(steps,
		step{"vm_update", "PATCH", vms + "@vm.id/", map[string]any{"custom_fields": map[string]any{"os_version": "10.3"}}},
		step{"vm_create", "POST", vms, map[string]any{"name": "fw-09", "status": status, "cluster": "@cluster.id"}},
		step{"vm_delete", "DELETE", vms + "@vm_create.id/", nil})
}
