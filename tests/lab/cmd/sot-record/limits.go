package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// The limits session adds to the fields session (spec §15 L99) what port49 needs to tell a
// forbidden object from one that isn't there: the interface and address lists without their
// permission, permissions limited to some objects, a token that can view devices and nothing else,
// and a wrong token. It also asks REST how many devices have a field empty, since a count that differs
// from GraphQL's shows that something is hidden, at the price of one small request.
//
// leaf-01 has platform eos, the tag port49 and an IPv4 and an IPv6 address; leaf-02 has platform junos
// and the tags port49 and edge, so a limit can hide something from one and not from the other; pdu-01
// has no platform. On Nautobot leaf-03's platform has no network_driver.

// limitCase is what the reads answer while the view-only user's permissions are changed one way.
type limitCase struct {
	Case    string        `json:"case"`
	Changes []int         `json:"permission_change_statuses,omitempty"`
	Answers []limitAnswer `json:"answers"`
	// Connector is what the connector of this checkout read with this token, when the session asks for it (sites).
	Connector any `json:"connector,omitempty"`
}

type limitAnswer struct {
	Read       string                    `json:"read"`
	Path       string                    `json:"path"`
	Status     int                       `json:"status"`
	Count      int                       `json:"count"`
	SameAsAll  bool                      `json:"same_as_every_permission"`
	Difference map[string]map[string]int `json:"difference,omitempty"`
	Body       json.RawMessage           `json:"body,omitempty"` // left out when it is the same
}

// limit is a change to the permissions: each object type's new body, and for only, every other one
// turned off.
type limit struct {
	name   string
	change map[string]map[string]any
	only   string
}

// noSuch matches no object. Interfaces and addresses have a description on every release.
var noSuch = map[string]any{"description": "port49 lab: no object has this"}

func limitCases(kind string) []limit {
	off := map[string]any{"enabled": false}
	to := func(objectType string, constraints map[string]any) map[string]map[string]any {
		return map[string]map[string]any{objectType: {"enabled": true, "constraints": constraints}}
	}
	out := []limit{
		{name: "without dcim.interface", change: map[string]map[string]any{"dcim.interface": off}},
		{name: "without ipam.ipaddress", change: map[string]map[string]any{"ipam.ipaddress": off}},
		{name: "dcim.interface limited to Management1", change: to("dcim.interface", map[string]any{"name": "Management1"})},
		{name: "dcim.interface limited to nothing", change: to("dcim.interface", noSuch)},
		{name: "virtualization.vminterface limited to nothing", change: to("virtualization.vminterface", noSuch)},
		{name: "ipam.ipaddress limited to nothing", change: to("ipam.ipaddress", noSuch)},
		{name: "dcim.platform limited to eos", change: to("dcim.platform", map[string]any{"name": "eos"})},
		{name: "ipam.ipaddress limited to IPv4", change: to("ipam.ipaddress", map[string]any{"description": "v4"})},
		{name: "extras.tag limited to edge", change: to("extras.tag", map[string]any{"name": "edge"})},
		{name: "dcim.device limited to leaf-01", change: to("dcim.device", map[string]any{"name": "leaf-01"})},
		{name: "dcim.device alone", only: "dcim.device"},
	}
	switch kind {
	case "netbox": // whose GraphQL answers a hidden role or site with an error
		out = append(out,
			limit{name: "without dcim.devicerole and dcim.site", change: map[string]map[string]any{"dcim.devicerole": off, "dcim.site": off}},
			limit{name: "without dcim.devicerole and dcim.platform", change: map[string]map[string]any{"dcim.devicerole": off, "dcim.platform": off}})
	case "nautobot":
		out = append(out,
			limit{name: "without dcim.location", change: map[string]map[string]any{"dcim.location": off}},
			limit{name: "dcim.location limited to dc2", change: to("dcim.location", map[string]any{"name": "dc2"})},
			limit{name: "without extras.status", change: map[string]map[string]any{"extras.status": off}})
	}
	return out
}

// countFilters are the ways to ask for the devices with a field empty, or with a tag or a status. Which
// of them a release takes, and what it does with one it doesn't know, is what is recorded. Two filters
// at once show whether it applies both. pdu-01 is the one without a platform. It is active and has no tag
// and no address, so an empty platform with active gives 1, and with port49, planned or an address 0.
// Only leaf-02 has both tags.
func countFilters(kind string) []string {
	if kind == "netbox" {
		return []string{"platform_id=null", "tenant_id=null", "primary_ip4_id=null", "primary_ip6_id=null",
			"primary_ip4=null", "primary_ip6=null", "primary_ip4_id__n=null", "primary_ip6_id__n=null", "has_primary_ip=false",
			"interfaces=false", "status=active", "tag=port49", "tag=port49_no_such_tag", "status=active&tag=port49", "port49_no_such_filter=1",
			"tag=port49&platform_id=null", "status=planned&platform_id=null", "status=active&platform_id=null",
			"tag=port49&tag=edge", "status=active&status=planned", "has_primary_ip=true&platform_id=null"}
	}
	status, planned, tag := "Active", "Planned", "tags"
	if kind == "nautobot1" {
		status, planned, tag = "active", "planned", "tag"
	}
	return []string{"platform__isnull=true", "platform_id=null", "platform=null", "tenant__isnull=true", "tenant_id=null", "tenant=null",
		"primary_ip4__isnull=true", "primary_ip4_id=null", "primary_ip4=null", "primary_ip6__isnull=true", "primary_ip6_id=null",
		"primary_ip6=null", "has_primary_ip=false", "has_interfaces=false",
		"status=" + status, tag + "=port49", tag + "=port49_no_such_tag", "status=" + status + "&" + tag + "=port49", "port49_no_such_filter=1",
		tag + "=port49&platform__isnull=true", tag + "=port49&platform=null",
		"status=" + planned + "&platform__isnull=true", "status=" + planned + "&platform=null",
		"status=" + status + "&platform__isnull=true", "status=" + status + "&platform=null",
		tag + "=port49&" + tag + "=edge", "status=" + status + "&status=" + planned,
		"has_primary_ip=true&platform__isnull=true", "has_primary_ip=true&platform=null"}
}

// vmCounts are the same questions about virtual machines, whose site, role and cluster may be empty too,
// and about Nautobot's clusters, which hold the place. On Nautobot the tag edge is made for devices alone:
// as a filter it gives 0, where a tag that doesn't exist is refused.
func vmCounts(kind string) (paths []string) {
	const vms, clusters = "/api/virtualization/virtual-machines/?limit=1&", "/api/virtualization/clusters/?limit=1&"
	filters := []string{"platform", "tenant", "role", "cluster", "primary_ip4", "primary_ip6"}
	if kind == "netbox" {
		for _, f := range append(filters, "site") {
			paths = append(paths, vms+f+"_id=null")
		}
		return append(paths, vms+"has_primary_ip=false", vms+"interfaces=false", vms+"tag=port49")
	}
	place, tag := "location", "tags"
	if kind == "nautobot1" {
		place, tag = "site", "tag"
	}
	for _, f := range append(filters, place) {
		paths = append(paths, vms+f+"__isnull=true", vms+f+"_id=null", vms+f+"=null")
	}
	return append(paths, vms+"has_primary_ip=false", vms+"has_interfaces=false", vms+tag+"=port49",
		vms+tag+"=edge", vms+tag+"=port49_no_such_tag",
		clusters+place+"__isnull=true", clusters+place+"_id=null", clusters+place+"=null")
}

// limitsSeed is the fields session's objects and the ones the header names.
func limitsSeed(kind string, base []step) []step {
	platform := map[string]any{"name": "junos", "slug": "junos"}
	tag := map[string]any{"name": "edge", "slug": "edge"}
	tags := []any{map[string]any{"slug": "port49"}, map[string]any{"slug": "edge"}}
	if kind != "netbox" {
		platform["network_driver"] = "juniper_junos"
		tag["content_types"] = []any{"dcim.device"}
		tags = []any{"@tag.id", "@tag_2.id"}
	}
	// The IPv4 address gets a description, so that a permission can be limited to it.
	ipv6 := map[string]any{"address": "2001:db8::5/128"}
	out := append(fieldsSeed(kind, base),
		step{"ipv4_described", "PATCH", "/api/ipam/ip-addresses/@mgmt_ip.id/", map[string]any{"description": "v4"}})
	switch kind {
	case "nautobot":
		ipv6["status"], ipv6["parent"] = "Active", "@prefix_v6.id"
		out = append(out, step{"prefix_v6", "POST", "/api/ipam/prefixes/", map[string]any{"prefix": "2001:db8::/32", "status": "Active"}})
	case "nautobot1":
		ipv6["status"] = "active"
	}
	if kind != "nautobot" {
		ipv6["assigned_object_type"], ipv6["assigned_object_id"] = "dcim.interface", "@mgmt.id"
	}
	out = append(out, step{"ipv6", "POST", "/api/ipam/ip-addresses/", ipv6})
	if kind == "nautobot" {
		out = append(out, step{"ipv6_bind", "POST", "/api/ipam/ip-address-to-interface/",
			map[string]any{"ip_address": "@ipv6.id", "interface": "@mgmt.id"}})
	}
	out = append(out, step{"ipv6_primary", "PATCH", "/api/dcim/devices/@device.id/", map[string]any{"primary_ip6": "@ipv6.id"}})
	if kind != "netbox" {
		device := map[string]any{"name": "leaf-03", "device_type": "@device_type.id", "platform": "@platform_3.id",
			"role": "@role.id", "location": "@location.id", "status": "Active"}
		if kind == "nautobot1" {
			device = map[string]any{"name": "leaf-03", "device_type": "@device_type.id", "platform": "@platform_3.id",
				"device_role": "@role_v1.id", "site": "@site_v1.id", "status": "active"}
		}
		out = append(out,
			step{"platform_3", "POST", "/api/dcim/platforms/", map[string]any{"name": "no-driver", "slug": "no-driver"}},
			step{"device_3", "POST", "/api/dcim/devices/", device})
	}
	return append(out,
		step{"platform_2", "POST", "/api/dcim/platforms/", platform},
		step{"tag_2", "POST", "/api/extras/tags/", tag},
		step{"leaf_2", "PATCH", "/api/dcim/devices/@device_2.id/", map[string]any{"platform": "@platform_2.id", "tags": tags}})
}

// limitsPaths are the REST reads: the device list, two devices by id in one request, one interface and
// one address, a count for each filter, and a location by its id.
func limitsPaths(kind string) []read {
	ids := func(n int) string {
		path := "/api/dcim/devices/?id=@device.id&id=@device_2.id"
		for i := range n - 2 {
			path += "&id=" + goneID(kind, i)
		}
		return path + "&limit=50"
	}
	out := []read{
		{name: "rest_devices", path: "/api/dcim/devices/?limit=50"},
		{name: "rest_two_devices", path: "/api/dcim/devices/?id=@device.id&id=@device_2.id&limit=50"},
		{name: "rest_one_device_gone", path: "/api/dcim/devices/?id=@device.id&id=" + goneID(kind, 0) + "&limit=50"},
		{name: "rest_twenty_ids", path: ids(20)},
		{name: fiftyIDs, path: ids(50)},
		{name: "rest_interfaces", path: "/api/dcim/interfaces/?limit=1"},
		{name: "rest_vm_interfaces", path: "/api/virtualization/interfaces/?limit=1"},
		{name: "rest_addresses", path: "/api/ipam/ip-addresses/?limit=1"},
	}
	if kind == "nautobot" {
		out = append(out, read{name: "rest_devices_depth1", path: "/api/dcim/devices/?limit=50&depth=1"},
			read{name: "rest_locations", path: "/api/dcim/locations/?limit=50"},
			read{name: "location_by_id", path: "/api/dcim/locations/@location.id/"},
			read{name: "location_filtered_by_id", path: "/api/dcim/locations/?id=@location.id&limit=50"})
	} else {
		// Both give each device's config_context, which can be large, unless told not to.
		out = append(out, read{name: "rest_devices_no_context", path: "/api/dcim/devices/?limit=50&exclude=config_context"})
	}
	for _, f := range countFilters(kind) {
		out = append(out, read{name: countRead + f, path: "/api/dcim/devices/?limit=1&" + f})
	}
	return out
}

// fiftyIDs is a read that Nautobot may drop without an answer: its uwsgi.ini allows 4096 bytes for the
// headers and the URL, whose query counts twice, and an id is 36 characters.
const fiftyIDs = "rest_fifty_ids"

// goneID is the id of no object.
func goneID(kind string, i int) string {
	if kind == "netbox" {
		return fmt.Sprint(900000 + i)
	}
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
}

var listHead = regexp.MustCompile(`^\{\s*[a-z_]+\s*(\([^)]*\))?`)

// byID is list, a query for a list, as the query called name for its one object with id, under the product's field for one.
func byID(kind, name, field string, id any, list string) read {
	arg := fmt.Sprintf("%q", fmt.Sprint(id))
	if kind == "netbox" {
		arg = fmt.Sprint(id)
	}
	return read{name: name, query: listHead.ReplaceAllString(list, "{ "+field+"(id: "+arg+")")}
}

// countRead begins the name of each count, whose answer may well be 0 or a refusal.
const countRead = "count "

// wrongTokens are Authorization values no product knows, each redacted like a real one.
func (r *recorder) wrongTokens() []string {
	raw := make([]byte, 26)
	if _, err := rand.Read(raw); err != nil {
		fail("no random token: %v", err)
	}
	token, key := hex.EncodeToString(raw[:20]), hex.EncodeToString(raw[20:])
	r.secrets = append(r.secrets, token, key)
	out := []string{"Token " + token}
	if r.scheme == "Bearer" {
		out = append(out, "Bearer nbt_"+key+"."+token)
	}
	return out
}

// limits runs the session and writes seed.json, vm-counts.json, wrong-token.json and limits.json.
func (r *recorder) limits(gqlPath string) (problems []string) {
	kind := r.fieldsProduct()
	var seeded []exchange
	for _, s := range limitsSeed(kind, seedFor(r.product, r)) {
		var body any
		if s.body != nil {
			body = s.body
		}
		x := r.call(s.step, s.method, s.path, body)
		r.remember(x)
		seeded = append(seeded, x)
		fmt.Printf("sot-record: %s %s: %d\n", s.step, s.method, x.Status)
		switch s.step {
		case "ipv4_described", "ipv6", "ipv6_primary", "platform_2", "tag_2", "leaf_2", "platform_3", "device_3":
			if x.Status/100 != 2 {
				problems = append(problems, fmt.Sprintf("%s was refused (%d); the answer is in seed.json", s.step, x.Status))
			}
		}
	}
	r.write("seed.json", seeded)

	// The query the product takes, found as the superuser.
	devices := fieldsQueries(kind)[0]
	answers := r.ask(gqlPath, devices, r.scheme+" "+r.token)
	last := answers[len(answers)-1]
	var sent struct{ Query string }
	_ = json.Unmarshal(last.Request, &sent)
	if _, errs := listed(last.Body); last.Status != 200 || errs != nil {
		problems = append(problems, "GraphQL devices was refused in every form")
	}
	id, _ := r.lookup("device.id")
	reads := append([]read{{name: "devices", query: sent.Query}, byID(kind, "device_by_id", "device", id, sent.Query)}, limitsPaths(kind)...)
	// As the superuser alone: whether a release takes the filter doesn't depend on the token.
	var vmAnswers []exchange
	for _, path := range vmCounts(kind) {
		vmAnswers = append(vmAnswers, r.call(countRead+path, "GET", path, nil))
	}
	r.write("vm-counts.json", vmAnswers)

	var wrong []exchange
	for _, auth := range r.wrongTokens() {
		for _, rd := range append([]read{{name: "status", path: "/api/status/"}}, reads...) {
			if strings.HasPrefix(rd.name, countRead) {
				continue
			}
			x := r.once(gqlPath, rd, auth)
			if x.Status == 200 && rd.query == "" && rd.name != "status" {
				problems = append(problems, fmt.Sprintf("%s answered a wrong token with 200", rd.path))
			}
			wrong = append(wrong, x)
		}
	}
	r.write("wrong-token.json", wrong)

	var types []string
	for _, t := range fieldsPermissions(kind) {
		if !strings.HasPrefix(t, "virtualization.") || t == "virtualization.vminterface" {
			types = append(types, t)
		}
	}
	recorded, more := r.limited(gqlPath, reads, types, limitCases(kind))
	r.write("limits.json", recorded)
	return append(problems, more...)
}

// once sends rd with auth, one time and without following a next.
func (r *recorder) once(gqlPath string, rd read, auth string) exchange {
	if rd.query != "" {
		x, _ := r.callAs(rd.name, "POST", gqlPath, map[string]any{"query": rd.query}, auth, nil)
		return x
	}
	r.mayDrop = rd.name == fiftyIDs
	x, _ := r.callAs(rd.name, "GET", rd.path, nil, auth, nil)
	r.mayDrop = false
	return x
}

// limited makes the view-only user and gives what each of reads answers it: with a permission to view every one of types, with each
// of limits in turn, and with none.
func (r *recorder) limited(gqlPath string, reads []read, types []string, limits []limit) (recorded map[string]any, problems []string) {
	user, auth, calls := r.viewOnly()
	every := map[string]json.RawMessage{}
	measure := func(name string, changes []int) limitCase {
		c := limitCase{Case: name, Changes: changes}
		for _, rd := range reads {
			x := r.once(gqlPath, rd, auth)
			a := limitAnswer{Read: rd.name, Path: x.Path, Status: x.Status, Body: x.Body}
			a.Count, _ = listed(x.Body)
			if want, ok := every[rd.name]; ok {
				a.Difference = difference(want, x.Body)
				if a.SameAsAll = len(a.Difference) == 0; a.SameAsAll {
					a.Body = nil
				}
			}
			c.Answers = append(c.Answers, a)
		}
		if r.probe != nil {
			c.Connector = r.probe(auth)
		}
		fmt.Printf("sot-record: %s: recorded\n", name)
		return c
	}
	// Measured before any permission is granted, so there is nothing yet to compare it with.
	none := measure("no permission", nil)

	have, made, refused := r.grant(types, user)
	calls, problems = append(calls, made...), refused
	all := measure("every permission", nil)
	for _, a := range all.Answers {
		every[a.Read] = a.Body
		if !strings.HasPrefix(a.Read, countRead) && a.Read != fiftyIDs && !strings.HasSuffix(a.Read, "_gone_by_id") && (a.Status != 200 || a.Count == 0 && !strings.HasSuffix(a.Read, "_by_id")) {
			problems = append(problems, fmt.Sprintf("with every permission %s answered %d with %d object(s)", a.Read, a.Status, a.Count))
		}
	}
	cases := []limitCase{all}
	for _, l := range limits {
		var changed []granted
		var changes []int
		for _, p := range have {
			body, ok := l.change[p.objectType]
			if l.only != "" && p.objectType != l.only {
				body, ok = map[string]any{"enabled": false}, true
			}
			if ok {
				changed = append(changed, p)
				changes = append(changes, r.call("limit "+p.objectType, "PATCH", p.path(), body).Status)
			}
		}
		c := measure(l.name, changes)
		for _, p := range changed {
			back := r.call("restore "+p.objectType, "PATCH", p.path(), map[string]any{"enabled": true, "constraints": nil})
			c.Changes = append(c.Changes, back.Status)
		}
		for _, status := range c.Changes {
			if status != 200 {
				problems = append(problems, fmt.Sprintf("%s: a change of a permission answered %d, so the cases from there on are not to be trusted", l.name, status))
				break
			}
		}
		cases = append(cases, c)
	}
	again := measure("every permission, again", nil)
	for _, a := range again.Answers {
		if !a.SameAsAll {
			problems = append(problems, a.Read+" differs between the first run with every permission and the last")
		}
	}
	return map[string]any{"calls": calls, "cases": append(cases, again, none)}, problems
}
