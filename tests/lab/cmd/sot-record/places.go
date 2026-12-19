package main

import (
	"encoding/json"
	"fmt"
	"slices"
)

// The places session records what the fields and limits sessions left open:
//   - NetBox's regions and site groups (#154), which the connector can't read yet: how deep one request
//     goes, what a token without them gets, and what a read shows after one is renamed or deleted;
//   - one virtual machine by its id over GraphQL, on every release, and what REST counts for virtual machines with a token that may
//     not see everything. To tell a hidden field from an empty one, the connector compares the two.
//
// Regions and site groups are three deep: emea > netherlands > amsterdam, and production > edge > edge-small. A site sits in each
// region and its group, and dc1, from the fields session, in neither. So leaf-01 and fw-01 are in no region.
// A second region and a second group have the innermost one's slug under another parent: a release that takes them can't tell a policy's
// `region: amsterdam` which one it means.

// nest is region's or site group's fields with its parents, one more than there are.
const nest = `{ id name slug parent { id slug parent { id slug parent { id slug } } } }`

var regionNames = []string{"emea", "netherlands", "amsterdam"}
var groupNames = []string{"production", "edge", "edge-small"}

// placesSeed is the fields session's objects and, on NetBox, the ones the header names. region_1 is the outermost.
func placesSeed(kind string, base []step) []step {
	out := fieldsSeed(kind, base)
	if kind != "netbox" {
		return out
	}
	for i := range regionNames {
		n := i + 1
		region := map[string]any{"name": regionNames[i], "slug": regionNames[i]}
		group := map[string]any{"name": groupNames[i], "slug": groupNames[i]}
		if i > 0 {
			region["parent"], group["parent"] = fmt.Sprintf("@region_%d.id", i), fmt.Sprintf("@group_%d.id", i)
		}
		site := "site-" + regionNames[i]
		at := fmt.Sprintf("@place_%d.id", n)
		out = append(out,
			step{fmt.Sprintf("region_%d", n), "POST", "/api/dcim/regions/", region},
			step{fmt.Sprintf("group_%d", n), "POST", "/api/dcim/site-groups/", group},
			step{fmt.Sprintf("place_%d", n), "POST", "/api/dcim/sites/", map[string]any{"name": site, "slug": site,
				"region": fmt.Sprintf("@region_%d.id", n), "group": fmt.Sprintf("@group_%d.id", n)}},
			step{fmt.Sprintf("place_device_%d", n), "POST", "/api/dcim/devices/", map[string]any{"name": "leaf-" + regionNames[i],
				"device_type": "@device_type.id", "role": "@role.id", "platform": "@platform.id", "status": "active", "site": at}},
			step{fmt.Sprintf("place_vm_%d", n), "POST", "/api/virtualization/virtual-machines/",
				map[string]any{"name": "fw-" + regionNames[i], "status": "active", "site": at}})
	}
	out = append(out,
		step{"region_other", "POST", "/api/dcim/regions/", map[string]any{"name": "apac", "slug": "apac"}},
		step{"group_other", "POST", "/api/dcim/site-groups/", map[string]any{"name": "test", "slug": "test"}},
		step{"twin_region", "POST", "/api/dcim/regions/", map[string]any{"name": "Amsterdam in apac", "slug": "amsterdam", "parent": "@region_other.id"}},
		step{"twin_group", "POST", "/api/dcim/site-groups/", map[string]any{"name": "Edge small in test", "slug": "edge-small", "parent": "@group_other.id"}},
		step{"twin_place", "POST", "/api/dcim/sites/", map[string]any{"name": "site-twin", "slug": "site-twin",
			"region": "@twin_region.id", "group": "@twin_group.id"}},
		step{"twin_device", "POST", "/api/dcim/devices/", map[string]any{"name": "leaf-twin", "device_type": "@device_type.id",
			"role": "@role.id", "platform": "@platform.id", "status": "active", "site": "@twin_place.id"}},
		// In a region and in no group, so that the two are seen apart.
		step{"place_region_only", "POST", "/api/dcim/sites/", map[string]any{"name": "site-region-only", "slug": "site-region-only",
			"region": "@region_2.id"}})
	// From 4.2 on a cluster can belong to a region and have no site. 3.7 ignores the scope, so its cluster belongs nowhere.
	return append(out,
		step{"cluster_region", "POST", "/api/virtualization/clusters/", map[string]any{"name": "cluster-emea", "type": "@cluster_type.id",
			"scope_type": "dcim.region", "scope_id": "@region_1.id"}},
		step{"cluster_region_vm", "POST", "/api/virtualization/virtual-machines/",
			map[string]any{"name": "fw-cluster-emea", "status": "active", "cluster": "@cluster_region.id"}})
}

// refusalIsAnAnswer are the steps that a release may well refuse, with nothing to look at.
var refusalIsAnAnswer = map[string]bool{"twin_region": true, "twin_group": true, "delete_outer_region": true, "delete_outer_group": true,
	"delete_outer_region_again": true}

// placesQueries are the lists over GraphQL. The virtual machines, whose query is the fields session's, come first.
func placesQueries(kind string) []read {
	var out []read
	for _, rd := range fieldsQueries(kind) {
		if rd.name == "virtual_machines" {
			out = append(out, rd)
		}
	}
	if kind != "netbox" {
		return out
	}
	const site = `site { id slug region ` + nest + ` group ` + nest + ` }`
	return append(out,
		read{name: "devices_places", query: `{ device_list(pagination: {offset: 0, limit: 50}) { id name ` + site + ` } }`},
		read{name: "virtual_machines_places", query: `{ virtual_machine_list(pagination: {offset: 0, limit: 50}) { id name ` + site + ` } }`},
		read{name: "sites", query: `{ site_list(pagination: {offset: 0, limit: 50}) { id name slug region { id slug } group { id slug } } }`},
		read{name: "regions", query: `{ region_list(pagination: {offset: 0, limit: 50}) { id name slug parent { id slug } } }`},
		read{name: "site_groups", query: `{ site_group_list(pagination: {offset: 0, limit: 50}) { id name slug parent { id slug } } }`})
}

// scopeQueries ask NetBox for the region of a cluster that belongs to one. 3.7 has no such thing, so a refusal is an answer too, and
// the query is then not asked again.
func scopeQueries(kind string) []read {
	if kind != "netbox" {
		return nil
	}
	const scope = `scope { __typename ... on RegionType { id slug } ... on SiteGroupType { id slug } ... on SiteType { id slug } }`
	return []read{
		{name: "clusters_scope", query: `{ cluster_list { id name ` + scope + ` } }`},
		{name: "virtual_machines_scope", query: `{ virtual_machine_list(pagination: {offset: 0, limit: 50}) { id name cluster { id name ` + scope + ` } } }`},
	}
}

// placesLists are the REST lists that name a region or a site group, or a site that has them.
func placesLists() []read {
	return []read{
		{name: "rest_devices", path: "/api/dcim/devices/?limit=50"},
		{name: "rest_vms", path: "/api/virtualization/virtual-machines/?limit=50"},
		{name: "rest_sites", path: "/api/dcim/sites/?limit=50"},
		{name: "rest_regions", path: "/api/dcim/regions/?limit=50"},
		{name: "rest_site_groups", path: "/api/dcim/site-groups/?limit=50"},
		{name: "rest_clusters", path: "/api/virtualization/clusters/?limit=50"},
	}
}

// placesPaths are the REST reads. A count for a region shows whether it includes the regions inside it.
func placesPaths(kind string) []read {
	const vm = "/api/virtualization/virtual-machines/"
	one := []read{
		{name: "rest_vm_by_id", path: vm + "@vm.id/"},
		{name: "rest_vm_gone_by_id", path: vm + goneID(kind, 0) + "/"},
		{name: "rest_vm_filtered_by_id", path: vm + "?id=@vm.id&limit=50"},
		{name: "rest_two_vms", path: vm + "?id=@vm.id&id=@vm_bare.id&limit=50"},
		{name: "rest_one_vm_gone", path: vm + "?id=@vm.id&id=" + goneID(kind, 0) + "&limit=50"},
	}
	for _, path := range vmCounts(kind) {
		one = append(one, read{name: countRead + path, path: path})
	}
	if kind != "netbox" {
		return one
	}
	out := append(one, placesLists()...)
	out = append(out,
		read{name: "rest_site_by_id", path: "/api/dcim/sites/@place_3.id/"},
		read{name: "rest_region_by_id", path: "/api/dcim/regions/@region_3.id/"},
		read{name: "rest_region_gone_by_id", path: "/api/dcim/regions/" + goneID(kind, 0) + "/"},
		read{name: "rest_site_group_by_id", path: "/api/dcim/site-groups/@group_3.id/"})
	for _, list := range placesCounted() {
		for _, f := range []string{"region_id=null", list.group + "_id=null", "region=emea"} {
			path := list.path + "?limit=1&" + f
			out = append(out, read{name: countRead + path, path: path})
		}
	}
	return out
}

// counted is a REST list, and its filter for a site group.
type counted struct{ path, group string }

func placesCounted() []counted {
	return []counted{{"/api/dcim/sites/", "group"}, {"/api/dcim/devices/", "site_group"}, {"/api/virtualization/virtual-machines/", "site_group"}}
}

// placesCounts are asked once, as the superuser: which filters a release takes doesn't depend on the token. A count for a region shows
// whether it includes the regions inside it, and the one for amsterdam, which is there twice, whether it means both.
func placesCounts() (paths []string) {
	for _, list := range placesCounted() {
		p := list.path + "?limit=1&"
		for _, region := range append([]string{"no-such-region"}, regionNames...) {
			paths = append(paths, p+"region="+region)
		}
		for _, group := range append([]string{"no-such-group"}, groupNames...) {
			paths = append(paths, p+list.group+"="+group)
		}
		for _, f := range []string{"region_id=null", "region=null", "region_id=@region_1.id", list.group + "_id=null", list.group + "=null",
			list.group + "_id=@group_1.id", "region_id=null&" + list.group + "_id=null"} {
			paths = append(paths, p+f)
		}
	}
	return paths
}

// placesPermissions are the object types the view-only user may view.
func placesPermissions(kind string) []string {
	types := fieldsPermissions(kind)
	if kind == "netbox" {
		types = append(types, "dcim.region", "dcim.sitegroup")
	}
	return types
}

// placesLimits are the changes to the permissions: around one virtual machine, whose role, platform, address and more may be hidden,
// and on NetBox around regions and site groups.
func placesLimits(kind string) []limit {
	off := map[string]any{"enabled": false}
	without := func(objectTypes ...string) limit {
		l := limit{name: "without", change: map[string]map[string]any{}}
		for i, t := range objectTypes {
			if i > 0 {
				l.name += " and"
			}
			l.name += " " + t
			l.change[t] = off
		}
		return l
	}
	to := func(objectType, name string, constraints map[string]any) limit {
		return limit{name: objectType + " limited to " + name,
			change: map[string]map[string]any{objectType: {"enabled": true, "constraints": constraints}}}
	}
	named := func(objectType, name string) limit { return to(objectType, name, map[string]any{"name": name}) }

	const vm = "virtualization.virtualmachine"
	out := []limit{without(vm), named(vm, "fw-02"), named(vm, "fw-01"), to("ipam.ipaddress", "nothing", noSuch)}
	for _, t := range placesPermissions(kind) {
		if t != vm && t != "dcim.device" && t != "dcim.interface" && t != "dcim.locationtype" {
			out = append(out, without(t))
		}
	}
	out = append(out, limit{name: vm + " alone", only: vm})
	if kind != "netbox" {
		return out
	}
	return append(out, without("dcim.region", "dcim.sitegroup"),
		// The one between the two is hidden: its children are there, and the way up from them isn't.
		to("dcim.region", "amsterdam and emea", map[string]any{"name__in": []any{"amsterdam", "emea"}}),
		to("dcim.sitegroup", "edge-small and production", map[string]any{"name__in": []any{"edge-small", "production"}}),
		named("dcim.region", "amsterdam"), named("dcim.region", "netherlands"), named("dcim.region", "emea"), to("dcim.region", "nothing", noSuch),
		named("dcim.sitegroup", "edge-small"), to("dcim.sitegroup", "nothing", noSuch),
		named("dcim.site", "site-amsterdam"))
}

// placesChanges rename and delete regions and site groups that sites are in. Deleting the innermost one shows what its site has
// then, and deleting the outermost one what happens to the one inside it and to that one's site. A cluster with a virtual machine
// belongs to emea, which may keep a release from deleting it. So it is tried with the cluster and, after that, without: the second
// try gets 404 if the first one worked.
func placesChanges() []step {
	const regions, groups = "/api/dcim/regions/", "/api/dcim/site-groups/"
	renamed := map[string]any{"name": "renamed", "slug": "renamed"}
	return []step{
		{"rename_region", "PATCH", regions + "@region_3.id/", renamed},
		{"delete_inner_region", "DELETE", regions + "@region_3.id/", nil},
		{"delete_outer_region", "DELETE", regions + "@region_1.id/", nil},
		{"delete_cluster_vm", "DELETE", "/api/virtualization/virtual-machines/@cluster_region_vm.id/", nil},
		{"delete_cluster", "DELETE", "/api/virtualization/clusters/@cluster_region.id/", nil},
		{"delete_outer_region_again", "DELETE", regions + "@region_1.id/", nil},
		{"rename_group", "PATCH", groups + "@group_3.id/", renamed},
		{"delete_inner_group", "DELETE", groups + "@group_3.id/", nil},
		{"delete_outer_group", "DELETE", groups + "@group_1.id/", nil},
	}
}

// placeChange is a change and what every list answers the superuser after it.
type placeChange struct {
	Change exchange   `json:"change"`
	Reads  []exchange `json:"reads"`
}

// places runs the session and writes seed.json, graphql.json, places.json and, on NetBox, counts.json and changes.json.
func (r *recorder) places(gqlPath string) (problems []string) {
	kind := r.fieldsProduct()
	seedOf := map[string]bool{}
	for _, s := range fieldsSeed(kind, seedFor(r.product, r)) {
		seedOf[s.step] = true
	}
	call := func(s step) exchange {
		var body any
		if s.body != nil {
			body = s.body
		}
		x := r.call(s.step, s.method, s.path, body)
		fmt.Printf("sot-record: %s %s: %d\n", s.step, s.method, x.Status)
		return x
	}
	var seeded []exchange
	for _, s := range placesSeed(kind, seedFor(r.product, r)) {
		x := call(s)
		r.remember(x)
		seeded = append(seeded, x)
		if !seedOf[s.step] && x.Status/100 != 2 && !refusalIsAnAnswer[s.step] {
			problems = append(problems, fmt.Sprintf("%s was refused (%d); the answer is in seed.json", s.step, x.Status))
		}
	}
	r.write("seed.json", seeded)
	vm, ok := r.lookup("vm.id")
	if !ok {
		return append(problems, "fw-01 was not created, so nothing else is recorded; its refusal is in seed.json")
	}

	// The queries the product takes, found as the superuser. Every answer on the way is in graphql.json, with its query.
	admin := r.scheme + " " + r.token
	var tries []exchange
	var lists []read
	ask := func(rd read) (query string, taken bool) {
		answers := r.ask(gqlPath, rd, admin)
		tries = append(tries, answers...)
		last := answers[len(answers)-1]
		var sent struct{ Query string }
		_ = json.Unmarshal(last.Request, &sent)
		_, errs := listed(last.Body)
		return sent.Query, last.Status == 200 && errs == nil
	}
	for _, rd := range placesQueries(kind) {
		query, ok := ask(rd)
		if !ok {
			problems = append(problems, "GraphQL "+rd.name+" was refused in every form; see graphql.json")
			continue
		}
		lists = append(lists, read{name: rd.name, query: query})
	}
	for _, rd := range scopeQueries(kind) {
		if query, ok := ask(rd); ok && query == rd.query {
			lists = append(lists, rd)
		}
	}
	reads := slices.Clone(lists)
	if len(lists) > 0 && lists[0].name == "virtual_machines" {
		there := byID(kind, "vm_by_id", "virtual_machine", vm, lists[0].query)
		if _, ok := ask(there); !ok {
			problems = append(problems, "GraphQL virtual_machine(id:) was refused; see graphql.json")
		}
		// As it was sent first, and not without a field that was refused: the connector asks like this.
		gone := byID(kind, "vm_gone_by_id", "virtual_machine", goneID(kind, 0), lists[0].query)
		tries = append(tries, r.once(gqlPath, gone, admin))
		reads = append(reads, there, gone)
	}
	r.write("graphql.json", tries)

	if kind == "netbox" {
		var counts []exchange
		for _, path := range placesCounts() {
			counts = append(counts, r.call(countRead+path, "GET", path, nil))
		}
		r.write("counts.json", counts)
	}

	recorded, more := r.limited(gqlPath, append(reads, placesPaths(kind)...), placesPermissions(kind), placesLimits(kind))
	r.write("places.json", recorded)
	problems = append(problems, more...)
	if kind != "netbox" {
		return problems
	}

	lists = append(lists, placesLists()...)
	readAll := func(change exchange) placeChange {
		c := placeChange{Change: change}
		for _, rd := range lists {
			c.Reads = append(c.Reads, r.once(gqlPath, rd, admin))
		}
		return c
	}
	var changes []placeChange
	for _, s := range placesChanges() {
		x := call(s)
		if x.Status/100 != 2 && !refusalIsAnAnswer[s.step] {
			problems = append(problems, fmt.Sprintf("%s was refused (%d); the answer is in changes.json", s.step, x.Status))
		}
		changes = append(changes, readAll(x))
	}
	r.write("changes.json", changes)
	return problems
}
