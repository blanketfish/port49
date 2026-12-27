package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/blanketfish/port49/internal/sot"
)

// The sites session records what the connector needs before it reads a device's site and the place inside it (spec §10, "Names that
// two places share" and "The location inside a site"), and what a stack of switches looks like:
//   - a place with the name of a site: on Nautobot a Region called dc1, on NetBox a Region called dc1 with a site in it;
//   - two sites of one name, which a release may refuse: on Nautobot dc1 under apac as well as under emea, on NetBox a second site
//     named dc1 (names are unique there, so the refusal is the answer);
//   - "Room 1" in two sites, and in two buildings of one site (NetBox: Locations, which have a site and an optional parent);
//   - what REST and GraphQL give of a device's location, and of its absence, and what a token without view on locations gets;
//   - a virtual chassis of three devices with one management address on the first, then the same address on a second member, and a
//     pair of firewalls as two devices with an address each.

var refusalIsAnAnswerSites = map[string]bool{"site_same_name": true, "vc_primary_member_2": true, "vc_ip_dup": true,
	"vc_primary_dup": true, "site_dup": true, "vc_master": true, "vc_ip_dup_bind": true}

// sitesSeed is the fields session's objects and the ones the header names.
func sitesSeed(kind string, base []step) []step {
	out := fieldsSeed(kind, base)
	active, where := "active", "site"
	if kind == "nautobot" {
		active, where = "Active", "location"
	}
	device := func(step0, name string, at any, more map[string]any) step {
		body := map[string]any{"name": name, "device_type": "@device_type.id", "role": "@role.id", "platform": "@platform.id",
			"status": active, where: at}
		for k, v := range more {
			body[k] = v
		}
		return step{step0, "POST", "/api/dcim/devices/", body}
	}
	if kind == "netbox" {
		loc := func(step0, name string, site string, parent string) step {
			body := map[string]any{"name": name, "slug": slug(name), "site": "@" + site + ".id", "status": "active"}
			if parent != "" {
				body["parent"] = "@" + parent + ".id"
			}
			return step{step0, "POST", "/api/dcim/locations/", body}
		}
		out = append(out,
			step{"site_2", "POST", "/api/dcim/sites/", map[string]any{"name": "dc2", "slug": "dc2"}},
			step{"site_same_name", "POST", "/api/dcim/sites/", map[string]any{"name": "dc1", "slug": "dc1-again"}},
			step{"region_dc1", "POST", "/api/dcim/regions/", map[string]any{"name": "dc1", "slug": "dc1-region"}},
			step{"site_in_region", "POST", "/api/dcim/sites/", map[string]any{"name": "in-region", "slug": "in-region", "region": "@region_dc1.id"}},
			loc("building_a", "Building A", "site", ""), loc("building_b", "Building B", "site", ""),
			loc("room_a", "Room 1", "site", "building_a"), loc("room_b", "Room 1", "site", "building_b"),
			loc("room_dc2", "Room 1", "site_2", ""),
			device("device_room_a", "room-a", "@site.id", map[string]any{"location": "@room_a.id"}),
			device("device_room_b", "room-b", "@site.id", map[string]any{"location": "@room_b.id"}),
			device("device_room_dc2", "room-dc2", "@site_2.id", map[string]any{"location": "@room_dc2.id"}),
			device("device_in_region", "region-dc1", "@site_in_region.id", nil))
	} else {
		at := func(name, step0, typ, parent string) step {
			body := map[string]any{"name": name, "location_type": "@" + typ + ".id", "status": "Active"}
			if parent != "" {
				body["parent"] = "@" + parent + ".id"
			}
			return step{step0, "POST", "/api/dcim/locations/", body}
		}
		out = append(out,
			at("dc1", "region_dc1", "type_region", ""), at("apac", "region_apac", "type_region", ""),
			at("dc1", "site_dup", "location_type", "region_apac"),
			at("Building C", "building_3", "type_building", "location"), at("Room 1", "room_3", "type_room", "building_3"),
			device("device_room_c", "room-c", "@room_3.id", nil),
			device("device_region_dc1", "region-dc1", "@region_dc1.id", nil),
			device("device_dup_dc1", "dup-dc1", "@site_dup.id", nil))
	}

	// Interfaces and addresses, as the fields session makes them.
	address := func(name, addr, iface string) []step {
		ip := map[string]any{"address": addr}
		if kind == "nautobot" {
			ip["status"], ip["parent"] = "Active", "@prefix.id"
			return []step{{name, "POST", "/api/ipam/ip-addresses/", ip},
				{name + "_bind", "POST", "/api/ipam/ip-address-to-interface/", map[string]any{"ip_address": "@" + name + ".id", "interface": "@" + iface + ".id"}}}
		}
		ip["assigned_object_type"], ip["assigned_object_id"] = "dcim.interface", "@"+iface+".id"
		return []step{{name, "POST", "/api/ipam/ip-addresses/", ip}}
	}
	nic := func(name, dev string) step {
		body := map[string]any{"device": "@" + dev + ".id", "name": "mgmt", "type": "virtual"}
		if kind == "nautobot" {
			body["status"] = "Active"
		}
		return step{name, "POST", "/api/dcim/interfaces/", body}
	}
	place := any("@site.id")
	if kind == "nautobot" {
		place = "@location.id"
	}
	for i := 1; i <= 3; i++ {
		d := fmt.Sprintf("vc_%d", i)
		out = append(out, device(d, fmt.Sprintf("vc-%d", i), place, nil), nic(d+"_nic", d))
	}
	out = append(out, address("vc_ip", "10.9.0.1/32", "vc_1_nic")...)
	out = append(out,
		step{"vc", "POST", "/api/dcim/virtual-chassis/", map[string]any{"name": "stack-1"}},
		step{"vc_member_1", "PATCH", "/api/dcim/devices/@vc_1.id/", map[string]any{"virtual_chassis": "@vc.id", "vc_position": 1, "vc_priority": 255}},
		step{"vc_member_2", "PATCH", "/api/dcim/devices/@vc_2.id/", map[string]any{"virtual_chassis": "@vc.id", "vc_position": 2, "vc_priority": 100}},
		step{"vc_member_3", "PATCH", "/api/dcim/devices/@vc_3.id/", map[string]any{"virtual_chassis": "@vc.id", "vc_position": 3, "vc_priority": 50}},
		step{"vc_master", "PATCH", "/api/dcim/virtual-chassis/@vc.id/", map[string]any{"master": "@vc_1.id"}},
		step{"vc_primary_member_1", "PATCH", "/api/dcim/devices/@vc_1.id/", map[string]any{"primary_ip4": "@vc_ip.id"}},
		// The address is on member 1's interface, so a second member can't carry it as its own; and the same address on member 2's.
		step{"vc_primary_member_2", "PATCH", "/api/dcim/devices/@vc_2.id/", map[string]any{"primary_ip4": "@vc_ip.id"}})
	dup := address("vc_ip_dup", "10.9.0.1/32", "vc_2_nic")
	out = append(out, dup...)
	out = append(out, step{"vc_primary_dup", "PATCH", "/api/dcim/devices/@vc_2.id/", map[string]any{"primary_ip4": "@vc_ip_dup.id"}})

	// A device at the other site, with an address: it keeps its site when the first one's name is shared.
	out = append(out, device("leaf_dc2", "leaf-dc2", "@site_2.id", nil), nic("leaf_dc2_nic", "leaf_dc2"))
	out = append(out, address("leaf_dc2_ip", "10.9.2.1/32", "leaf_dc2_nic")...)
	out = append(out, step{"leaf_dc2_primary", "PATCH", "/api/dcim/devices/@leaf_dc2.id/", map[string]any{"primary_ip4": "@leaf_dc2_ip.id"}})

	// A second member of the stack with an address of its own.
	out = append(out, address("vc_3_ip", "10.9.0.3/32", "vc_3_nic")...)
	out = append(out, step{"vc_3_primary", "PATCH", "/api/dcim/devices/@vc_3.id/", map[string]any{"primary_ip4": "@vc_3_ip.id"}})

	// A firewall pair is two devices with an address each.
	for i, n := range []string{"a", "b"} {
		d := "fw_pair_" + n
		out = append(out, device(d, "fw-pair-"+n, place, nil), nic(d+"_nic", d))
		out = append(out, address(d+"_ip", fmt.Sprintf("10.9.1.%d/32", i+1), d+"_nic")...)
		out = append(out, step{d + "_primary", "PATCH", "/api/dcim/devices/@" + d + ".id/", map[string]any{"primary_ip4": "@" + d + "_ip.id"}})
	}
	return out
}

func slug(name string) string {
	out := []byte{}
	for _, c := range []byte(name) {
		switch {
		case c >= 'A' && c <= 'Z':
			out = append(out, c+'a'-'A')
		case c == ' ':
			out = append(out, '-')
		default:
			out = append(out, c)
		}
	}
	return string(out)
}

// sitesQueries are the GraphQL lists: the device's place, its chassis, and the locations themselves.
func sitesQueries(kind string) []read {
	if kind == "nautobot" {
		return []read{
			{name: "devices_places", query: `{ devices(limit: 200, offset: 0) { id name location { id name location_type { id name } parent { id name } } virtual_chassis { id name master { id name } } vc_position vc_priority primary_ip4 { address } } }`},
			{name: "locations", query: `{ locations(limit: 200, offset: 0) { id name location_type { id name } parent { id name } } }`},
			{name: "location_types", query: `{ location_types { id name parent { id name } } }`},
			{name: "virtual_chassis", query: `{ virtual_chassis { id name master { id name } members { id name } } }`},
			{name: "virtual_machines_places", query: `{ virtual_machines(limit: 50, offset: 0) { id name cluster { name location { id name } } } }`},
		}
	}
	return []read{
		{name: "devices_places", query: `{ device_list(pagination: {offset: 0, limit: 200}) { id name site { id slug } location { id slug name parent { id slug } } virtual_chassis { id name master { id name } } vc_position vc_priority primary_ip4 { address } } }`},
		{name: "locations", query: `{ location_list(pagination: {offset: 0, limit: 200}) { id name slug site { id slug } parent { id slug } } }`},
		{name: "virtual_chassis", query: `{ virtual_chassis_list { id name master { id name } members { id name } } }`},
		{name: "virtual_machines_places", query: `{ virtual_machine_list(pagination: {offset: 0, limit: 50}) { id name site { id slug } location { id slug } cluster { name } } }`},
	}
}

// sitesPaths are the REST reads, and the counts of devices without a place.
func sitesPaths(kind string) []read {
	out := []read{
		{name: "rest_devices", path: "/api/dcim/devices/?limit=200"},
		{name: "rest_vms", path: "/api/virtualization/virtual-machines/?limit=50"},
		{name: "rest_locations", path: "/api/dcim/locations/?limit=200"},
		{name: "rest_virtual_chassis", path: "/api/dcim/virtual-chassis/?limit=50"},
	}
	if kind == "nautobot" {
		out = append(out, read{name: "rest_location_types", path: "/api/dcim/location-types/"},
			read{name: "rest_devices_depth1", path: "/api/dcim/devices/?limit=200&depth=1"},
			read{name: "rest_vms_depth1", path: "/api/virtualization/virtual-machines/?limit=50&depth=1"})
		for _, f := range []string{"location__isnull=true", "location_id=null", "location=null", "location=dc1"} {
			out = append(out, read{name: countRead + f, path: "/api/dcim/devices/?limit=1&" + f})
		}
		return out
	}
	for _, f := range []string{"location_id=null", "location_id=@room_a.id", "location=null", "location=room-1", "site=dc1&location_id=null"} {
		out = append(out, read{name: countRead + f, path: "/api/dcim/devices/?limit=1&" + f})
	}
	out = append(out, read{name: countRead + "vm location_id=null", path: "/api/virtualization/virtual-machines/?limit=1&location_id=null"})
	return out
}

// sitesLimits are the permissions changed: locations hidden, and on Nautobot the types too.
func sitesLimits(kind string) []limit {
	off := map[string]any{"enabled": false}
	out := []limit{{name: "without dcim.location", change: map[string]map[string]any{"dcim.location": off}}}
	if kind == "nautobot" {
		return append(out,
			limit{name: "without dcim.locationtype", change: map[string]map[string]any{"dcim.locationtype": off}},
			limit{name: "without dcim.location and dcim.locationtype", change: map[string]map[string]any{"dcim.location": off, "dcim.locationtype": off}},
			limit{name: "dcim.location limited to dc1", change: map[string]map[string]any{"dcim.location": {"enabled": true, "constraints": map[string]any{"name": "dc1"}}}},
			limit{name: "dcim.location limited to nothing", change: map[string]map[string]any{"dcim.location": {"enabled": true, "constraints": noSuch}}},
			limit{name: "dcim.device alone", only: "dcim.device"})
	}
	return append(out,
		limit{name: "dcim.location limited to Building A", change: map[string]map[string]any{"dcim.location": {"enabled": true, "constraints": map[string]any{"name": "Building A"}}}},
		limit{name: "dcim.location limited to nothing", change: map[string]map[string]any{"dcim.location": {"enabled": true, "constraints": noSuch}}},
		limit{name: "dcim.device alone", only: "dcim.device"})
}

func sitesPermissions(kind string) []string {
	types := fieldsPermissions(kind)
	if kind == "netbox" {
		types = append(types, "dcim.location", "dcim.virtualchassis")
	} else {
		types = append(types, "dcim.virtualchassis")
	}
	return types
}

// sites runs the session and writes seed.json, graphql.json and sites.json.
func (r *recorder) sites(gqlPath string) (problems []string) {
	kind := r.fieldsProduct()
	seedOf := map[string]bool{}
	for _, s := range fieldsSeed(kind, seedFor(r.product, r)) {
		seedOf[s.step] = true
	}
	var seeded []exchange
	for _, s := range sitesSeed(kind, seedFor(r.product, r)) {
		x := r.call(s.step, s.method, s.path, s.body)
		fmt.Printf("sot-record: %s %s: %d\n", s.step, s.method, x.Status)
		r.remember(x)
		seeded = append(seeded, x)
		if !seedOf[s.step] && x.Status/100 != 2 && !refusalIsAnAnswerSites[s.step] {
			problems = append(problems, fmt.Sprintf("%s was refused (%d); the answer is in seed.json", s.step, x.Status))
		}
	}
	r.write("seed.json", seeded)
	if _, ok := r.lookup("device.id"); !ok {
		return append(problems, "leaf-01 was not created, so nothing else is recorded; its refusal is in seed.json")
	}
	r.probe = r.connectorProbe(kind)
	admin := r.scheme + " " + r.token
	var tries []exchange
	var reads []read
	for _, rd := range sitesQueries(kind) {
		answers := r.ask(gqlPath, rd, admin)
		tries = append(tries, answers...)
		last := answers[len(answers)-1]
		var sent struct{ Query string }
		_ = json.Unmarshal(last.Request, &sent)
		if _, errs := listed(last.Body); last.Status != 200 || errs != nil {
			problems = append(problems, "GraphQL "+rd.name+" was refused in every form; see graphql.json")
			continue
		}
		reads = append(reads, read{name: rd.name, query: sent.Query})
	}
	r.write("graphql.json", tries)
	recorded, more := r.limited(gqlPath, append(reads, sitesPaths(kind)...), sitesPermissions(kind), sitesLimits(kind))
	r.write("sites.json", recorded)
	return append(problems, more...)
}

// connectorProbe reads the stack with this checkout's connector, as the token of auth, through the run's HTTPS proxy. On Nautobot it
// reads twice: as seeded, with two sites named dc1, and with the one under apac renamed. Nothing it says holds the token.
func (r *recorder) connectorProbe(kind string) func(string) any {
	url := "https://127.0.0.1:" + os.Getenv("L32_HOST_PORT")
	ca := filepath.Join(os.Getenv("L32_PKI"), "ca.pem")
	return func(auth string) any {
		token := auth[strings.Index(auth, " ")+1:]
		read := func() map[string]any {
			var log bytes.Buffer
			src, err := sot.New(sot.Config{Name: "lab", Product: kind, URL: url, CAFile: ca, Token: sot.NewSecret(token), API: "auto",
				PageSize: 50, Mapping: sot.Mapping{Addresses: sot.Addresses{Primary: true}}, Log: &log})
			if err != nil {
				return map[string]any{"error": err.Error()}
			}
			inv, err := src.Fetch(context.Background())
			site, location := map[string]string{}, map[string]string{}
			for _, d := range inv.Devices {
				site[d.Name], location[d.Name] = d.Attributes["site"], d.Attributes["location"]
			}
			res := map[string]any{"devices": len(inv.Devices), "site": site, "location": location,
				"said": strings.Split(strings.TrimSpace(log.String()), "\n")}
			if err != nil {
				res["error"] = err.Error()
			}
			return res
		}
		out := map[string]any{"as_seeded": read()}
		if id, ok := r.lookup("site_dup.id"); ok && kind == "nautobot" {
			rename := func(name string) {
				r.call("probe rename", "PATCH", fmt.Sprintf("/api/dcim/locations/%v/", id), map[string]any{"name": name})
			}
			rename("dc1-apac")
			out["second_dc1_renamed"] = read()
			rename("dc1")
		}
		return out
	}
}
