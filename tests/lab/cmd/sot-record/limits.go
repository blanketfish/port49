package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// The limits session adds to the fields session (spec §15 L99) what port49 needs to tell a
// forbidden object from one that isn't there: the interface and address lists without their
// permission, permissions limited to some objects, a token that can view devices and nothing else,
// and a wrong token. leaf-01 has platform eos and the tag port49; leaf-02 has platform junos and a
// second tag, so a limit hides something from one device and not from the other; pdu-01 has neither.

// limitCase is what the reads answer while the view-only user's permissions are changed one way.
type limitCase struct {
	Case    string        `json:"case"`
	Changes []int         `json:"permission_change_statuses,omitempty"`
	Answers []limitAnswer `json:"answers"`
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
	return []limit{
		{name: "without dcim.interface", change: map[string]map[string]any{"dcim.interface": off}},
		{name: "without ipam.ipaddress", change: map[string]map[string]any{"ipam.ipaddress": off}},
		{name: "dcim.interface limited to Management1", change: to("dcim.interface", map[string]any{"name": "Management1"})},
		{name: "dcim.interface limited to nothing", change: to("dcim.interface", noSuch)},
		{name: "ipam.ipaddress limited to nothing", change: to("ipam.ipaddress", noSuch)},
		{name: "dcim.platform limited to eos", change: to("dcim.platform", map[string]any{"name": "eos"})},
		{name: "extras.tag limited to port49", change: to("extras.tag", map[string]any{"name": "port49"})},
		{name: "dcim.device limited to leaf-01", change: to("dcim.device", map[string]any{"name": "leaf-01"})},
		{name: "dcim.device alone", only: "dcim.device"},
	}
}

// limitsSeed is the fields session's objects, with a second platform and a second tag on leaf-02.
func limitsSeed(kind string, base []step) []step {
	platform := map[string]any{"name": "junos", "slug": "junos"}
	tag := map[string]any{"name": "edge", "slug": "edge"}
	tags := []any{map[string]any{"slug": "port49"}, map[string]any{"slug": "edge"}}
	if kind != "netbox" {
		platform["network_driver"] = "juniper_junos"
		tag["content_types"] = []any{"dcim.device"}
		tags = []any{"@tag.id", "@tag_2.id"}
	}
	return append(fieldsSeed(kind, base),
		step{"platform_2", "POST", "/api/dcim/platforms/", platform},
		step{"tag_2", "POST", "/api/extras/tags/", tag},
		step{"leaf_2", "PATCH", "/api/dcim/devices/@device_2.id/", map[string]any{"platform": "@platform_2.id", "tags": tags}})
}

// limitsPaths are the REST reads: the device list, two devices by id in one request, and one
// interface and one address.
func limitsPaths(kind string) []read {
	out := []read{
		{name: "rest_devices", path: "/api/dcim/devices/?limit=50"},
		{name: "rest_two_devices", path: "/api/dcim/devices/?id=@device.id&id=@device_2.id&limit=50"},
		{name: "rest_interfaces", path: "/api/dcim/interfaces/?limit=1"},
		{name: "rest_addresses", path: "/api/ipam/ip-addresses/?limit=1"},
	}
	if kind == "nautobot" {
		out = append(out, read{name: "rest_devices_depth1", path: "/api/dcim/devices/?limit=50&depth=1"})
	}
	return out
}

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

// limits runs the session and writes seed.json, limits.json and wrong-token.json.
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
		if s.step == "leaf_2" && x.Status != 200 {
			problems = append(problems, fmt.Sprintf("leaf-02 did not get its platform and tags (%d), so no limit hides anything from it", x.Status))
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
	reads := append([]read{{name: "devices", query: sent.Query}}, limitsPaths(kind)...)
	ask := func(rd read, auth string) exchange {
		if rd.query != "" {
			x, _ := r.callAs(rd.name, "POST", gqlPath, map[string]any{"query": rd.query}, auth, nil)
			return x
		}
		x, _ := r.callAs(rd.name, "GET", rd.path, nil, auth, nil)
		return x
	}

	var wrong []exchange
	for _, auth := range r.wrongTokens() {
		for _, rd := range append([]read{{name: "status", path: "/api/status/"}}, reads...) {
			x := ask(rd, auth)
			if x.Status == 200 && rd.query == "" && rd.name != "status" {
				problems = append(problems, fmt.Sprintf("%s answered a wrong token with 200", rd.path))
			}
			wrong = append(wrong, x)
		}
	}
	r.write("wrong-token.json", wrong)

	user, auth, calls := r.viewOnly()
	every := map[string]json.RawMessage{}
	measure := func(name string, changes []int) limitCase {
		c := limitCase{Case: name, Changes: changes}
		for _, rd := range reads {
			x := ask(rd, auth)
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
		fmt.Printf("sot-record: %s: recorded\n", name)
		return c
	}
	// Measured before any permission is granted, so there is nothing yet to compare it with.
	none := measure("no permission", nil)

	var types []string
	for _, t := range fieldsPermissions(kind) {
		if !strings.HasPrefix(t, "virtualization.") {
			types = append(types, t)
		}
	}
	have, made, refused := r.grant(types, user)
	calls, problems = append(calls, made...), append(problems, refused...)
	all := measure("every permission", nil)
	for _, a := range all.Answers {
		every[a.Read] = a.Body
		if a.Status != 200 || a.Count == 0 {
			problems = append(problems, fmt.Sprintf("with every permission %s answered %d with %d object(s)", a.Read, a.Status, a.Count))
		}
	}
	cases := []limitCase{all}
	for _, l := range limitCases(kind) {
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
	r.write("limits.json", map[string]any{"calls": calls, "cases": append(cases, again, none)})
	return problems
}
