package sottest

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// View is what a token may not see and what a device really lacks, as the fields and limits sessions recorded them
// (L99). A related object is named as the profiles name it: platform, role, site, location, status, primary_ip4,
// primary_ip6, tags or interfaces.
type View struct {
	// Names is device i's name where it isn't Name(i), so that two can have one name, as NetBox allows in two sites. Not recorded: no
	// run seeded such devices.
	Names map[int]string
	// None is the related objects device i doesn't have, over GraphQL and REST.
	None map[int][]string
	// Hidden says whether the token may not view device i's object of that name. GraphQL then gives null or an empty
	// list, and on NetBox an error for role and site; REST still names the object, and on Nautobot at depth=1 gives
	// it without its name.
	Hidden map[string]func(i int) bool
	// Before runs before each request is answered, so a test can change the source between two reads.
	Before func(Request)
	// Answer, set, may answer a GET in place of the replay: it returns true when it did.
	Answer func(w http.ResponseWriter, r *http.Request) bool
	// IgnoreFilters answers every filter but id as if it were not there, as NetBox answers one it doesn't know.
	IgnoreFilters bool
}

// Everywhere hides an object on every device, as a missing permission does.
func Everywhere(int) bool { return true }

func (v View) lacks(i int, name string) bool { return slices.Contains(v.None[i], name) }

func (v View) hides(i int, name string) bool { return v.Hidden[name] != nil && v.Hidden[name](i) }

// relationKeys is the key each related object has in a device over GraphQL and REST, where it differs from its name.
func (s *Server) relationKeys(name string) []string {
	if name == "role" {
		return []string{"role", "device_role"}
	}
	return []string{name}
}

// nullErrors is NetBox's answer to a list that holds a device whose role or site the token may not view, or nil.
func (s *Server) nullErrors(devs []dev, asked selection, path ...any) map[string]any {
	if s.product != "netbox" {
		return nil
	}
	for j, d := range devs {
		for _, name := range []string{"role", "site"} {
			if _, in := asked[name]; in && s.View.hides(d.num, name) && !s.View.lacks(d.num, name) {
				at := append(slices.Clone(path), name)
				if len(path) == 1 && path[0] == s.list {
					at = []any{s.list, j, name}
				}
				return map[string]any{"data": nil, "errors": []any{map[string]any{"path": at, "message": fmt.Sprintf(
					"Cannot return null for non-nullable field DeviceType.%s.", name)}}}
			}
		}
	}
	return nil
}

// view is device v as the token sees it over api.
func (s *Server) view(base map[string]any, v dev, api string, shallow bool) map[string]any {
	d := s.device(base, v, api, shallow)
	for _, name := range s.View.None[v.num] {
		for _, k := range s.relationKeys(name) {
			switch {
			case name == "tags" || name == "interfaces":
				if d[k] != nil {
					d[k] = []any{}
				}
			case d[k] != nil:
				d[k] = nil
			}
		}
	}
	for name := range s.View.Hidden {
		if !s.View.hides(v.num, name) {
			continue
		}
		for _, k := range s.relationKeys(name) {
			switch {
			case api == "graphql" && (name == "tags" || name == "interfaces"):
				d[k] = []any{}
			case api == "graphql":
				d[k] = nil
			case s.product == "nautobot" && !shallow:
				if m, ok := d[k].(map[string]any); ok {
					d[k] = nameless(m)
				}
				if l, ok := d[k].([]any); ok {
					for i := range l {
						if m, ok := l[i].(map[string]any); ok {
							l[i] = nameless(m)
						}
					}
				}
			}
		}
	}
	return d
}

// nameless is a hidden object at depth=1: what names its place, and its display.
func nameless(m map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"id", "object_type", "url", "display"} {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out
}

// filtered is the devices in devs that q asks for. Every filter is judged on what the device really has, whatever the
// token may see (L99). A tag no device has is 400, and so is a filter Nautobot doesn't know.
func (s *Server) filtered(devs []dev, q url.Values) ([]dev, bool) {
	var out []dev
	for _, v := range devs {
		d := s.device(s.restDev, v, "rest", false)
		keep := true
		for k, vals := range q {
			switch k {
			case "limit", "offset", "depth", "name":
				continue
			case "id":
				keep = keep && slices.Contains(vals, fmt.Sprint(s.id(v.num, 8)))
				continue
			}
			if s.View.IgnoreFilters {
				continue
			}
			switch {
			case k == "status":
				st := s.Status[v.num]
				if st == "" {
					st = "active"
				}
				keep = keep && slices.ContainsFunc(vals, func(v string) bool { return strings.EqualFold(v, st) })
			case k == "tag" || k == "tags":
				for _, want := range vals {
					has, known := false, false
					for _, t := range list(d["tags"]) {
						m, _ := t.(map[string]any)
						if m["slug"] == want || m["name"] == want {
							known, has = true, !s.View.lacks(v.num, "tags")
						}
					}
					if !known {
						return nil, false
					}
					keep = keep && has
				}
			case k == "has_primary_ip":
				has := !s.View.lacks(v.num, "primary_ip4") || s.hasIPv6(v.num)
				keep = keep && has == (vals[0] == "true")
			default:
				name, null := strings.CutSuffix(k, "_id")
				if !null {
					name, null = strings.CutSuffix(k, "__isnull")
				}
				if s.product == "nautobot" && k != "platform__isnull" {
					return nil, false // Nautobot answers 400 to a filter it doesn't know, primary_ip4__isnull among them
				}
				if !null {
					continue // NetBox ignores a filter it doesn't know
				}
				empty := s.View.lacks(v.num, name)
				if name == "primary_ip6" {
					empty = !s.hasIPv6(v.num)
				}
				keep = keep && empty
			}
		}
		if keep {
			out = append(out, v)
		}
	}
	return out, true
}

func list(v any) []any { l, _ := v.([]any); return l }

// hasIPv6 is whether device i has an IPv6 address: none has, as in L30's seed, unless IPv6 says so.
func (s *Server) hasIPv6(i int) bool { return s.IPv6[i] != "" && !s.View.lacks(i, "primary_ip6") }

// one answers GraphQL's device(id: ...), as limits/netbox-4 recorded it, or says that query isn't one.
func (s *Server) one(w http.ResponseWriter, query string, sel selection, devs []dev) bool {
	fields, ok := sel["device"]
	if !ok || len(sel) != 1 || fields == nil {
		return false
	}
	_, after, _ := strings.Cut(query, "id:")
	id := strings.Trim(strings.TrimSpace(after[:strings.Index(after, ")")]), `"`)
	for _, v := range devs {
		if fmt.Sprint(s.id(v.num, 8)) == id {
			if errs := s.nullErrors([]dev{v}, fields, "device"); errs != nil {
				writeJSON(w, http.StatusOK, errs)
				return true
			}
			writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"device": project(s.view(s.gqlDev, v, "graphql", false), fields)}})
			return true
		}
	}
	writeJSON(w, http.StatusOK, errorsOf("Device matching query does not exist."))
	return true
}

// counted answers the interface and address lists: how many there are, and none of them.
func (s *Server) counted(w http.ResponseWriter, r *http.Request, devs []dev) bool {
	name := map[string]string{"/api/dcim/interfaces/": "interfaces", "/api/ipam/ip-addresses/": "primary_ip4"}[r.URL.Path]
	if name == "" {
		return false
	}
	n := 0
	for _, v := range devs {
		if s.View.hides(v.num, name) {
			writeJSON(w, http.StatusForbidden, map[string]string{"detail": "You do not have permission to perform this action."})
			return true
		}
		if !s.View.lacks(v.num, name) {
			n += 2
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": n, "next": nil, "previous": nil, "results": []any{}})
	return true
}
