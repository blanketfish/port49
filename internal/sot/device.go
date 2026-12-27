package sot

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
)

// Mapping is how a source's devices become port49's (decision 31): which
// are kept (Filter), which facts become attributes (Map), which addresses
// each has (Addresses), and how a platform slug becomes a platform name
// (Aliases, over the built-in table).
type Mapping struct {
	// Map is attribute → path; the attribute "platform" is the device's
	// platform. Empty is the profile's default.
	Map       map[string]string
	Filter    Filter
	Addresses Addresses
	// Aliases are the source's platform_aliases, keys in lower case.
	Aliases map[string]string
	// Transport is every device's, "" for none written, which is tcp.
	// TransportField, set, is the custom_fields.<key> that wins over it per
	// device (spec §10, "A synced device's transport").
	Transport, TransportField string
	// onTLS is the devices the last bundle published holds on TLS, by name:
	// neither an emptied field nor a lost configuration line moves one to tcp.
	onTLS map[string]bool
	// places is what Source.regions found for the map's trees, by path.
	places map[string]map[string]string
	// placed is what Source.places found for the places in the map, by attribute: the name each device's own location has for it.
	// dropped is, by attribute, the own locations whose name two places share, which the attribute is not given.
	placed  map[string]map[string]string
	dropped map[string]map[string]bool
}

// Filter keeps a device only when every rule set holds.
type Filter struct {
	// Status is the statuses kept, lower case; empty keeps every status.
	Status []string
	// Tags are tags a device must carry, every one.
	Tags         []string
	HasPrimaryIP bool
}

// Addresses is which of a device's addresses admit it.
type Addresses struct {
	Primary       bool
	Interfaces    []string
	AllInterfaces bool
}

func (m Mapping) needsInterfaces() bool {
	return m.Addresses.AllInterfaces || len(m.Addresses.Interfaces) > 0
}

// NoAttribute, as a map's path, leaves a built-in attribute out.
const NoAttribute = "none"

// mapOf is the map in force on p: the profile's built-in map, with m.Map
// added. A line for a built-in name wins, and NoAttribute leaves one out.
func (m Mapping) mapOf(p Profile) map[string]string {
	if len(m.Map) == 0 {
		return p.defaultMap
	}
	out := make(map[string]string, len(p.defaultMap)+len(m.Map))
	maps.Copy(out, p.defaultMap)
	for attr, path := range m.Map {
		if path == NoAttribute {
			delete(out, attr)
		} else {
			out[attr] = path
		}
	}
	return out
}

// BuiltIn says whether attr is in every profile's built-in map.
func BuiltIn(attr string) bool {
	for _, p := range profiles {
		if _, ok := p.defaultMap[attr]; !ok {
			return false
		}
	}
	return true
}

// InForce is the map in force on the named profile, as sorted attr=path words.
func (m Mapping) InForce(profile string) string {
	mp := m.mapOf(profiles[profile])
	var out []string
	for _, k := range sortedKeys(mp) {
		out = append(out, k+"="+mp[k])
	}
	return strings.Join(out, " ")
}

// check says what m asks of p that p does not give over api, before
// anything is read: a path the profile does not record, one that only
// GraphQL gives of a virtual machine, or interfaces over REST.
func (m Mapping) check(p Profile, api string) error {
	if api == "rest" && m.needsInterfaces() {
		return fmt.Errorf("addresses names interfaces, which REST does not give in the device list: use api: " +
			"graphql, or addresses: {primary: true}")
	}
	mp := m.mapOf(p)
	for _, attr := range sortedKeys(mp) {
		path := mp[attr]
		if path == "status" || customKey.MatchString(path) {
			continue
		}
		if why := RefusedPath(path); why != "" {
			return fmt.Errorf("map.%s: %s", attr, why)
		}
		f, ok := p.fieldOf(path)
		if _, _, tree := treePath(path); tree && !ok {
			return fmt.Errorf("map.%s: %s is not read on profile %s: %s has no regions or site groups. Map "+
				"location_type.<type> for a level of its tree of locations, or a custom field", attr, path, p.Name,
				productName(p.Product))
		}
		if !ok {
			return fmt.Errorf("map.%s: %s is not read on profile %s; it reads %s", attr, path, p.Name,
				strings.Join(p.paths(), ", "))
		}
		if _, written := m.Map[attr]; f.over(api) == nil && (written || attr != "location") {
			// Only a virtual machine has such a field (Profile.virtualMachines).
			return fmt.Errorf("map.%s: %s is not read over REST for %s on profile %s; read GraphQL, or map "+
				"location_type.<type>", attr, path, p.kind().many, p.Name)
		}
	}
	return nil
}

// selection is what a GraphQL read asks for under m: id (the list's key,
// L32), name, status, the primary addresses, and only what the map, the
// filter and the address rule read.
func (m Mapping) selection(p Profile) selection {
	s := selection{}
	s.add([]string{"id"})
	s.add([]string{"name"})
	s.add(p.status.graphql)
	s.add([]string{"primary_ip4", "address"})
	s.add([]string{"primary_ip6", "address"})
	if len(m.Filter.Tags) > 0 {
		s.add([]string{"tags", p.tagKey})
	}
	if m.needsInterfaces() {
		s.add([]string{"interfaces", "name"})
		s.add([]string{"interfaces", "ip_addresses", "address"})
	}
	if m.TransportField != "" {
		s.add(p.customFields.graphql)
	}
	for _, path := range m.mapOf(p) {
		switch {
		case path == "status":
		case customKey.MatchString(path):
			s.add(p.customFields.graphql)
		default:
			f, _ := p.fieldOf(path)
			s.add(f.graphql)
			if path == "location.name" && p.locations || path == "location.slug" {
				// Which location it is, so that two of one name can be told apart.
				s.add(append(slices.Clone(p.kind().place), "id"))
			}
		}
	}
	return s
}

// idShape is an ID a line can show: NetBox's number or Nautobot's UUID.
var idShape = regexp.MustCompile(`^[0-9A-Za-z-]{1,64}$`)

// statusText is raw's status, lower case.
func statusText(p Profile, api string, raw map[string]any) string {
	return strings.ToLower(str(lookup(raw, p.status.over(api))))
}

// primary is raw's primary IPv4 and IPv6 address, "" for none.
func primary(raw map[string]any) (p4, p6 string) {
	return str(lookup(raw, []string{"primary_ip4", "address"})), str(lookup(raw, []string{"primary_ip6", "address"}))
}

// carriesTag is whether raw carries tag.
func carriesTag(p Profile, raw map[string]any, tag string) bool {
	return slices.ContainsFunc(list(raw["tags"]), func(t any) bool { return str(asMap(t)[p.tagKey]) == tag })
}

// keeps is whether m's filter keeps raw.
func (m Mapping) keeps(p Profile, api string, raw map[string]any) bool {
	if len(m.Filter.Status) > 0 && !slices.Contains(m.Filter.Status, statusText(p, api, raw)) {
		return false
	}
	for _, want := range m.Filter.Tags {
		if !carriesTag(p, raw, want) {
			return false
		}
	}
	p4, p6 := primary(raw)
	return !m.Filter.HasPrimaryIP || p4 != "" || p6 != ""
}

// device is one source device as port49's, and whether the filter keeps it.
// notes are what could not be read, said once each by the caller; each
// names the device by its name only where the name can reach a line. A
// device never carries a key assignment (spec §13, decision 30).
func (m Mapping) device(p Profile, api string, raw map[string]any) (admission.Device, bool, []string) {
	name, _ := raw["name"].(string)
	d := admission.Device{Name: name, Transport: m.defaultTransport()}
	label := name
	if !bundle.NameOK(name) {
		label = "with an unusable name"
	}
	if id := keyOf(raw, "id"); idShape.MatchString(id) {
		d.SourceID = id
		if p.machines {
			d.SourceID += " (virtual machine)" // NetBox numbers devices and virtual machines both from 1
		}
	}
	if !m.keeps(p, api, raw) {
		return d, false, nil
	}
	var notes []string
	status := statusText(p, api, raw)
	p4, p6 := primary(raw)
	seen := map[netip.Addr]bool{}
	add := func(s, where string) {
		if s == "" {
			return
		}
		a, err := addrOf(s)
		if err != nil {
			notes = append(notes, fmt.Sprintf(p.kind().one+" %s: %s %v; it is left out of the device's addresses", label,
				where, err))
			return
		}
		if !seen[a] {
			seen[a] = true
			d.Addresses = append(d.Addresses, a)
		}
	}
	if m.Addresses.Primary {
		add(p4, "primary_ip4")
		add(p6, "primary_ip6")
	}
	if m.needsInterfaces() {
		skipped := 0
		for i, itf := range list(raw["interfaces"]) {
			im := asMap(itf)
			if !m.Addresses.AllInterfaces && !slices.Contains(m.Addresses.Interfaces, str(im["name"])) {
				continue
			}
			for j, ip := range list(im["ip_addresses"]) {
				s := str(asMap(ip)["address"])
				// Pre-flight M13: an address that cannot source TACACS+ to
				// port49d, and that every device may hold, is left out; kept,
				// two devices sharing one would refuse every sync. A
				// link-local is judged without its zone, so fe80::1%eth0 is
				// one of these, not a device's note.
				if a, err := addrOf(unzoned(s)); err == nil && !sourceable(a) {
					skipped++
					continue
				}
				add(s, fmt.Sprintf("interfaces[%d].ip_addresses[%d]", i, j))
			}
		}
		if skipped > 0 {
			notes = append(notes, "interface addresses that cannot source TACACS+ (loopback, link-local, "+
				"multicast, unspecified) are left out of every device's addresses")
		}
	}
	slices.SortFunc(d.Addresses, func(a, b netip.Addr) int { return a.Compare(b) })
	mp := m.mapOf(p)
	for _, attr := range sortedKeys(mp) {
		path := mp[attr]
		var v string
		_, placed := m.placed[attr]
		switch {
		case placed:
			key := p.placeKey(api, path, raw)
			v = m.placed[attr][key]
			if v == "" && m.dropped[attr][key] {
				d.Ambiguous = append(d.Ambiguous, attr)
			}
		case path == "status":
			v = status
		case customKey.MatchString(path):
			key := strings.TrimPrefix(path, "custom_fields.")
			cv, present := asMap(lookup(raw, p.customFields.over(api)))[key]
			var ok bool
			if v, ok = scalar(cv); present && cv != nil && !ok {
				notes = append(notes, fmt.Sprintf(p.kind().one+" %s: custom field %s is not a string, number or boolean; "+
					"attribute %s is left unset", label, key, attr))
			}
		case m.places[path] != nil:
			if _, _, tree := treePath(path); tree {
				v = m.places[path][p.ownSite(raw)]
			} else {
				v = m.places[path][p.placeKey(api, path, raw)]
			}
		default:
			v = str(lookup(raw, p.fields[path].over(api)))
		}
		if v == "" {
			continue // unset: spec §5.5's on_missing decides what that means
		}
		if attr == "platform" {
			d.Platform = platformName(v, m.Aliases)
			continue
		}
		if d.Attributes == nil {
			d.Attributes = map[string]string{}
		}
		d.Attributes[attr] = v
	}
	if m.TransportField == "" && m.Transport == "" && m.onTLS[name] {
		d.Transport = admission.TransportTLSUnconfirmed
		notes = append(notes, fmt.Sprintf(p.kind().one+" %s was on TLS, and its source in port49-inventory.yaml has no transport "+
			"or transport_field now, so port49d will refuse it once this is published: put those lines back as they "+
			"were, and restart port49-inventory. Don't guess: transport: tcp would move every device of the source to the "+
			"shared key, and transport: tls would move every one to TLS", label))
	}
	if m.TransportField != "" {
		var note string
		if d.Transport, note = m.transport(name, m.transportValue(p, api, raw)); note != "" {
			notes = append(notes, fmt.Sprintf(p.kind().one+" %s %s", label, note))
		}
	}
	return d, true, notes
}

func (m Mapping) defaultTransport() string {
	if m.Transport == "" {
		return admission.TransportTCP
	}
	return m.Transport
}

// transportValue is what raw's transport field holds, nil for nothing.
func (m Mapping) transportValue(p Profile, api string, raw map[string]any) any {
	return asMap(lookup(raw, p.customFields.over(api)))[strings.TrimPrefix(m.TransportField, "custom_fields.")]
}

// blank is whether a custom field's value is none: absent, null or white space.
func blank(v any) bool {
	s, isString := v.(string)
	return v == nil || isString && strings.TrimSpace(s) == ""
}

// transport is the transport of the device name whose field holds v, and what
// to say of one port49d will refuse, without the value (spec §10, "A synced
// device's transport"). White space around the value is dropped, since no
// screen shows it. A device on TLS leaves it only for a field that says tcp;
// until then it is TransportTLSUnconfirmed, which the next sync reads as on
// TLS.
func (m Mapping) transport(name string, v any) (transport, note string) {
	if s := strings.TrimSpace(str(v)); s == admission.TransportTCP || s == admission.TransportTLS {
		return s, ""
	}
	def, key := m.defaultTransport(), strings.TrimPrefix(m.TransportField, "custom_fields.")
	switch {
	case blank(v) && (def == admission.TransportTLS || !m.onTLS[name]):
		return def, ""
	case m.onTLS[name]:
		return admission.TransportTLSUnconfirmed, fmt.Sprintf("was on TLS, and its custom field %s doesn't say tls or "+
			"tcp, so port49d will refuse it once this is published: if transport in port49-inventory.yaml changed, put it "+
			"back and restart port49-inventory; otherwise write tls in the field, or tcp to move the device to the shared "+
			"key", key)
	default:
		return admission.TransportInvalid, fmt.Sprintf("has no usable transport: its custom field %s holds something "+
			"other than tcp or tls, so port49d will refuse it once this is published: write one of them, in lower case "+
			"and with nothing else", key)
	}
}

// sourceable is whether a can be the source address of a device's TACACS+
// connection to port49d: not loopback (127/8, ::1), link-local (fe80::/10,
// 169.254/16), multicast or unspecified. Private and global unicast are.
func sourceable(a netip.Addr) bool {
	return !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && !a.IsLinkLocalMulticast() &&
		!a.IsInterfaceLocalMulticast() && !a.IsUnspecified()
}

var (
	errNotIP = errors.New("is not an IP address")
	errZoned = errors.New("has a zone, which no source carries")
)

// addrOf is an address as the products write one, with or without its
// prefix length (L27: "10.0.1.5/32"), as the one host it names: the prefix
// length is whatever the operator typed, and never widens it to a range or
// refuses it. An IPv4-mapped address is its IPv4 address, as port49d unmaps
// a source, so two devices sharing one collide. A zone (free text to netip,
// "/64" included) is the one thing refused.
func addrOf(s string) (netip.Addr, error) {
	if strings.Contains(s, "%") {
		return netip.Addr{}, errZoned
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Unmap(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, errNotIP
	}
	return a.Unmap(), nil
}

// unzoned is s without its zone, its prefix length kept.
func unzoned(s string) string {
	i := strings.IndexByte(s, '%')
	if i < 0 {
		return s
	}
	if j := strings.IndexByte(s[i:], '/'); j >= 0 {
		return s[:i] + s[i+j:]
	}
	return s[:i]
}

func lookup(v any, path []string) any {
	for _, k := range path {
		v = asMap(v)[k]
	}
	return v
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

func list(v any) []any { l, _ := v.([]any); return l }

func str(v any) string { s, _ := v.(string); return s }

// scalar is v as an attribute value: a string as it is, a number as its
// text, a boolean as true or false. Anything else is not one.
func scalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return "", false
}
