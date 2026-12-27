package admission

import (
	"net/netip"
	"strings"
	"testing"
)

// A device whose site two places share has none, and must not fall to the key of its network from a group that may mean it.
func TestAnAmbiguousAttributeIsNotSentToTheNetworksKey(t *testing.T) {
	groups := []KeyGroup{
		{Attributes: map[string]string{"site": "Room 1"}, KeyRef: "room"},
		{Attributes: map[string]string{"site": "Room 2", "role": "leaf"}, KeyRef: "other"},
		{CIDR: netip.MustParsePrefix("10.0.0.0/8"), KeyRef: "net"},
	}
	dev := func(mut func(*Device)) Device {
		d := Device{Name: "a", Addresses: []netip.Addr{netip.MustParseAddr("10.1.1.1")}, Attributes: map[string]string{"role": "leaf"},
			Ambiguous: []string{"site"}}
		mut(&d)
		return d
	}
	for name, c := range map[string]struct {
		d      Device
		groups []KeyGroup
		key    string
		refuse bool
	}{
		"a group that may mean it":      {dev(func(*Device) {}), groups, "", true},
		"an unmarked device, as before": {dev(func(d *Device) { d.Ambiguous = nil }), groups, "net", false},
		"a pin on the record wins":      {dev(func(d *Device) { d.KeyRef = "pinned" }), groups, "pinned", false},
		"a pin by name wins":            {dev(func(*Device) {}), append([]KeyGroup{{Name: "a", KeyRef: "named"}}, groups...), "named", false},
		"no group names the attribute":  {dev(func(*Device) {}), groups[2:], "net", false},
		"a group that misses elsewhere": {dev(func(d *Device) { d.Attributes = map[string]string{"role": "spine"} }), []KeyGroup{groups[1], groups[2]}, "net", false},
		"a tls device takes no key":     {dev(func(d *Device) { d.Transport = TransportTLS }), groups, "", false},
	} {
		r := Resolve(c.d, c.groups)
		if c.refuse != (r.Refused != "") || r.KeyRef != c.key || c.refuse && r.Refusal != RefusedTie {
			t.Errorf("%s: key %q refused %q (%s)", name, r.KeyRef, r.Refusal, r.Refused)
		}
	}
	r := Resolve(dev(func(*Device) {}), groups)
	for _, w := range []string{"site", "doesn't choose a key", "rename one of the places", "name the device in a key group"} {
		if !strings.Contains(r.Refused, w) {
			t.Errorf("want %q in %q", w, r.Refused)
		}
	}
}
