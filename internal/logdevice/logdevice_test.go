package logdevice

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/platform"
)

var t0 = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func addrs(as ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range as {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func record(name, nas string) decision.Record {
	return decision.Record{TS: t0, Event: decision.EventRedeem, Device: &decision.Device{Name: name, Address: nas}}
}

func TestFind(t *testing.T) {
	hidden := platform.HideSecrets("Key West 1")
	if hidden != platform.HideSecrets("Key West 2") || hidden == "Key West 1" {
		t.Fatalf("the two names no longer hide to the same text: %s", hidden)
	}
	two := []Device{{Name: "leaf1", Addresses: addrs("10.0.0.9")}, {Name: "Key West 1", Addresses: addrs("10.0.0.1", "2001:db8::1")},
		{Name: "Key West 2", Addresses: addrs("10.0.0.2")}}
	// Two devices that reach port49 from one address, which an inventory refuses and a caller could still pass.
	nat := []Device{{Name: "Key West 1", Addresses: addrs("10.0.0.1")}, {Name: "Key West 2", Addresses: addrs("10.0.0.1")},
		{Name: "Key West 3", Addresses: addrs("10.0.0.3")}, {Name: "leaf1", Addresses: addrs("10.0.0.3")}}
	one := two[:2]
	moved := func(at time.Time) []decision.Record {
		return []decision.Record{{TS: at, Event: decision.EventInventoryChange, Change: &decision.Change{Kind: "address_moved",
			Address: "10.0.0.1"}}}
	}
	both := []string{"Key West 1", "Key West 2"}
	for _, c := range []struct {
		what    string
		devices []Device
		log     []decision.Record
		rec     decision.Record
		name    string
		among   []string
	}{
		{"the name whole", two, nil, record("Key West 1", ""), "Key West 1", nil},
		{"the name whole, from another's address", two, nil, record("Key West 1", "10.0.0.2"), "Key West 1", nil},
		{"a whole name the inventory does not hold", two, nil, record("Key West 9", "10.0.0.1"), "", nil},
		{"hidden, by its address", two, nil, record(hidden, "10.0.0.2"), "Key West 2", nil},
		{"hidden, by its first of two addresses", two, nil, record(hidden, "10.0.0.1"), "Key West 1", nil},
		{"hidden, by its second of two addresses", two, nil, record(hidden, "2001:db8::1"), "Key West 1", nil},
		{"hidden, by its address mapped to IPv6", two, nil, record(hidden, "::ffff:10.0.0.1"), "Key West 1", nil},
		{"hidden, from no address", two, nil, record(hidden, ""), "", both},
		{"hidden, from an address of neither", two, nil, record(hidden, "10.9.9.9"), "", both},
		// Renamed since, as far as the record can say: the device at its address now is one it may be from.
		{"hidden, from the address of a device of another name", two, nil, record(hidden, "10.0.0.9"), "",
			[]string{"Key West 1", "Key West 2", "leaf1"}},
		{"hidden, one device has it, from the address of another", one, nil, record(hidden, "10.0.0.9"), "",
			[]string{"Key West 1", "leaf1"}},
		{"hidden, no device has it, from the address of one", two[:1], nil, record(hidden, "10.0.0.9"), "", []string{"leaf1"}},
		{"hidden, from an address given to another name since", two, []decision.Record{{TS: t0.Add(time.Hour),
			Event: decision.EventInventoryChange, Device: &decision.Device{Name: "leaf1"},
			Change: &decision.Change{Kind: "device_added"}}}, record(hidden, "10.0.0.9"), "",
			[]string{"Key West 1", "Key West 2", "leaf1"}},
		{"hidden, from an address moved since", two, moved(t0.Add(time.Hour)), record(hidden, "10.0.0.1"), "", both},
		{"hidden, from an address moved before", two, moved(t0.Add(-time.Hour)), record(hidden, "10.0.0.1"), "Key West 1", nil},
		{"hidden, from before the device at its address was added", two, []decision.Record{{TS: t0.Add(time.Hour),
			Event: decision.EventInventoryChange, Device: &decision.Device{Name: hidden},
			Change: &decision.Change{Kind: "device_added"}}}, record(hidden, "10.0.0.2"), "", both},
		{"hidden, from before another device was added", two, []decision.Record{{TS: t0.Add(time.Hour),
			Event: decision.EventInventoryChange, Device: &decision.Device{Name: "leaf1"},
			Change: &decision.Change{Kind: "device_added"}}}, record(hidden, "10.0.0.2"), "Key West 2", nil},
		{"hidden, from an address two share", nat, nil, record(hidden, "10.0.0.1"), "", both},
		{"hidden, from an address shared with another name", nat, nil, record(hidden, "10.0.0.3"), "Key West 3", nil},
		{"hidden, one device has it, no address", one, nil, record(hidden, ""), "Key West 1", nil},
		{"hidden, one device has it, at its address", one, nil, record(hidden, "10.0.0.1"), "Key West 1", nil},
		{"hidden, one device has it, from another address", one, nil, record(hidden, "10.9.9.9"), "", []string{"Key West 1"}},
		{"hidden, no device has it", two[:1], nil, record(hidden, "10.0.0.1"), "", nil},
		{"no device", two, nil, decision.Record{TS: t0}, "", nil},
	} {
		name, among, _ := New(c.devices, c.log).Find(c.rec)
		if name != c.name || !slices.Equal(among, c.among) {
			t.Errorf("%s: %q among %q, want %q among %q", c.what, name, among, c.name, c.among)
		}
	}
}

// A record's address says which devices it may be from only while it has not changed hands since, and is a device's.
func TestFindSaysWhenAnyDeviceMayHaveSentARecord(t *testing.T) {
	hidden := platform.HideSecrets("Key West 1")
	devices := []Device{{Name: "Key West 2", Addresses: addrs("10.0.0.2")}, {Name: "leaf1", Addresses: addrs("10.0.0.9")}}
	moved := []decision.Record{{TS: t0.Add(time.Hour), Event: decision.EventInventoryChange,
		Change: &decision.Change{Kind: "address_moved", Address: "10.0.0.9"}}}
	for _, c := range []struct {
		what string
		log  []decision.Record
		rec  decision.Record
		want bool
	}{
		{"its name whole", moved, record("leaf1", "10.0.0.9"), false},
		{"a whole name no device has", nil, record("leaf9", "10.9.9.9"), false},
		{"hidden, at its own address", nil, record(hidden, "10.0.0.2"), false},
		{"hidden, at the address of a device of another name", nil, record(hidden, "10.0.0.9"), false},
		{"hidden, at an address moved since", moved, record(hidden, "10.0.0.9"), true},
		{"hidden, at no device's address", nil, record(hidden, "10.9.9.9"), true},
	} {
		if _, _, others := New(devices, c.log).Find(c.rec); others != c.want {
			t.Errorf("%s: %v, want %v", c.what, others, c.want)
		}
	}
}

// Reading a name for secrets is slow, so each is read once however many records and devices there are: a report on
// 2,000 devices took half a minute when it was not (#129).
func TestEachNameIsReadForSecretsOnce(t *testing.T) {
	reads := map[string]int{}
	hideSecrets = func(s string) string {
		reads[s]++
		return platform.HideSecrets(s)
	}
	t.Cleanup(func() { hideSecrets = platform.HideSecrets })
	var devices []Device
	var log []decision.Record
	for i := range 20 {
		name := fmt.Sprintf("Site %d access switch", i)
		devices = append(devices, Device{Name: name, Addresses: addrs(fmt.Sprintf("10.0.0.%d", i))})
		for range 3 {
			log = append(log, decision.Record{TS: t0, Event: decision.EventInventoryChange, Device: &decision.Device{Name: name},
				Change: &decision.Change{Kind: "device_added"}})
		}
	}
	f := New(devices, log)
	for range 50 {
		f.Find(record(platform.HideSecrets("Key West 1"), "10.0.0.3"))
		for _, d := range devices {
			if !f.ChangedAfter(d.Name, t0.Add(-time.Hour)) || f.ChangedAfter(d.Name, t0) {
				t.Fatalf("%s: its change is lost", d.Name)
			}
		}
	}
	if len(reads) != len(devices) {
		t.Errorf("%d names read, want %d", len(reads), len(devices))
	}
	for name, n := range reads {
		if n != 1 {
			t.Errorf("%s: read %d times", name, n)
		}
	}
}
