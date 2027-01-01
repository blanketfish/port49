package bundle

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

func addrs(list string) []netip.Addr {
	var out []netip.Addr
	for _, a := range strings.Fields(list) {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestMovedAddress(t *testing.T) {
	for name, c := range map[string]struct{ old, new, from, to string }{
		"the same in another order":    {"10.0.0.1 10.0.0.2", "10.0.0.2 10.0.0.1", "", ""},
		"another order, one added":     {"10.0.0.1 10.0.0.2", "10.0.0.2 10.0.0.1 10.0.0.3", "", ""},
		"a higher one written first":   {"10.0.0.7", "10.9.0.7 10.0.0.7", "", ""},
		"the same first, others moved": {"10.0.0.1 10.0.0.2 10.0.0.3", "10.0.0.1 10.0.0.3 10.0.0.2", "", ""},
		"one more":                     {"10.0.0.1", "10.0.0.1 10.0.0.2", "", ""},
		"one of two":                   {"10.0.0.1 10.0.0.2", "10.0.0.2", "10.0.0.1, 10.0.0.2", "10.0.0.2"},
		"the second of two":            {"10.0.0.1 10.0.0.2", "10.0.0.1", "10.0.0.1, 10.0.0.2", "10.0.0.1"},
		"a lower one added":            {"10.50.0.7", "10.0.9.7 10.50.0.7", "10.50.0.7", "10.0.9.7, 10.50.0.7"},
		"a higher one added":           {"10.0.0.7", "10.0.0.7 10.99.0.7", "", ""},
		"another loopback":             {"10.0.0.7 10.60.0.7", "10.0.0.7 10.60.1.7", "10.0.0.7, 10.60.0.7", "10.0.0.7, 10.60.1.7"},
		"IPv4 added to IPv6 alone":     {"fd00::7", "10.0.0.7 fd00::7", "", "10.0.0.7"},
		"IPv6 added to IPv4":           {"10.0.0.7", "10.0.0.7 fd00::7", "", ""},
		"IPv4 replaced by IPv6":        {"10.0.0.7 fd00::7", "fd00::7", "10.0.0.7, fd00::7", "fd00::7"},
		"a link less":                  {"10.0.0.7 10.1.0.1 10.1.0.3", "10.0.0.7 10.1.0.1", "10.0.0.7, 10.1.0.1, 10.1.0.3", "10.0.0.7, 10.1.0.1"},
		"a link more, sorting last":    {"10.0.0.7 10.1.0.1", "10.0.0.7 10.1.0.1 10.1.0.3", "", ""},
		"another":                      {"10.0.0.1", "10.0.0.2", "10.0.0.1", "10.0.0.2"},
		"two others":                   {"10.0.0.10 10.0.0.9", "10.1.0.10 10.1.0.9", "10.0.0.9, 10.0.0.10", "10.1.0.9, 10.1.0.10"},
		"IPv4 only":                    {"10.0.0.1 fd00::1", "10.0.0.2 fd00::1", "10.0.0.1", "10.0.0.2"},
		"IPv6 gone":                    {"10.0.0.1 fd00::1", "10.0.0.1", "fd00::1", ""},
		"a family more":                {"10.0.0.1", "10.0.0.1 fd00::1", "", ""},
		"a first address":              {"", "10.0.0.1", "", ""},
		"none left":                    {"10.0.0.1", "", "", ""}, // max_removed_percent counts it
	} {
		if from, to := movedAddress(addrs(c.old), addrs(c.new)); from != c.from || to != c.to {
			t.Errorf("%s: %q → %q, want %q → %q", name, from, to, c.from, c.to)
		}
	}
}

// one is sw1 alone, at site and address.
func one(t *testing.T, policyText, site, address string) *policy.Policy {
	t.Helper()
	d := dev("sw1", address, map[string]string{"site": site})
	d.Transport = admission.TransportTCP
	p, err := Parse([]byte(policyText), admission.Inventory{Devices: []admission.Device{d}}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The inventory changes the address, then the policy the key. Undone in the other order each step is free. The older one alone is
// not: the old address with the new key was never in force.
func TestAnAddressAndAKeyAreUndoneInTurn(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	toCore := moveGroup(bySite, "core")
	first, second, third := one(t, bySite, "room", "10.0.0.1"), one(t, bySite, "room", "10.9.0.1"), one(t, toCore, "room", "10.9.0.1")
	b := KeysBefore{}.After(ConnectionChanges(first, second, now), BeforeOf(first, true), second, now)
	b = b.After(ConnectionChanges(second, third, now), BeforeOf(second, true), third, now)
	free := func(from, to *policy.Policy, b KeysBefore) bool {
		back, rest := b.WaysBack(ConnectionChanges(from, to, now), to, now)
		if len(back)+len(rest) != 1 {
			t.Fatalf("%v, %v", back, rest)
		}
		return len(back) == 1
	}
	if !free(third, second, b) || !free(third, first, b) {
		t.Errorf("an undo needs leave: %+v", b)
	}
	if free(third, one(t, toCore, "room", "10.0.0.1"), b) {
		t.Error("the older change alone is undone without leave")
	}
	if b = b.After(ConnectionChanges(third, second, now), BeforeOf(third, true), second, now); !free(second, first, b) {
		t.Errorf("after the undo of the key, the address needs leave: %+v", b)
	}
	// A way back from before addresses were kept is none for an address.
	old := KeysBefore{}.After(ConnectionChanges(first, second, now), BeforeOf(first, false), second, now)
	if free(second, first, old) {
		t.Error("an address comes back though nothing says it was there")
	}
}

// The policy changes the key and the inventory the address of one device: each file has its own part.
func TestTheAddressIsAlwaysTheInventorys(t *testing.T) {
	now, toCore := time.Now(), moveGroup(bySite, "core")
	old, base, new := one(t, bySite, "room", "10.0.0.1"), one(t, toCore, "room", "10.0.0.1"), one(t, toCore, "room", "10.9.0.1")
	byPolicy, byInventory := SplitConnectionChanges(old, base, new, now)
	if len(byPolicy) != 1 || byPolicy[0].Text() != "key room → key core" || len(byInventory) != 1 ||
		byInventory[0].Text() != "address 10.0.0.1 → 10.9.0.1" {
		t.Fatalf("%+v, %+v", byPolicy, byInventory)
	}
	joined := JoinConnectionChanges(append(byPolicy, byInventory...))
	if all := ConnectionChanges(old, new, now); len(joined) != 1 || joined[0] != all[0] {
		t.Errorf("joined %+v, want %+v", joined, all)
	}
}

// Strands is whether a change leaves a device with none of the addresses it had in some family, or changes its key or transport.
func TestStrands(t *testing.T) {
	for name, c := range map[string]struct {
		old, new string
		want     bool
	}{
		"another address":        {"10.0.0.1", "10.0.0.2", true},
		"IPv4 replaced":          {"10.0.0.1 fd00::1", "10.0.0.2 fd00::1", true},
		"one of two lost":        {"10.0.0.1 10.0.0.2", "10.0.0.2", false},
		"a lower one added":      {"10.0.0.7", "10.0.0.1 10.0.0.7", false},
		"another loopback":       {"10.0.0.7 10.60.0.7", "10.0.0.7 10.60.1.7", false},
		"IPv6 gone":              {"10.0.0.1 fd00::1", "10.0.0.1", true},
		"IPv4 added to IPv6 one": {"fd00::7", "10.0.0.7 fd00::7", false},
	} {
		from, to := movedAddress(addrs(c.old), addrs(c.new))
		ch := ConnectionChange{Device: "a", From: "key k", To: "key k", FromAddress: from, ToAddress: to}
		if got := ch.Strands(); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if !(ConnectionChange{Device: "a", From: "tls", To: "key k"}).Stops() || (ConnectionChange{Device: "a", From: "key k", To: "key k"}).Stops() {
		t.Error("Stops: a key change stops logins, an unchanged one does not")
	}
}
