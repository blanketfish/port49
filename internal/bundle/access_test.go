package bundle

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

// dc1 and dc2 give access, lab is used by nobody, patched delivers a deny, and extra adds a permit through its attached role.
const accessPolicy = `
platform_set: 1.4.0
scopes:
  - {name: dc1, match: {site: dc1}}
  - {name: dc2, match: {site: dc2}}
  - {name: lab, match: {site: lab}}
  - {name: old, match: {site: old}}
  - {name: extra, match: {role: spine}, attached_roles: {humans: [more]}}
  - {name: unpatched, match: {os: old}, on_missing: exclude, attached_roles: {humans: [stop]}}
roles:
  - {name: r, privilege: readonly, permit: [show **]}
  - {name: more, permit: [clear **]}
  - {name: stop, deny: [reload **], reason: not yet patched}
subjects: [{name: ops, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants:
  - {subject: ops, scope: dc1, roles: [r]}
  - {subject: ops, scope: dc2, roles: [r]}
  - {subject: ops, scope: old, roles: [r], expires: 2020-01-01}
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]
`

func accessBundle(t *testing.T, raw string, devices ...admission.Device) *policy.Policy {
	t.Helper()
	// One device that never changes: an inventory with none is another case.
	p, err := Parse([]byte(raw), admission.Inventory{Devices: append(devices, dev("still", "10.0.9.9", nil))}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// counted is what a report adds to port49_inventory_changes_total, and records is every record it writes.
func counted(rep Report) (counted, records []string) {
	for _, c := range rep.Security() {
		s := strings.TrimSpace(c.Kind + " " + c.Scope)
		records = append(records, s)
		if !c.NotCounted && c.Kind != DeviceAdded {
			counted = append(counted, s)
		}
	}
	return counted, records
}

// What opens the ticket for inventory changes: an edit of a device that port49 knows. A new device never does.
func TestWhichInventoryEditsOpenATicket(t *testing.T) {
	at := func(addr string, attrs ...string) admission.Device {
		m := map[string]string{}
		for i := 0; i < len(attrs); i += 2 {
			m[attrs[i]] = attrs[i+1]
		}
		return dev("leaf", addr, m)
	}
	pinned := at("10.0.1.1", "site", "dc1")
	pinned.KeyRef = "lab_key"
	moved := at("10.0.1.1", "site", "dc1")
	moved.Platform = "cisco_iosxe"
	none := admission.Device{}
	for _, c := range []struct {
		name     string
		old, new admission.Device // none: not in the inventory
		ticket   []string
		records  []string // those beside ticket's
	}{
		{"a new device", none, at("10.0.1.1", "site", "dc1"), nil, []string{"device_added"}},
		{"a new device in a deny's scope", none, at("10.0.1.1", "site", "dc1", "os", "old"), nil,
			[]string{"device_added", "scope_joined unpatched"}},
		{"joins a scope that a grant uses", at("10.0.1.1", "site", "dc2"), at("10.0.1.1", "site", "dc1"),
			[]string{"scope_joined dc1"}, nil},
		{"gets a site for the first time", at("10.0.1.1"), at("10.0.1.1", "site", "dc1"), []string{"scope_joined dc1"}, nil},
		{"joins a scope whose attached role permits more", at("10.0.1.1"), at("10.0.1.1", "role", "spine"),
			[]string{"scope_joined extra"}, nil},
		{"joins a scope that nobody uses", at("10.0.1.1", "site", "dc1"), at("10.0.1.1", "site", "lab"), nil, nil},
		{"joins a scope whose only grant has expired", at("10.0.1.1"), at("10.0.1.1", "site", "old"), nil, nil},
		{"joins a deny's scope", at("10.0.1.1"), at("10.0.1.1", "os", "old"), []string{"scope_joined unpatched"}, nil},
		{"leaves a deny's scope", at("10.0.1.1", "os", "old"), at("10.0.1.1", "os", "new"), []string{"scope_left unpatched"}, nil},
		{"is removed from a deny's scope", at("10.0.1.1", "os", "old"), none, nil, []string{"scope_left unpatched"}},
		{"gets another key", at("10.0.1.1", "site", "dc1"), pinned, []string{"key_ref_changed"}, nil},
		{"gets another platform", at("10.0.1.1", "site", "dc1"), moved, []string{"platform_changed"}, nil},
		{"gets one more address", at("10.0.1.1"), at("10.0.1.1 10.0.1.2"), []string{"address_added"}, nil},
		{"is newly admitted", at("192.0.2.1"), at("10.0.1.1"), []string{"address_added", "admission_changed"}, nil},
		{"an attribute no scope reads", at("10.0.1.1", "rack", "1"), at("10.0.1.1", "rack", "2"), nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			list := func(d admission.Device) *policy.Policy {
				if d.Name == "" {
					return accessBundle(t, accessPolicy)
				}
				return accessBundle(t, accessPolicy, d)
			}
			ticket, records := counted(Diff(list(c.old), list(c.new), time.Now()))
			slices.Sort(ticket)
			slices.Sort(records)
			want := append(slices.Clone(c.ticket), c.records...)
			slices.Sort(want)
			if !slices.Equal(ticket, c.ticket) || !slices.Equal(records, want) {
				t.Errorf("ticket %q, want %q; records %q, want %q", ticket, c.ticket, records, want)
			}
		})
	}
}

// A device that was removed and comes back is compared with its old record for 30 days, also after a start. Otherwise removing
// it and adding it again would be a way around the ticket.
func TestADeviceThatComesBackIsComparedWithItsOldRecord(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	was := dev("leaf", "10.0.1.1", map[string]string{"site": "dc2", "os": "old"})
	gone := accessBundle(t, accessPolicy)
	for _, c := range []struct {
		name   string
		back   admission.Device
		after  time.Duration
		ticket []string
	}{
		{"with another site", dev("leaf", "10.0.1.1", map[string]string{"site": "dc1", "os": "old"}), time.Hour,
			[]string{"scope_joined dc1"}},
		{"out of the deny's scope", dev("leaf", "10.0.1.1", map[string]string{"site": "dc2", "os": "new"}), time.Hour,
			[]string{"scope_left unpatched"}},
		{"with one more address", dev("leaf", "10.0.1.1 10.0.1.2", map[string]string{"site": "dc2", "os": "old"}), time.Hour,
			[]string{"address_added"}},
		{"as it was", was, time.Hour, nil},
		{"just before 30 days", dev("leaf", "10.0.1.1", map[string]string{"site": "dc1", "os": "old"}),
			30*24*time.Hour - time.Second, []string{"scope_joined dc1"}},
		{"after 30 days", dev("leaf", "10.0.1.1", map[string]string{"site": "dc1", "os": "old"}), 30 * 24 * time.Hour, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			between := BaselineOf(gone, now)
			between.Removed = BaselineOf(accessBundle(t, accessPolicy, was), now).RemovedAfter(between, now)
			raw, err := json.Marshal(between)
			if err != nil {
				t.Fatal(err)
			}
			var kept Baseline // as a start reads it
			if err := json.Unmarshal(raw, &kept); err != nil {
				t.Fatal(err)
			}
			back := accessBundle(t, accessPolicy, c.back)
			rep := DiffFrom(kept, back, now.Add(c.after))
			ticket, records := counted(rep)
			if !slices.Equal(ticket, c.ticket) || !slices.Contains(records, "device_added") {
				t.Errorf("ticket %q, want %q; records %q", ticket, c.ticket, records)
			}
			if left := kept.RemovedAfter(BaselineOf(back, now), now.Add(c.after)); len(left) != 0 {
				t.Errorf("still remembered: %+v", left)
			}
		})
	}
}

// Renaming a device gives the same hardware the access of another site. In one step that is a page. In two steps it is a ticket, for
// 30 days and also after a start, however the address got free.
func TestANewNameAtAnAddressThatAnotherDeviceHad(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	sw := func(name, addrs, site string) admission.Device {
		return dev(name, addrs, map[string]string{"site": site})
	}
	type step []admission.Device
	const day = 24 * time.Hour
	for _, c := range []struct {
		name   string
		steps  []step
		apart  time.Duration
		ticket []string // of the last step
	}{
		{"renamed in one step", []step{{sw("sw1", "10.0.1.1", "dc2")}, {sw("sw1b", "10.0.1.1", "dc1")}}, time.Hour, []string{"address_moved"}},
		{"renamed in two steps", []step{{sw("sw1", "10.0.1.1", "dc2")}, {}, {sw("sw1b", "10.0.1.1", "dc1")}}, time.Hour, []string{"address_reused"}},
		{"one of two addresses", []step{{sw("sw1", "10.0.1.1 10.0.1.2", "dc2")}, {sw("sw1", "10.0.1.1", "dc2")},
			{sw("sw1", "10.0.1.1", "dc2"), sw("sw1b", "10.0.1.2", "dc1")}}, time.Hour, []string{"address_reused"}},
		// sw1 comes back at another address, and the list of removed devices forgets it.
		{"the old name is back elsewhere", []step{{sw("sw1", "10.0.1.1", "dc2")}, {}, {sw("sw1", "10.0.1.5", "dc2")},
			{sw("sw1", "10.0.1.5", "dc2"), sw("sw1b", "10.0.1.1", "dc1")}}, time.Hour, []string{"address_reused"}},
		{"to a device already known", []step{{sw("sw1", "10.0.1.1", "dc2"), sw("sw2", "10.0.1.2", "dc1")}, {sw("sw2", "10.0.1.2", "dc1")},
			{sw("sw2", "10.0.1.1 10.0.1.2", "dc1")}}, time.Hour, []string{"address_added"}},
		// It is compared with its old record, so one ticket is enough.
		{"to a device that comes back", []step{{sw("sw1", "10.0.1.1", "dc2"), sw("sw2", "10.0.1.2", "dc1")}, {},
			{sw("sw2", "10.0.1.1", "dc1")}}, time.Hour, []string{"address_added"}},
		{"the same name again", []step{{sw("sw1", "10.0.1.1", "dc2")}, {}, {sw("sw1", "10.0.1.1", "dc2")}}, time.Hour, nil},
		{"an address nobody had", []step{{sw("sw1", "10.0.1.1", "dc2")}, {}, {sw("sw1b", "10.0.1.7", "dc1")}}, time.Hour, nil},
		{"just before 30 days", []step{{sw("sw1", "10.0.1.1", "dc2")}, {}, {sw("sw1b", "10.0.1.1", "dc1")}}, 30*day - time.Second,
			[]string{"address_reused"}},
		{"after 30 days", []step{{sw("sw1", "10.0.1.1", "dc2")}, {}, {sw("sw1b", "10.0.1.1", "dc1")}}, 30 * day, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			at := now
			kept := BaselineOf(accessBundle(t, accessPolicy, c.steps[0]...), at)
			var rep Report
			for i, devices := range c.steps[1:] {
				if i > 0 {
					at = at.Add(c.apart)
				}
				next := BaselineOf(accessBundle(t, accessPolicy, devices...), at)
				rep = DiffBaselines(kept, next, at)
				next.Removed, next.Freed = kept.RemovedAfter(next, at), kept.FreedAfter(next, at)
				raw, err := json.Marshal(next)
				if err != nil {
					t.Fatal(err)
				}
				kept = Baseline{} // as a start reads it
				if err := json.Unmarshal(raw, &kept); err != nil {
					t.Fatal(err)
				}
			}
			ticket, _ := counted(rep)
			if !slices.Equal(ticket, c.ticket) {
				t.Errorf("ticket %q, want %q", ticket, c.ticket)
			}
			for _, ch := range rep.Changes {
				if ch.Kind == AddressReused && (ch.Device != "sw1b" || ch.From != "sw1" || ch.To != "sw1b" || !strings.Contains(ch.Line(""), "of sw1 now belongs to the new device sw1b")) {
					t.Errorf("%+v: %s", ch, ch.Line(""))
				}
			}
		})
	}
}

// An edit of the policy alone opens no ticket for access: `port49 policy diff` covers it. An edit of a device in the same step,
// as a start can see both, is judged under the new policy, whatever the old one says.
func TestAccessIsJudgedUnderTheNewPolicy(t *testing.T) {
	dc2 := dev("leaf", "10.0.1.1", map[string]string{"site": "dc2"})
	dc1 := dev("leaf", "10.0.1.1", map[string]string{"site": "dc1"})
	swapped := strings.NewReplacer("{name: dc1, match: {site: dc1}}", "{name: dc1, match: {site: dc2}}",
		"{name: dc2, match: {site: dc2}}", "{name: dc2, match: {site: dc1}}").Replace(accessPolicy)
	renamed := strings.ReplaceAll(accessPolicy, "dc1,", "east,")
	for _, c := range []struct {
		name     string
		old, new *policy.Policy
		ticket   []string
	}{
		{"policy alone", accessBundle(t, accessPolicy, dc2), accessBundle(t, swapped, dc2), nil},
		// Under each its own policy, the device is in scope dc2 before and after.
		{"both", accessBundle(t, accessPolicy, dc2), accessBundle(t, swapped, dc1), []string{"scope_joined dc2"}},
		{"a scope the old policy lacks", accessBundle(t, accessPolicy, dc2), accessBundle(t, renamed, dc1),
			[]string{"scope_joined east"}},
	} {
		if ticket, _ := counted(Diff(c.old, c.new, time.Now())); !slices.Equal(ticket, c.ticket) {
			t.Errorf("%s: ticket %q, want %q", c.name, ticket, c.ticket)
		}
	}
}

func TestTheScopeLineSaysWhyItIsASecurityChange(t *testing.T) {
	rep := Diff(accessBundle(t, accessPolicy, dev("leaf", "10.0.1.1", nil)),
		accessBundle(t, accessPolicy, dev("leaf", "10.0.1.1", map[string]string{"site": "dc1", "os": "old"})), time.Now())
	var lines []string
	for _, c := range rep.Security() {
		lines = append(lines, c.Line(""))
	}
	if want := []string{"! scope dc1 (gives access): leaf joined", "! scope unpatched (security_log): leaf joined"}; !slices.Equal(lines, want) {
		t.Errorf("%q, want %q", lines, want)
	}
}

// The latest are kept, so a baseline can't outgrow what a start reads.
func TestRemovedDevicesAreCapped(t *testing.T) {
	now := time.Now()
	var b Baseline
	for i := range maxRemoved {
		b.Removed = append(b.Removed, RemovedDevice{BaselineDevice: BaselineDevice{Name: fmt.Sprint("old", i)}, At: now.Add(-time.Hour)})
	}
	for i := range maxFreed {
		b.Freed = append(b.Freed, FreedAddress{Address: netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), At: now.Add(-time.Hour)})
	}
	b.Devices = []BaselineDevice{{Name: "latest", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}}
	if got := b.RemovedAfter(Baseline{}, now); len(got) != maxRemoved || got[0].Name != "latest" {
		t.Errorf("%d kept, first %q", len(got), got[0].Name)
	}
	if got := b.FreedAfter(Baseline{}, now); len(got) != maxFreed || got[0].Device != "latest" {
		t.Errorf("%d addresses kept, first of %q", len(got), got[0].Device)
	}
}
