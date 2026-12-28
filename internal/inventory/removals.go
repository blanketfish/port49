package inventory

import (
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/policy"
)

// HowMoved is the service's own word for a device that comes from another source than before with another address, transport or key. Like
// AttributeLost it is never in the signed list.
const HowMoved = "moved"

// AttributeLost is the service's own word for a device that kept its place in the sources and lost an attribute that a scope or a key
// group names. port49d never sees it: at an approval the service writes the words that port49d counts, or none.
const AttributeLost = "attribute_lost"

// HeldRemoval is a device that the sources no longer keep in service, and that port49 keeps until someone approves.
type HeldRemoval struct {
	Device    string `json:"device"`
	Source    string `json:"source"`
	How       string `json:"how"` // bundle.Removed, Refused, NoAddress, NoLogin
	Platform  string `json:"platform"`
	Addresses string `json:"addresses"`     // as bundle.AddressList writes them
	Was       string `json:"was"`           // hash of the record in the list in force
	Now       string `json:"now,omitempty"` // hash of the source's record; empty for How == removed
	// Why is the policy's text for How == refused: what a person must read to see the cause, such as a line lost from the configuration.
	Why string `json:"why,omitempty"`
	// Change is what else the sources give the device now, a key, transport or address, in the words of a held change. An approval of the
	// entry lets that through too, so the list shows it.
	Change string `json:"change,omitempty"`
	// Cause is why it waits, if not for the limit: see CauseUnseen. Why it waited is no part of what an approval compares.
	Cause string `json:"cause,omitempty"`
}

// The Cause of a waiting removal: none when the hour is over the limit, CauseUnseen for one that came up during an approval within the limit,
// CauseWaited for what is left of a longer list that waited, and CauseNoRecord for the hour without a record of the removals.
const (
	CauseUnseen   = "unseen"
	CauseWaited   = "waited"
	CauseNoRecord = "no_record"
	CauseMoved    = "moved" // waits for the move to another source, whatever the count
)

// removals is every device of prev that next takes out of service: one entry per source that had it, sorted by device and source, each
// device under one reason, in the order removed, refused, no address, nobody can log in. present is the names the sources give now.
// A device that moved to another source is present, so it has no entry; a source the configuration no longer names has all of its.
func removals(prev *Published, prevPol, next *policy.Policy, present map[string]bool, at time.Time) []HeldRemoval {
	if prev == nil {
		return nil
	}
	return removalsFrom(prev, prevPol, next, nil, present, at)
}

// removalsFrom is removals with source the records as the sources give them, by name, for the hash of what the device is now. With none, it is the
// record that next has, which a hold may have changed back, so the hash would differ between the look and the approval.
func removalsFrom(prev *Published, prevPol, next *policy.Policy, source map[string]admission.Device, present map[string]bool, at time.Time) []HeldRemoval {
	if prev == nil {
		return nil
	}
	newly, why := map[string]bool{}, map[string]string{}
	for _, r := range bundle.NewlyRefused(prevPol, next) {
		newly[r.Device.Name], why[r.Device.Name] = true, r.Refused
	}
	bare := map[string]bool{}
	for _, name := range bundle.Unaddressed(prevPol, next) {
		bare[name] = true
	}
	// A device that is removed, newly refused or left with no address counts under that reason only.
	lost := map[string]bool{}
	for _, name := range bundle.NoAccess(prevPol, next, at) {
		if !newly[name] && !bare[name] {
			lost[name] = true
		}
	}
	was := map[string]admission.Device{}
	for _, d := range prev.Inv.Devices {
		was[d.Name] = d
	}
	now := map[string]admission.Device{}
	for _, d := range next.Devices() {
		now[d.Name] = d
	}
	for name, d := range source {
		now[name] = d
	}
	var out []HeldRemoval
	for source, names := range prev.Doc.Sources {
		for _, name := range names {
			how := ""
			switch {
			case !present[name]:
				how = bundle.Removed
			case newly[name]:
				how = bundle.Refused
			case bare[name]:
				how = bundle.NoAddress
			case lost[name]:
				how = bundle.NoLogin
			default:
				continue
			}
			old := was[name]
			h := HeldRemoval{Device: name, Source: source, How: how, Platform: old.Platform,
				Addresses: bundle.AddressList(old.Addresses), Was: recordHash(old), Why: why[name]}
			if how != bundle.Removed {
				h.Now = recordHash(now[name])
			}
			out = append(out, h)
		}
	}
	slices.SortFunc(out, func(a, b HeldRemoval) int {
		if a.Device != b.Device {
			if a.Device < b.Device {
				return -1
			}
			return 1
		}
		if a.Source < b.Source {
			return -1
		} else if a.Source > b.Source {
			return 1
		}
		return 0
	})
	return out
}

// recordHash is the hash of one device's record as the list writes it.
func recordHash(d admission.Device) string {
	return engine.HashOf(bundle.Canonical(admission.Inventory{Devices: []admission.Device{d}}))
}

// removalMemory is how long an approved removal stays on the signed list: a port49d that was off for longer refuses the list and says so.
const removalMemory = 30 * 24 * time.Hour

// approvedList is the signed list's approved removals: the ones of the list in force that are still worth keeping, and the new ones,
// each dated at, the published_at of the list. A device has one entry, the newest. An entry goes when it is older than 30 days, when
// the device is in service again (in the inventory for removed, with an address for no_address, admitted for refused, another record than the approved one for no_login), and past the
// newest 20 000.
func approvedList(prev *Published, approved []HeldRemoval, inv admission.Inventory, next *policy.Policy, at time.Time) []bundle.ApprovedRemoval {
	in := map[string]admission.Device{}
	for _, d := range inv.Devices {
		in[d.Name] = d
	}
	entries := map[string]bundle.ApprovedRemoval{}
	if prev != nil {
		was := map[string]admission.Device{}
		for _, d := range prev.Inv.Devices {
			was[d.Name] = d
		}
		for _, a := range prev.Doc.ApprovedRemovals {
			d, there := in[a.Device]
			switch {
			case a.How == bundle.NoLogin && there && recordHash(d) != recordHash(was[a.Device]):
				continue // its record is not the one that was approved, so a login may be back, and the entry could excuse a later loss
			case at.Sub(a.At) > removalMemory:
				continue
			case a.How == bundle.Removed && there:
				continue
			case a.How == bundle.NoAddress && there && len(d.Addresses) > 0:
				continue
			case a.How == bundle.Refused && there:
				if r, ok := next.Admitted(a.Device); ok && r.Refused == "" {
					continue
				}
			}
			entries[a.Device] = a
		}
	}
	for _, r := range approved {
		switch r.How {
		case bundle.Removed, bundle.Refused, bundle.NoAddress, bundle.NoLogin:
			entries[r.Device] = bundle.ApprovedRemoval{Device: r.Device, How: r.How, At: at}
		}
	}
	out := make([]bundle.ApprovedRemoval, 0, len(entries))
	for _, a := range entries {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b bundle.ApprovedRemoval) int {
		if c := b.At.Compare(a.At); c != 0 {
			return c
		}
		return strings.Compare(a.Device, b.Device)
	})
	out = out[:min(len(out), bundle.MaxRemovals)]
	slices.SortFunc(out, func(a, b bundle.ApprovedRemoval) int { return strings.Compare(a.Device, b.Device) })
	if len(out) == 0 {
		return nil
	}
	return out
}
