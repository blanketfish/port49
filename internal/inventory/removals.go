package inventory

import (
	"slices"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/policy"
)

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
}

// removals is every device of prev that next takes out of service: one entry per source that had it, sorted by device and source, each
// device under one reason, in the order removed, refused, no address, nobody can log in. present is the names the sources give now.
// A device that moved to another source is present, so it has no entry; a source the configuration no longer names has all of its.
func removals(prev *Published, prevPol, next *policy.Policy, present map[string]bool, at time.Time) []HeldRemoval {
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
