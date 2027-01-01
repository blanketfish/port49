package inventory

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/policy"
)

// The reasons a device waits, in the order an entry lists them. The first four are removals that port49d counts; the signed list
// names the first of them. The others are the service's own: they are never in the signed list.
const (
	AttributeLost = "attribute_lost" // it kept its place and lost an attribute that a scope or a key group names
	// PlatformChanged is a device that went from a platform port49 knows to another name. It is counted with AttributeLost.
	PlatformChanged = "platform_changed"
	ReasonMoved     = "moved"     // another source gives it than before
	ReasonAddress   = "address"   // moved, and its address list is another
	ReasonTransport = "transport" // moved, and it speaks another transport
	ReasonKey       = "key"       // moved, and it has another shared key
)

// reasonOrder is the order of Reasons in an entry.
var reasonOrder = []string{bundle.Removed, bundle.Refused, bundle.NoAddress, bundle.NoLogin, AttributeLost, PlatformChanged, ReasonMoved, ReasonAddress, ReasonTransport, ReasonKey}

// removalReasons are the reasons that port49d counts as removals, in the order the signed list names them.
var removalReasons = reasonOrder[:4]

// HeldRemoval is one device that waits for approval, however many reasons it has: an approval lets its whole record through as it was
// shown, or nothing.
type HeldRemoval struct {
	Device string `json:"device"`
	Source string `json:"source"`       // the source that had it in the list in force
	To     string `json:"to,omitempty"` // the source that gives it now; empty if none does
	// Reasons is why it waits, in the order of reasonOrder.
	Reasons  []string `json:"reasons"`
	Platform string   `json:"platform"`
	// PlatformNow is the platform that an approval gives the device, for the reason platform_changed.
	PlatformNow string `json:"platform_now,omitempty"`
	Addresses   string `json:"addresses"`     // as bundle.AddressList writes them
	Was         string `json:"was"`           // hash of the record in the list in force
	Now         string `json:"now,omitempty"` // hash of the record the sources give; empty for a device that no source gives
	// Change is what an approval gives the device besides: its key, transport and addresses, in the words of a held change.
	Change string `json:"change,omitempty"`
	// Why is one text for each reason, with the numbers that made it wait. It is kept with the entry and shown at every later sync.
	// Like Note it is no part of what an approval compares, since the numbers change from sync to sync and an ID that changes by itself
	// can't be approved.
	Why []string `json:"why,omitempty"`
	// Note is how it waits: see NoteOver.
	Note string `json:"note,omitempty"`
	// Held is why the device's own change of key, transport or address waits with it, for NoteChange. Not compared either.
	Held string `json:"held,omitempty"`
}

// The Note of a waiting entry: over the limit, left of a list that waited before, waiting for the hour without a record, seen for the
// first time during an approval, or moved to another source.
const (
	NoteOver     = "over_limit"
	NoteWaited   = "waited"
	NoteNoRecord = "no_record"
	NoteUnseen   = "unseen"
	NoteMoved    = "moved"
	NoteChange   = "change" // its change of key, transport or address is held, and the device waits whole with it
)

// Has is whether reason is one of r's.
func (r HeldRemoval) Has(reason string) bool { return slices.Contains(r.Reasons, reason) }

// lostSomething is whether r lost an attribute or changed platform: the reasons that have a count of their own, beside the removals.
func (r HeldRemoval) lostSomething() bool { return r.Has(AttributeLost) || r.Has(PlatformChanged) }

// FirstRemoval is the first of r's reasons that port49d counts as a removal, "" if it has none.
func (r HeldRemoval) FirstRemoval() string {
	for _, reason := range removalReasons {
		if r.Has(reason) {
			return reason
		}
	}
	return ""
}

// WhyOf is the text for reason, "" if r has none.
func (r HeldRemoval) WhyOf(reason string) string {
	if i := slices.Index(r.Reasons, reason); i >= 0 && i < len(r.Why) {
		return r.Why[i]
	}
	return ""
}

// same is whether o is the entry that r is: what an approval compares and the ID of a list holds. Not Why, Note, Platform or Addresses,
// which the hashes and the reasons already say.
func (r HeldRemoval) same(o HeldRemoval) bool {
	return r.Device == o.Device && r.Source == o.Source && r.To == o.To && slices.Equal(r.Reasons, o.Reasons) && r.Was == o.Was &&
		r.Now == o.Now && r.Change == o.Change
}

// entryInput is what entries reads. source is the records as the sources give them, by name; with none, the ones next has, which a hold
// may have changed back. owner is the source that gives each device now, and filled the devices of sources that can't be read, which keep
// their old records. fresh is the devices' attributes as the sources gave them. All three may be nil, as where only removals matter.
type entryInput struct {
	prev          *Published
	prevPol, next *policy.Policy
	source        map[string]admission.Device
	present       map[string]bool
	owner         map[string]string
	filled        map[string]bool
	fresh         []deviceAttrs
	limit         int
	at            time.Time
}

// entries is every device of prev that next takes out of service or changes so that someone may lose access, one entry for each device,
// whatever the number of its reasons, sorted by device. Each device is under the source that had it. present is the names the sources give now.
// A device that moved to another source has an entry only if its address list, transport or key is another, or it loses a login, an
// attribute or its platform; a source the configuration no longer names has an entry for all of its devices.
func entries(in entryInput) []HeldRemoval {
	prev := in.prev
	if prev == nil {
		return nil
	}
	newly, refusedBy := map[string]bool{}, map[string]string{}
	for _, r := range bundle.NewlyRefused(in.prevPol, in.next) {
		newly[r.Device.Name], refusedBy[r.Device.Name] = true, r.Refused
	}
	bare := map[string]bool{}
	for _, name := range bundle.Unaddressed(in.prevPol, in.next) {
		bare[name] = true
	}
	// A device that is removed, newly refused or left with no address counts under that reason only.
	lost := map[string]bool{}
	for _, name := range bundle.NoAccess(in.prevPol, in.next, in.at) {
		if !newly[name] && !bare[name] {
			lost[name] = true
		}
	}
	was := devicesByName(prev.Inv)
	now := map[string]admission.Device{}
	for _, d := range in.next.Devices() {
		now[d.Name] = d
	}
	for name, d := range in.source {
		now[name] = d
	}
	changes := map[string][]bundle.ConnectionChange{}
	for _, c := range bundle.ConnectionChanges(in.prevPol, in.next, in.at) {
		changes[c.Device] = append(changes[c.Device], c)
	}
	attr, plat := map[string]string{}, map[string]string{} // device → what it lost, or how its platform changed
	for _, loss := range lostAttributes(prev, in.next, in.fresh, in.limit) {
		for _, name := range loss.Devices {
			attr[name] = loss.Reason
		}
	}
	for _, loss := range changedPlatforms(prev, in.next, in.fresh, in.limit) {
		for _, name := range loss.Devices {
			plat[name] = loss.Reason
		}
	}
	var out []HeldRemoval
	for source, names := range prev.Doc.Sources {
		for _, name := range names {
			old, there := was[name], in.present[name]
			why := map[string]string{}
			switch {
			case !there:
				why[bundle.Removed] = "no longer in " + source
			case newly[name]:
				why[bundle.Refused] = refusedBy[name]
			case bare[name]:
				why[bundle.NoAddress] = "has no address any more"
			case lost[name]:
				why[bundle.NoLogin] = "nobody could log in to it any more"
			}
			if there && attr[name] != "" {
				why[AttributeLost] = attr[name]
			}
			if there && plat[name] != "" {
				why[PlatformChanged] = plat[name]
			}
			to, moved := in.owner[name], false
			if _, ok := in.owner[name]; ok && to != source && !in.filled[name] && there {
				moved = true
				tr, key := connectionDiffers(changes[name])
				if from, is := bundle.AddressList(old.Addresses), bundle.AddressList(now[name].Addresses); from != is {
					why[ReasonAddress] = fmt.Sprintf("another address: %s → %s", cmp.Or(from, "none"), cmp.Or(is, "none"))
				}
				if tr {
					why[ReasonTransport] = "another transport"
				}
				if key {
					why[ReasonKey] = "another TACACS+ key"
				}
			}
			if moved && len(why) > 0 {
				why[ReasonMoved] = fmt.Sprintf("from %s, was in %s", to, source)
			}
			if len(why) == 0 {
				continue
			}
			h := HeldRemoval{Device: name, Source: source, Platform: old.Platform, Addresses: bundle.AddressList(old.Addresses), Was: recordHash(old)}
			for _, reason := range reasonOrder {
				if w, ok := why[reason]; ok {
					h.Reasons, h.Why = append(h.Reasons, reason), append(h.Why, w)
				}
			}
			if there {
				if why[PlatformChanged] != "" {
					h.PlatformNow = now[name].Platform
				}
				h.Now = recordHash(now[name])
				h.Change = changeText(changes[name])
				if moved {
					h.To = to
					// A device with no address has none to change on it.
					if is := bundle.AddressList(now[name].Addresses); why[ReasonAddress] != "" && is != "" && !slices.ContainsFunc(changes[name], bundle.ConnectionChange.MovesAddress) {
						h.Change = strings.Join(slices.DeleteFunc([]string{h.Change, "address " + cmp.Or(h.Addresses, "none") + " → " + is}, func(s string) bool { return s == "" }), "; ")
					}
				}
			}
			out = append(out, h)
		}
	}
	return sortEntries(out)
}

// sortEntries sorts by device, and by source for a device that two sources give, so that the order never depends on a map.
func sortEntries(es []HeldRemoval) []HeldRemoval {
	slices.SortFunc(es, func(a, b HeldRemoval) int {
		return cmp.Or(strings.Compare(a.Device, b.Device), strings.Compare(a.Source, b.Source))
	})
	return es
}

// connectionDiffers is whether changes move a device to another transport, or to another shared key.
func connectionDiffers(changes []bundle.ConnectionChange) (transport, key bool) {
	for _, c := range changes {
		if c.From == c.To {
			continue
		}
		if c.From == "tls" || c.To == "tls" {
			transport = true
		} else {
			key = true
		}
	}
	return transport, key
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
		if how := r.FirstRemoval(); how != "" { // the others are the service's own and port49d doesn't count them
			entries[r.Device] = bundle.ApprovedRemoval{Device: r.Device, How: how, At: at}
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
