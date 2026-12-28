package inventory

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

// limitOf is the share of a source's devices that may leave without approval, and whether it is off (100).
func (s *Syncer) limitOf() (percent int, off bool) {
	return s.MaxRemovedPercent, s.MaxRemovedPercent >= 100
}

// holdRemovals decides which of the sync's removals wait for approval, and keeps those devices as they were. A removal waits when
// it would take more than the limit of its source's devices out, held ones included, when it waited before and is still one,
// during an approval, when it isn't on the approved list, and for an hour after the record of changes was lost. A new removal
// next to waiting ones goes through if all together are within the limit. Devices that a source that can't be read gave stay on
// the list. Called under mu, after hold, with present the names the sources give.
func (s *Syncer) holdRemovals(policyRaw []byte, prev *Published, prevPol *policy.Policy, v *verdict, present map[string]bool, owner map[string]string, filled map[string]bool, fresh []deviceAttrs,
	allow *allowance, now time.Time) error {
	if prev == nil {
		return nil
	}
	type key struct{ source, device string }
	before := map[key]bool{}
	for _, r := range v.before {
		if r.Cause != CauseUnseen { // one that waits only for not being seen is judged by the limit at a sync of its own
			before[key{r.Source, r.Device}] = true
		}
	}
	bySource := map[string][]HeldRemoval{}
	changes := map[string][]HeldChange{}
	for _, c := range bundle.ConnectionChanges(prevPol, v.sourcePol, now) {
		changes[c.Device] = append(changes[c.Device], c)
	}
	for _, r := range removalsFrom(prev, prevPol, v.next, devicesByName(v.source), present, now) {
		if r.How != bundle.Removed && len(changes[r.Device]) > 0 {
			r.Change = changeText(changes[r.Device])
		}
		bySource[r.Source] = append(bySource[r.Source], r)
	}
	var held []HeldRemoval
	approvedDevice := map[key]bool{} // each device that has an entry in the approval exactly as it was shown
	seen := map[key]bool{}           // each device that the sources still give in some other way than as it was
	for source, entries := range bySource {
		limit, off := s.limitOf()
		for _, r := range entries {
			seen[key{r.Source, r.Device}] = true
			if allow.approves(r) {
				v.approved = append(v.approved, r)
				approvedDevice[key{r.Source, r.Device}] = true
			}
		}
		if off {
			continue
		}
		// The removals of the last hour count together, against the size of the source when the hour began, so that many small syncs
		// do not add up to a mass removal that nobody was asked about.
		// The base is the size of the source when the hour began: the smaller of what the oldest record of the hour says and what the
		// source has now plus what went in the hour, so that the check of the service's own list can never disagree.
		size := len(prev.Doc.Sources[source])
		oldest := goneRecord{At: now, Base: size}
		inHourNames, entryNames := map[string]bool{}, map[string]bool{}
		for _, r := range entries {
			entryNames[r.Device] = true
		}
		for _, g := range v.state.Gone {
			if g.Source != source || g.Kind != "" {
				continue
			}
			if g.At.Before(oldest.At) {
				oldest = g
			}
			if !entryNames[g.Device] { // a device that went and is back and gone again counts once
				inHourNames[g.Device] = true
			}
		}
		inHour := len(inHourNames)
		base := min(oldest.Base, size+inHour)
		fresh := map[string]bool{} // what is not waiting for the limit already: what waits stays held, and is no part of the count of a new removal
		for _, r := range entries {
			if !before[key{r.Source, r.Device}] {
				fresh[r.Device] = true
			}
		}
		over := bundle.OverLimit(len(fresh)+inHour, base, limit, false)
		if v.hours == nil {
			v.hours = map[string]HourCount{}
		}
		v.hours[source] = HourCount{Would: len(fresh) + inHour, Gone: inHour, Size: base}
		for _, r := range entries {
			must := over || now.Before(v.state.FullUntil) || before[key{r.Source, r.Device}]
			if (must || allow != nil) && !allow.approves(r) {
				r.Cause = causeOf(over, now.Before(v.state.FullUntil), before[key{r.Source, r.Device}])
				held = append(held, r)
			} else if !allow.approves(r) {
				v.gone = append(v.gone, goneRecord{Device: r.Device, Source: r.Source, At: now, Base: size})
			}
		}
	}
	// Devices that lost an attribute that a scope or a key group names are changed records, and wait like removals: their grants would stop.
	nowAttrs := map[string]admission.Device{}
	for _, d := range v.next.Devices() {
		nowAttrs[d.Name] = d
	}
	for name, d := range devicesByName(v.source) {
		nowAttrs[name] = d // as the sources give it, which a hold may have put back in v.next
	}
	was := map[string]admission.Device{}
	for _, d := range prev.Inv.Devices {
		was[d.Name] = d
	}
	for _, loss := range lostAttributes(prev, v.next, fresh, s.MaxRemovedPercent) {
		if _, off := s.limitOf(); off {
			continue
		}
		for _, name := range loss.Devices {
			seen[key{loss.Source, name}] = true
			r := HeldRemoval{Device: name, Source: loss.Source, How: AttributeLost, Platform: was[name].Platform,
				Addresses: bundle.AddressList(was[name].Addresses), Was: recordHash(was[name]), Now: recordHash(nowAttrs[name]), Why: loss.Reason}
			if len(changes[name]) > 0 {
				r.Change = changeText(changes[name])
			}
			if slices.ContainsFunc(held, func(h HeldRemoval) bool { return h.Device == name && h.Source == loss.Source }) {
				continue // already waiting for a reason that port49d counts
			}
			// The devices that lost an attribute in the last hour count together, as the removals do, with a count of their own.
			size, lostNow := len(prev.Doc.Sources[loss.Source]), map[string]bool{}
			for _, n := range loss.Devices {
				lostNow[n] = true
			}
			hourLost, base := map[string]bool{}, size
			var oldest *goneRecord
			for i, g := range v.state.Gone {
				if g.Source == loss.Source && g.Kind == "lost" && !lostNow[g.Device] {
					hourLost[g.Device] = true
					if oldest == nil || g.At.Before(oldest.At) {
						oldest = &v.state.Gone[i]
					}
				}
			}
			if oldest != nil {
				base = min(oldest.Base, size+len(hourLost))
			}
			over := loss.Over || len(hourLost) > 0 && bundle.OverLimit(len(loss.Devices)+len(hourLost), base, s.MaxRemovedPercent, false)
			must := over || now.Before(v.state.FullUntil) || before[key{loss.Source, name}]
			if (must || allow != nil) && !approvedDevice[key{loss.Source, name}] && !allow.approves(r) {
				r.Cause = causeOf(over, now.Before(v.state.FullUntil), before[key{loss.Source, name}])
				held = append(held, r)
			} else if !approvedDevice[key{loss.Source, name}] && !allow.approves(r) {
				v.gone = append(v.gone, goneRecord{Device: name, Source: loss.Source, At: now, Base: size, Kind: "lost"})
			}
		}
	}
	// A device that comes from another source than before passes only if its address, transport and key stay the same: otherwise it waits,
	// whatever the count, with the sources named, since a source that is emptied or broken could take a device over.
	current := devicesByName(v.source)
	for source, names := range prev.Doc.Sources {
		for _, name := range names {
			to, there := owner[name]
			if !there || to == source || filled[name] {
				continue
			}
			was, now := was[name], current[name]
			var diff []string
			for _, c := range changes[name] { // the changes of its key, transport or address that its new record makes
				if c.FromAddress != c.ToAddress && !slices.Contains(diff, "another address") {
					diff = append(diff, "another address")
				}
				if c.From != c.To && !slices.Contains(diff, "another key or transport") {
					diff = append(diff, "another key or transport")
				}
			}
			if len(diff) == 0 {
				continue
			}
			r := HeldRemoval{Device: name, Source: source, How: HowMoved, Platform: was.Platform, Addresses: bundle.AddressList(was.Addresses),
				Was: recordHash(was), Now: recordHash(now), Cause: CauseMoved,
				Why: fmt.Sprintf("%s would come from %s instead of %s, with %s", name, to, source, strings.Join(diff, " and "))}
			r.Change = changeText(changes[name])
			seen[key{source, name}] = true
			if allow.approves(r) {
				v.approved = append(v.approved, r)
				continue
			}
			held = append(held, r)
		}
	}
	for _, r := range v.before {
		if filled[r.Device] && !slices.ContainsFunc(held, func(h HeldRemoval) bool { return h.Device == r.Device && h.Source == r.Source }) {
			held = append(held, r) // its source is not read, so nothing says that it is back or gone
		}
	}
	if allow != nil {
		for r := range allow.removals {
			if present[r.Device] && !seen[key{r.Source, r.Device}] && !slices.Contains(v.back, r.Device) {
				v.back = append(v.back, r.Device)
			}
		}
		slices.Sort(v.back)
		slices.SortFunc(v.approved, func(a, b HeldRemoval) int { return strings.Compare(a.Device, b.Device) })
	}
	slices.SortFunc(held, func(a, b HeldRemoval) int {
		if c := strings.Compare(a.Device, b.Device); c != 0 {
			return c
		}
		return strings.Compare(a.Source, b.Source)
	})
	// Approved is what really went through: a device that still waits, for any reason, is not.
	v.approved = slices.DeleteFunc(v.approved, func(r HeldRemoval) bool {
		return slices.ContainsFunc(held, func(h HeldRemoval) bool { return h.Device == r.Device }) ||
			slices.ContainsFunc(v.held, func(c HeldChange) bool { return c.Device == r.Device })
	})
	for _, g := range v.gone {
		v.state.Gone = slices.DeleteFunc(slices.Clone(v.state.Gone), func(o goneRecord) bool { return o.Device == g.Device && o.Source == g.Source && o.Kind == g.Kind })
		v.state.Gone = append(v.state.Gone, g)
	}
	v.removals = held
	if len(held) > 0 {
		if err := v.holdBack(policyRaw, prev, prevPol, nil, held, now); err != nil {
			return err
		}
	}
	v.settle(now)
	return nil
}

// causeOf is why a removal waits: over the limit, or else because it waited before, or the hour has no record, or nobody saw it.
func causeOf(over, noRecord, waited bool) string {
	switch {
	case over:
		return ""
	case waited:
		return CauseWaited
	case noRecord:
		return CauseNoRecord
	}
	return CauseUnseen
}

// approves is whether the approval lists r: the whole entry, as it was shown.
func (a *allowance) approves(r HeldRemoval) bool {
	r.Cause = "" // why it waited is no part of what was shown
	return a != nil && a.removals[r]
}

// covers is whether the approval lists a removal of this device that shows this very change of its key, transport or address, which the
// approval lets through with it. A change that is another one now was not shown.
func (a *allowance) covers(device, change, now string) bool {
	if a == nil {
		return false
	}
	for r := range a.removals {
		if r.Device == device && r.Change != "" && r.Change == change && r.Now == now {
			return true
		}
	}
	return false
}

// needs is whether the approval needs source's answer: it names a change, which carries no source, or a removal of that source.
func (a *allowance) needs(source string) bool {
	if a == nil {
		return false
	}
	if len(a.changes) > 0 {
		return true
	}
	for r := range a.removals {
		if r.Source == source {
			return true
		}
	}
	return false
}

// waitingLine is the log's line about what waits for approval, once for each list: how many, which, what to run and by whom, and what
// to do if it was not planned. Removals come first, then changes.
func waitingLine(changes []HeldChange, removals []HeldRemoval, id string) string {
	var parts []string
	var names []string
	var moves []string
	for _, r := range removals {
		if r.How == HowMoved {
			moves = append(moves, r.Why)
			continue
		}
		names = append(names, r.Device)
	}
	if len(names) > 0 {
		parts = append(parts, "remove "+upTo(names, maxLostNamed))
	}
	if len(moves) > 0 {
		parts = append(parts, upTo(moves, maxLostNamed))
	}
	names = nil
	for _, c := range changes {
		names = append(names, c.Device)
	}
	if len(names) > 0 {
		parts = append(parts, "change "+upTo(names, maxLostNamed))
	}
	var gets []string
	for _, r := range removals {
		if r.Change != "" && len(gets) < 3 {
			gets = append(gets, r.Device+" would get "+r.Change)
		}
	}
	if len(gets) > 0 {
		parts = append(parts, "an approval also lets through: "+strings.Join(gets, "; "))
	}
	n, its := countOf(len(changes)+len(removals))+" wait", "logins on them go on"
	if len(changes)+len(removals) == 1 {
		n, its = "1 device waits", "logins on it go on"
	}
	cause := ""
	for _, r := range removals {
		if r.How == bundle.Refused && r.Why != "" {
			cause = fmt.Sprintf(" The first one that the policy refuses: %s %s.", r.Device, r.Why)
			break
		}
	}
	var said []string
	for _, r := range removals {
		if r.How == AttributeLost && !slices.Contains(said, r.Why) && len(said) < 3 {
			said = append(said, r.Why)
			cause += " " + strings.ToUpper(r.Why[:1]) + r.Why[1:] + "."
		}
	}
	return fmt.Sprintf("%s for approval (list %s), and %s: %s.%s Right? An admin runs `port49 inventory sync --approve %s`, or root runs "+
		"`port49-inventory sync --approve %s` here. Is one of them stolen? Approve it alone with --device. Not planned? Undo it in the source",
		n, id, its, strings.Join(parts, "; "), cause, id, id)
}
