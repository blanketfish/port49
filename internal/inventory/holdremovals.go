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
func (s *Syncer) limitOf(source string) (percent int, off bool) {
	percent, ok := s.Bounds[source]
	if !ok {
		percent = s.Default
	}
	return percent, percent >= 100
}

// holdRemovals decides which of the sync's removals wait for approval, and keeps those devices as they were. A removal waits when
// it would take more than the limit of its source's devices out, held ones included, when it waited before and is still one,
// during an approval, when it isn't on the approved list, and for an hour after the record of changes was lost. A new removal
// next to waiting ones goes through if all together are within the limit. Devices that a source that can't be read gave stay on
// the list. Called under mu, after hold, with present the names the sources give.
func (s *Syncer) holdRemovals(policyRaw []byte, prev *Published, prevPol *policy.Policy, v *verdict, present, filled map[string]bool, fresh []deviceAttrs,
	allow *allowance, now time.Time) error {
	if prev == nil {
		return nil
	}
	type key struct{ source, device string }
	before := map[key]bool{}
	for _, r := range v.before {
		before[key{r.Source, r.Device}] = true
	}
	bySource := map[string][]HeldRemoval{}
	for _, r := range removals(prev, prevPol, v.next, present, now) {
		bySource[r.Source] = append(bySource[r.Source], r)
	}
	var held []HeldRemoval
	seen := map[key]bool{} // each device that the sources still give in some other way than as it was
	for source, entries := range bySource {
		limit, off := s.limitOf(source)
		for _, r := range entries {
			seen[key{r.Source, r.Device}] = true
			if allow.approves(r) {
				v.approved = append(v.approved, r)
			}
		}
		if off {
			continue
		}
		over := bundle.OverLimit(len(entries), len(prev.Doc.Sources[source]), limit, false)
		for _, r := range entries {
			if (over || allow != nil || now.Before(v.state.FullUntil) || before[key{r.Source, r.Device}]) && !allow.approves(r) {
				held = append(held, r)
			}
		}
	}
	// Devices that lost an attribute that a scope or a key group names are changed records, and wait like removals: their grants would stop.
	nowAttrs := map[string]admission.Device{}
	for _, d := range v.next.Devices() {
		nowAttrs[d.Name] = d
	}
	was := map[string]admission.Device{}
	for _, d := range prev.Inv.Devices {
		was[d.Name] = d
	}
	for _, loss := range lostAttributes(prev, v.next, fresh, s.Bounds, s.Default) {
		if _, off := s.limitOf(loss.Source); off {
			continue
		}
		for _, name := range loss.Devices {
			seen[key{loss.Source, name}] = true
			r := HeldRemoval{Device: name, Source: loss.Source, How: AttributeLost, Platform: was[name].Platform,
				Addresses: bundle.AddressList(was[name].Addresses), Was: recordHash(was[name]), Now: recordHash(nowAttrs[name]), Why: loss.Reason}
			if slices.ContainsFunc(held, func(h HeldRemoval) bool { return h.Device == name && h.Source == loss.Source }) {
				continue // already waiting for a reason that port49d counts
			}
			if (loss.Over || allow != nil || now.Before(v.state.FullUntil) || before[key{loss.Source, name}]) && !allow.approves(r) {
				held = append(held, r)
			}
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
	v.removals = held
	if len(held) > 0 {
		if err := v.holdBack(policyRaw, prev, prevPol, nil, held, now); err != nil {
			return err
		}
	}
	v.settle(now)
	return nil
}

// approves is whether the approval lists r: the whole entry, as it was shown.
func (a *allowance) approves(r HeldRemoval) bool { return a != nil && a.removals[r] }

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

// removalsLine is the line about removals that wait, as the log says it once for each list.
func removalsLine(removals []HeldRemoval, id string) string {
	if len(removals) == 0 {
		return ""
	}
	names := make([]string, len(removals))
	for i, r := range removals {
		names[i] = r.Device
	}
	what, keep := countOf(len(removals))+" wait for approval", "They stay as they were, and logins on them go on"
	if len(removals) == 1 {
		what, keep = "1 device waits for approval", "It stays as it was, and logins on it go on"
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
	return fmt.Sprintf("%s: %s. The source of truth took them out of service, or changed them so that their access would end. %s.%s Not planned? Undo the edit in your source of truth. "+
		"Planned? On port49-inventory's host, run `port49-inventory sync --dry-run` to see every device, then "+
		"`port49-inventory sync --allow-changes %s`", what, upTo(names, maxLostNamed), keep, cause, id)
}
