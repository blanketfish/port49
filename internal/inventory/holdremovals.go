package inventory

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

// limitOf is the share of a source's devices that may leave without approval, and whether it is off (100).
func (s *Syncer) limitOf() (percent int, off bool) {
	return s.MaxRemovedPercent, s.MaxRemovedPercent >= 100
}

// judged is what a sync decides about each entry before any change is held: which wait, which an approval lets through, which pass.
type judged struct {
	list      []HeldRemoval          // the entries that wait, with their Note, sorted by device
	all       map[string]HeldRemoval // every entry, by device
	waits     map[string]bool
	approved  map[string]bool
	gone      []goneRecord // what passes under the limit, to be counted for the hour
	hours     map[string]HourCount
	lossHours map[string]HourCount
}

// judge decides each of ents, the entries of this sync, once for the whole device: an entry waits for all its reasons or passes for all of
// them. Each of them is one of:
//   - approved: the approval lists it as it is now.
//   - waiting: it moved to another source with another address list, transport or key, or loses a login or an attribute, whatever the count;
//     it waited before and still has a reason; the hour has no record; or an approval is on and nobody was shown it.
//   - waiting, over the limit: its source loses more than the limit in the hour. The removals of the hour count together, against the size of
//     the source when the hour began, and the devices that lost an attribute have a count of their own at the same limit. Devices that wait
//     count in neither, nor does an approved one.
//   - passing: the rest, which is counted for the hour.
//
// Called under mu, with st the state at now.
func (s *Syncer) judge(ents []HeldRemoval, prev *Published, st changeState, allow *allowance, now time.Time) judged {
	j := judged{all: map[string]HeldRemoval{}, waits: map[string]bool{}, approved: map[string]bool{}, hours: map[string]HourCount{}, lossHours: map[string]HourCount{}}
	if prev == nil {
		return j
	}
	before := map[string]HeldRemoval{} // one that waits only for not being seen is judged by the limit at a sync of its own
	for _, r := range st.Removals {
		if r.Note != NoteUnseen {
			before[r.Device] = r
		}
	}
	limit, off := s.limitOf()
	noRecord := now.Before(st.FullUntil)
	bySource := map[string][]int{}
	for i, e := range ents {
		bySource[e.Source] = append(bySource[e.Source], i)
		j.all[e.Device] = e
	}
	wait := func(i int, note string) {
		e := &ents[i]
		e.Note = note
		if was, ok := before[e.Device]; ok { // what it said when it began to wait stays, the numbers with it
			if was.Note == NoteChange && note == NoteWaited && e.Now != "" && e.Now == was.Now { // and the words of its change that waits with it, while the source gives the same record
				e.Note, e.Held = NoteChange, was.Held
			}
			for k, reason := range e.Reasons {
				if w := was.WhyOf(reason); w != "" {
					e.Why[k] = w
				}
			}
		}
		j.waits[e.Device] = true
	}
	for _, source := range slices.Sorted(maps.Keys(bySource)) {
		size := len(prev.Doc.Sources[source])
		var removal, loss []int // the entries that nothing has decided yet
		inRemovals, inLosses := map[string]bool{}, map[string]bool{}
		for _, i := range bySource[source] {
			e := &ents[i]
			if e.FirstRemoval() != "" {
				inRemovals[e.Device] = true
			}
			if e.lostSomething() {
				inLosses[e.Device] = true
			}
			// A device that waited for another reason and is removed now is a removal like any other: the limit decides, so a removed
			// device is never served only because it was on a list.
			prior, waited := before[e.Device]
			waited = waited && (prior.FirstRemoval() != "" || e.FirstRemoval() == "")
			switch {
			case allow.approves(*e):
				j.approved[e.Device] = true
			case e.Has(ReasonMoved):
				wait(i, NoteMoved)
			case off:
			case waited:
				wait(i, NoteWaited)
			case noRecord:
				wait(i, NoteNoRecord)
			default:
				if e.FirstRemoval() != "" {
					removal = append(removal, i)
				}
				if e.lostSomething() {
					loss = append(loss, i)
				}
			}
		}
		if off {
			continue
		}
		// The removals of the last hour count together, so that many small syncs do not add up to a mass removal that nobody was asked about.
		// The base is the size of the source when the hour began: the smaller of what the oldest record of the hour says and what the
		// source has now plus what went in the hour, so that the check of the service's own list can never disagree.
		hour := func(kind string, current map[string]bool) (names int, base int) {
			oldest, seen, hourNames := goneRecord{At: time.Time{}}, false, map[string]bool{}
			for _, g := range st.Gone {
				if g.Source != source || g.Kind != kind {
					continue
				}
				if !seen || g.At.Before(oldest.At) {
					oldest, seen = g, true
				}
				if !current[g.Device] { // a device that went and is back and gone again counts once
					hourNames[g.Device] = true
				}
			}
			if !seen {
				return 0, size
			}
			return len(hourNames), min(oldest.Base, size+len(hourNames))
		}
		// A device that waits is counted in no sync, so what it went for in the hour stays in the hour: only devices counted in this sync
		// are left out of it, and one that went, is back and goes again counts once.
		counting := func(l []int) map[string]bool {
			m := map[string]bool{}
			for _, i := range l {
				if !j.waits[ents[i].Device] {
					m[ents[i].Device] = true
				}
			}
			return m
		}
		inHour, base := hour("", counting(removal))
		if len(inRemovals) > 0 {
			counted := slices.DeleteFunc(slices.Clone(removal), func(i int) bool { return j.waits[ents[i].Device] })
			over := bundle.OverLimit(len(counted)+inHour, base, limit, false)
			j.hours[source] = HourCount{Would: len(counted) + inHour, Gone: inHour, Size: base}
			if over {
				for _, i := range counted {
					wait(i, NoteOver)
					for k, reason := range ents[i].Reasons {
						if slices.Contains(removalReasons, reason) {
							ents[i].Why[k] += fmt.Sprintf(" (%d of %d devices of %s would be gone within an hour; %d are gone already)", len(counted)+inHour, base, source, inHour)
						}
					}
				}
			}
		}
		hourLost, baseLost := hour("lost", counting(loss))
		if len(inLosses) > 0 {
			counted := slices.DeleteFunc(slices.Clone(loss), func(i int) bool { return j.waits[ents[i].Device] })
			over := bundle.OverLimit(len(counted), size, limit, true) || hourLost > 0 && bundle.OverLimit(len(counted)+hourLost, baseLost, limit, false)
			j.lossHours[source] = HourCount{Would: len(counted) + hourLost, Gone: hourLost, Size: baseLost}
			if over {
				for _, i := range counted {
					wait(i, NoteOver)
					if hourLost > 0 {
						k := slices.IndexFunc(ents[i].Reasons, func(r string) bool { return r == AttributeLost || r == PlatformChanged })
						ents[i].Why[k] += fmt.Sprintf("; %d lost an attribute or changed platform already within the hour", hourLost)
					}
				}
			}
		}
		for _, i := range removal {
			if !j.waits[ents[i].Device] && !j.approved[ents[i].Device] && allow == nil {
				j.gone = append(j.gone, goneRecord{Device: ents[i].Device, Source: source, At: now, Base: size})
			}
		}
		for _, i := range loss {
			if !j.waits[ents[i].Device] && !j.approved[ents[i].Device] && allow == nil {
				j.gone = append(j.gone, goneRecord{Device: ents[i].Device, Source: source, At: now, Base: size, Kind: "lost"})
			}
		}
		if allow != nil { // what nobody was shown waits
			for _, i := range bySource[source] {
				if e := ents[i]; !j.waits[e.Device] && !j.approved[e.Device] {
					wait(i, NoteUnseen)
				}
			}
		}
	}
	for _, e := range ents {
		if j.waits[e.Device] {
			j.list = append(j.list, e)
			j.all[e.Device] = e
		}
	}
	return j
}

// holdRemovals puts judged into v: the entries that wait, which keep their devices as they were; the ones an approval let through; and
// what counts for the hour. Devices of sources that can't be read, which waited before, stay on the list. present is the names the
// sources give. Called under mu, after hold, with policyRaw the policy file.
func (s *Syncer) holdRemovals(policyRaw []byte, prev *Published, prevPol *policy.Policy, v *verdict, j judged, present map[string]bool, filled map[string]bool,
	allow *allowance, now time.Time) error {
	if prev == nil {
		return nil
	}
	held := v.removals
	for _, r := range j.all {
		if j.approved[r.Device] {
			v.approved = append(v.approved, r)
		}
	}
	v.hours, v.lossHours = j.hours, j.lossHours
	if allow != nil {
		for _, r := range allow.removals {
			if _, entry := j.all[r.Device]; present[r.Device] && !entry && !slices.Contains(v.back, r.Device) {
				v.back = append(v.back, r.Device)
			}
		}
		slices.Sort(v.back)
	}
	slices.SortFunc(v.approved, func(a, b HeldRemoval) int { return strings.Compare(a.Device, b.Device) })
	for _, g := range v.gone {
		v.state.Gone = slices.DeleteFunc(slices.Clone(v.state.Gone), func(o goneRecord) bool { return o.Device == g.Device && o.Source == g.Source && o.Kind == g.Kind })
		v.state.Gone = append(v.state.Gone, g)
	}
	// Approved and allowed is what really went through: a device that still waits, for any reason, is not.
	waiting := func(device string) bool {
		return slices.ContainsFunc(held, func(h HeldRemoval) bool { return h.Device == device }) ||
			slices.ContainsFunc(v.held, func(c HeldChange) bool { return c.Device == device })
	}
	v.approved = slices.DeleteFunc(v.approved, func(r HeldRemoval) bool { return waiting(r.Device) })
	v.allowed = slices.DeleteFunc(v.allowed, func(c HeldChange) bool { return waiting(c.Device) })
	v.settle(now)
	return nil
}

// approves is whether the approval lists r: the whole entry, as it was shown.
func (a *allowance) approves(r HeldRemoval) bool {
	if a == nil {
		return false
	}
	shown, ok := a.removals[r.Device]
	return ok && shown.same(r)
}

// needs is whether the approval needs source's answer: it names a change, which carries no source, or an entry that source had or now gives.
func (a *allowance) needs(source string) bool {
	if a == nil {
		return false
	}
	if len(a.changes) > 0 {
		return true
	}
	for _, r := range a.removals {
		if r.Source == source || r.To == source {
			return true
		}
	}
	return false
}

// goesOnEmpty is whether the approval goes on when source answers with no device: only if it lists nothing but devices that moved from
// source. What a source that answers with nothing says of the others is no answer, and the others then stay as they were.
func (a *allowance) goesOnEmpty(source string) bool {
	if a == nil || len(a.changes) > 0 {
		return false
	}
	for _, r := range a.removals {
		if r.To == source || r.Source == source && r.To == "" {
			return false
		}
	}
	return true
}

// movedOutOf is what to add to the refusal of an approval that source's empty answer ends: if the approval lists changes besides, it
// needs every source's answer, and the devices that moved out of source can be approved alone. "" if it does not apply.
func (a *allowance) movedOutOf(source string) string {
	if a == nil || len(a.changes) == 0 {
		return ""
	}
	var names []string
	for _, r := range a.removals {
		if r.Source == source && r.To != "" {
			names = append(names, r.Device)
		}
	}
	if len(names) == 0 {
		return ""
	}
	slices.Sort(names)
	more := ""
	if len(names) > maxLostNamed {
		more = fmt.Sprintf(", and give --device for each of the other %d too", len(names)-maxLostNamed)
		names = names[:maxLostNamed]
	}
	return ". This approval lists changes of other devices as well, so it needs " + source + "'s answer. To approve only the devices that moved out of it, add " +
		DeviceFlags(names) + more
}

// DeviceFlags is the flags that name names for an approval: --device is given once for each device.
func DeviceFlags(names []string) string {
	var out []string
	for _, n := range names {
		out = append(out, "--device", n)
	}
	return strings.Join(out, " ")
}

// waitingLine is the log's line about what waits for approval in r, once for each list: how many, which, what to run and by whom, and what
// to do if it was not planned. Each device is named once, with its reasons; then come the changes.
func waitingLine(r Result) string {
	changes, removals, id := r.Held, r.HeldRemovals, r.HeldID
	var parts, removes, moves, plats, names, gets []string
	for _, r := range removals {
		name := r.Device
		if !slices.Equal(r.Reasons, []string{bundle.Removed}) {
			name += " (" + strings.Join(r.Reasons, ", ") + ")"
		}
		if r.Has(ReasonMoved) {
			moves = append(moves, name)
		} else if r.FirstRemoval() == "" && r.Has(PlatformChanged) {
			plats = append(plats, r.Device)
		} else {
			removes = append(removes, name)
		}
		if r.Change != "" && len(gets) < 3 {
			gets = append(gets, r.Device+" would get "+r.Change)
		}
	}
	if len(removes) > 0 {
		parts = append(parts, "remove "+upTo(removes, maxLostNamed))
	}
	if len(moves) > 0 {
		parts = append(parts, "move "+upTo(moves, maxLostNamed))
	}
	if len(plats) > 0 {
		parts = append(parts, "give another platform to "+upTo(plats, 3))
	}
	for _, c := range changes {
		names = append(names, c.Device)
		if len(gets) < 3 {
			gets = append(gets, c.Device+" would get "+c.Text())
		}
	}
	if len(names) > 0 {
		parts = append(parts, "change "+upTo(names, maxLostNamed))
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
		if w := r.WhyOf(bundle.Refused); w != "" {
			cause = fmt.Sprintf(" The first one that the policy refuses: %s %s.", r.Device, w)
			break
		}
	}
	var said []string
	for _, r := range removals {
		for _, reason := range []string{AttributeLost, PlatformChanged} {
			w := r.WhyOf(reason)
			if w == "" || slices.Contains(said, w) || len(said) >= 3 {
				continue
			}
			said = append(said, w)
			cause += " " + strings.ToUpper(w[:1]) + w[1:] + "."
		}
	}
	if len(plats) > 0 {
		cause += " After an approval port49 answers each by its new platform: other privilege levels and commands, and logins may be refused."
	}
	if key, address := ApprovalAsks(changes, removals); key || address {
		cause += " " + AfterApproval(key, address)
	}
	undo, where := "", r.WhereToUndo()
	if len(where.In) > 0 {
		undo = "Undo it in " + strings.Join(where.In, " and ")
		if len(plats) > 0 {
			undo += ", or in platform_aliases in port49-inventory.yaml"
		}
	}
	if line := where.GoneLine(); line != "" {
		undo = strings.TrimPrefix(undo+". "+line, ". ")
	}
	return fmt.Sprintf("%s for approval (list %s), and %s: %s.%s An admin runs `port49 inventory sync --approve %s`, or root runs "+
		"`port49-inventory sync --approve %s` here; add --device NAME to approve one device alone. Not planned? %s",
		n, id, its, strings.Join(parts, "; "), cause, id, id, undo)
}

// AfterApproval is the one sentence about what an approval asks of the person who approves: key says that a device gets another TACACS+ key
// or transport, address that it loses an address or gets another first one.
func AfterApproval(key, address bool) string {
	var out []string
	if key {
		out = append(out, "A device with another TACACS+ key or transport can't log in after you approve, until you change it.")
	}
	if address {
		out = append(out, "A device that sends from an address it keeps goes on working. One that sends from an address it loses can't log in after you approve, until you change it.")
	}
	return strings.Join(out, " ")
}

// ApprovalAsks is whether an approval of changes and removals gives a device another key or transport, and whether it changes an address.
func ApprovalAsks(changes []HeldChange, removals []HeldRemoval) (key, address bool) {
	for _, c := range changes {
		key, address = key || c.MovesKey(), address || c.MovesAddress()
	}
	for _, r := range removals {
		if r.Change == "" {
			continue
		}
		address = address || strings.Contains(r.Change, "address")
		key = key || r.Has(ReasonKey) || r.Has(ReasonTransport) || strings.Contains(r.Change, "key ") || strings.Contains(r.Change, "tls")
	}
	return key, address
}
