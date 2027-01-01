package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/sot"
)

// This file is spec §10, "Held changes" (decisions 64 and 66): a device whose key, transport or address changes
// can't log in until someone changes the device too, so more than a few in an hour are held until an operator allows them.

const (
	changesName = "connection_changes.json"
	// maxChanges bounds the read of that file: ten lists of a large fleet.
	maxChanges = 64 << 20
	changeHour = time.Hour
	// A list that was shown can be allowed for a day, the last maxShown of them. The one held now is kept for good.
	maxShown = 10
	shownFor = 24 * time.Hour
)

var (
	// ErrUnknownChange is Approve's refusal of an ID that the service does not keep.
	ErrUnknownChange = errors.New("no list of held changes with this ID is kept")
	// ErrNotOnList is Approve's refusal of a device that the ID's list does not have.
	ErrNotOnList = errors.New("a device named is not on the list of this ID")
	// ErrTooManyToApprove is Approve's refusal of more removals than one list may name; port49d would count the rest and refuse the list.
	ErrTooManyToApprove = errors.New("more removals than one approval may name")
)

// HeldChange is one device's change of key, transport or address.
type HeldChange = bundle.ConnectionChange

type countedChange struct {
	Device string    `json:"device"`
	At     time.Time `json:"at"`
}

// goneRecord is a removal that went through under the limit, with how many devices its source had when the hour of removals began.
type goneRecord struct {
	Device string    `json:"device"`
	Source string    `json:"source"`
	At     time.Time `json:"at"`
	Base   int       `json:"base"`
	// Kind is empty for a removal and "lost" for a device that lost an attribute that a scope or a key group names: each has a count of its own.
	Kind string `json:"kind,omitempty"`
}

// HourCount is a source's removals in the last hour: Would be gone, Gone already, and the Size of the source when the hour began.
type HourCount struct {
	Would int `json:"would_be_gone"`
	Gone  int `json:"gone_already"`
	Size  int `json:"size"`
}

type shownList struct {
	ID      string       `json:"id"`
	At      time.Time    `json:"at"`
	Changes []HeldChange `json:"changes"`
	// Removals is the removals that wait on the same list. A file from before them has none.
	Removals []HeldRemoval `json:"removals,omitempty"`
}

// changeState is connection_changes.json. Nothing in it is written to once it is set: every change of it is a new value.
type changeState struct {
	// FullUntil is how long the hour counts as used up, because the file was missing.
	FullUntil time.Time `json:"full_until"`
	// Changed is each device let through in the last hour by the limit, not by an operator.
	Changed []countedChange `json:"changed"`
	// Held is the names of the devices that wait, changes and removals.
	Held []string `json:"held"`
	// Removals is the removals that wait now, kept for good until they are approved or undone.
	Removals []HeldRemoval `json:"removals,omitempty"`
	// Gone is each removal that the limit let through, not an approval, in the last hour: together they are judged by the limit too.
	Gone []goneRecord `json:"gone,omitempty"`
	// HeldID is the ID of the list held now, which stays in Shown however old it is.
	HeldID string      `json:"held_id"`
	Shown  []shownList `json:"shown"`
	// Claims is AddressClaim of the held devices. The page must outlast a restart, also while a source can't be read.
	Claims []AddressClaim `json:"claims,omitempty"`
}

// at is st at now: what is over is dropped, and a time in the future, after the clock went back, is now.
func (st changeState) at(now time.Time) changeState {
	out := changeState{FullUntil: st.FullUntil, Held: st.Held, Removals: st.Removals, HeldID: st.HeldID, Claims: st.Claims}
	for _, g := range st.Gone {
		if g.At.After(now) {
			g.At = now
		}
		if now.Sub(g.At) < changeHour {
			out.Gone = append(out.Gone, g)
		}
	}
	if latest := now.Add(changeHour); out.FullUntil.After(latest) {
		out.FullUntil = latest
	}
	for _, c := range st.Changed {
		if c.At.After(now) {
			c.At = now
		}
		if now.Sub(c.At) < changeHour {
			out.Changed = append(out.Changed, c)
		}
	}
	for _, l := range st.Shown {
		if l.At.After(now) {
			l.At = now
		}
		if now.Sub(l.At) < shownFor || l.ID == st.HeldID {
			out.Shown = append(out.Shown, l)
		}
	}
	return out
}

// listID is the ID of a list of held changes and removals. With no removal it is bundle.ChangeID of the changes, which is the ID that
// port49d shows for the same changes, so that one ID means one list in both.
func listID(changes []HeldChange, removals []HeldRemoval) string {
	if len(removals) == 0 {
		return bundle.ChangeID(changes)
	}
	// What an approval compares and nothing else: the numbers in the reasons change from one sync to the next, and the list is the same.
	type entry struct {
		Device  string   `json:"device"`
		Source  string   `json:"source"`
		To      string   `json:"to,omitempty"`
		Reasons []string `json:"reasons"`
		Was     string   `json:"was"`
		Now     string   `json:"now,omitempty"`
		Change  string   `json:"change,omitempty"`
	}
	same := make([]entry, len(removals))
	for i, r := range removals {
		same[i] = entry{r.Device, r.Source, r.To, r.Reasons, r.Was, r.Now, r.Change}
	}
	raw, _ := json.Marshal(struct {
		Changes  []HeldChange `json:"changes"`
		Removals []entry      `json:"removals"`
	}{changes, same})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// sameList is whether l has the content that an approval compares: the changes, and each removal as HeldRemoval.same says.
func (l shownList) sameList(changes []HeldChange, removals []HeldRemoval) bool {
	return slices.Equal(l.Changes, changes) && slices.EqualFunc(l.Removals, removals, HeldRemoval.same)
}

// showing is st with changes and removals shown under id at now, as the newest list. A list kept under id with other content stays as it
// is: what a person was shown is what an approval of that ID compares.
func (st changeState) showing(id string, changes []HeldChange, removals []HeldRemoval, now time.Time) changeState {
	if slices.ContainsFunc(st.Shown, func(l shownList) bool { return l.ID == id && !l.sameList(changes, removals) }) {
		return st
	}
	lists := slices.DeleteFunc(slices.Clone(st.Shown), func(l shownList) bool { return l.ID == id })
	lists = append(lists, shownList{ID: id, At: now, Changes: changes, Removals: removals})
	for i := 0; len(lists) > maxShown; {
		if lists[i].ID == st.HeldID {
			i++
			continue
		}
		lists = slices.Delete(lists, i, i+1)
	}
	st.Shown = lists
	return st
}

func (s State) readChanges() (changeState, error) {
	var st changeState
	raw, err := fence.ReadNoLink(filepath.Join(s.Dir, changesName), maxChanges, "record of changes")
	if err == nil {
		err = json.Unmarshal(raw, &st)
	}
	return st, err
}

// loadChanges reads the file once. Missing or unreadable beside a published bundle, the hour counts as used up: a restart
// without it must not let more devices through. Called under mu.
func (s *Syncer) loadChanges(now time.Time) {
	if s.changes != nil {
		return
	}
	st, err := s.State.readChanges()
	switch {
	case err == nil:
	case s.current.Load() == nil:
		st = changeState{}
	default:
		st = changeState{FullUntil: now.Add(changeHour)}
		why := "can't be read"
		if errors.Is(err, fs.ErrNotExist) {
			why = "is missing, as after an update or a restore"
		}
		fmt.Fprintf(s.Log, "port49-inventory: %s in state_dir %s, so port49 doesn't know how many devices got another TACACS+ "+
			"key, transport or address in the last hour, or how many were removed. For one hour it holds every such change and removal until someone approves it. Logins go on\n",
			changesName, why)
	}
	s.keep(&st)
}

// keep makes st the changes in force, and shows it to a reader that doesn't wait for a sync (Waiting). Called under mu.
func (s *Syncer) keep(st *changeState) {
	s.changes = st
	s.shown.Store(st)
}

// saveChanges writes st, if it isn't what the file holds, and keeps it. Called under mu.
func (s *Syncer) saveChanges(st changeState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(raw); sum != s.changesSum {
		if err := os.MkdirAll(s.State.Dir, 0o700); err != nil {
			return err
		}
		if err := WriteAtomic(s.State.Dir, changesName, raw, 0o600); err != nil {
			return err
		}
		s.changesSum = sum
	}
	s.keep(&st)
	s.unspend(st.HeldID)
	return nil
}

// unspend forgets what approvals dealt with on the list id: it is held again, or shown again, and its ID is the same, since the ID has
// no time in it. Whatever waits on it waits.
func (s *Syncer) unspend(id string) {
	if id == "" {
		return
	}
	s.spentMu.Lock()
	delete(s.spent, id)
	s.spentMu.Unlock()
}

// allowance is an operator's leave for the changes of one list that was shown, or of those only the devices named.
type allowance struct {
	caller, id string
	changes    map[HeldChange]bool
	removals   map[string]HeldRemoval // by device: an approval lists one entry for each
}

// verdict is what a sync publishes once the changes to hold are held.
type verdict struct {
	next                    *policy.Policy
	inv                     admission.Inventory
	held, allowed, loosened []HeldChange
	released                []string
	// removals is the removals that wait, and before the ones that waited before this sync.
	removals, before []HeldRemoval
	// gone is the removals that this sync lets through under the limit, to be counted for the hour.
	gone             []goneRecord
	hours, lossHours map[string]HourCount
	// approved is the removals that the approval let through, and back the devices it named that the sources have in service again.
	approved []HeldRemoval
	back     []string
	replaced string // replacedLine
	state    changeState
	// leftOut is why each new device that has a held device's old address is left out, and claims each such address, also one that a
	// known device has.
	leftOut map[string]string
	claims  []AddressClaim
	// pulled is each device whose change an operator allowed and that is held for its new address all the same.
	pulled map[string]bool
	// whole is each device whose entry an approval let through: all of its record or none goes, so if it is held after all, it is held whole.
	whole map[string]bool
	// entry is each device that has an entry, and joined the changes of those that are held all the same, by the limit or by another
	// device's address: such a device waits with its entry, whole, and is on the list once.
	entry  map[string]bool
	joined []HeldChange
}

// hold is spec §10's rule over next, the sources' inventory under the policy, against prev, the bundle in force. inv is
// not written to. filled is the devices of sources that can't be read yet, as prev has them, and
// unserved the ones the sources gave that port49 can't serve. Called under mu.
func (s *Syncer) hold(policyRaw []byte, prev *Published, prevPol, next *policy.Policy, inv admission.Inventory,
	unserved []admission.Device, filled map[string]bool, allow *allowance, j judged, now time.Time) (verdict, error) {
	v := verdict{next: next, inv: inv, state: s.changes.at(now), whole: map[string]bool{}, entry: map[string]bool{}}
	for device := range j.approved {
		v.whole[device] = true
	}
	for device := range j.all {
		v.entry[device] = true
	}
	v.before = v.state.Removals
	if prev == nil {
		return v, nil
	}
	was := map[string]bool{}
	for _, name := range v.state.Held {
		was[name] = true
	}
	// Filled in, a held device has its old record and shows no change, so it stays on the list with the change that was shown.
	var unseen, shown []HeldChange
	for _, l := range v.state.Shown {
		if l.ID == v.state.HeldID {
			shown = l.Changes
			unseen = slices.DeleteFunc(slices.Clone(l.Changes), func(c HeldChange) bool { return !filled[c.Device] })
		}
	}
	var rest []HeldChange
	stays := len(unseen) > 0 // something held before is held still
	old, new := devicesByName(prev.Inv), devicesByName(inv)
	for _, c := range bundle.ConnectionChanges(prevPol, next, now) {
		// A device with an entry has its change judged with the entry: it goes with an approval of the entry, waits with it, and counts in
		// no hourly count. One whose entry passes is judged as any other.
		if _, entry := j.all[c.Device]; entry && j.approved[c.Device] {
			v.allowed = append(v.allowed, c)
			continue
		} else if entry && j.waits[c.Device] {
			continue
		}
		// The list may have had it with the addresses, because another device on it had a claim to one.
		if allow != nil && (allow.changes[c] || allow.changes[bundle.Readdressed(c, next, c.Device, old[c.Device].Addresses, new[c.Device].Addresses)]) {
			v.allowed = append(v.allowed, c)
			continue
		}
		rest = append(rest, c)
		stays = stays || was[c.Device]
	}
	counted := map[string]bool{}
	for _, c := range v.state.Changed {
		counted[c.Device] = true
	}
	for _, c := range rest {
		counted[c.Device] = true
	}
	v.loosened = rest
	// With an allowance, what isn't on its list was not shown to anybody, however few there are.
	var hold []HeldChange
	if len(rest) > 0 && (allow != nil || stays || now.Before(v.state.FullUntil) || len(counted) > s.MaxConnectionChanges) {
		hold = rest
	}
	// The entries that wait, and the ones of sources that can't be read, which wait as before: their devices keep their whole old record.
	waiting := slices.Clone(j.list)
	for _, r := range v.before {
		if filled[r.Device] && !slices.ContainsFunc(waiting, func(h HeldRemoval) bool { return h.Device == r.Device }) {
			waiting = append(waiting, r) // its source is not read, so nothing says that it is back or gone
		}
	}
	if len(hold)+len(waiting) > 0 {
		if err := v.holdBack(policyRaw, prev, prevPol, hold, waiting, now); err != nil {
			return verdict{}, err
		}
		if hold == nil { // the changes under the limit still count, but not the ones that a claim held
			v.loosened = slices.DeleteFunc(slices.Clone(rest), func(c HeldChange) bool {
				return slices.ContainsFunc(v.joined, func(o HeldChange) bool { return o.Device == c.Device }) ||
					slices.ContainsFunc(v.held, func(o HeldChange) bool { return o.Device == c.Device })
			})
		}
	}
	waiting = v.joinEntries(waiting, j, s.MaxConnectionChanges, len(counted), now.Before(v.state.FullUntil))
	v.removals = waiting
	v.held = append(v.held, unseen...)
	slices.SortFunc(v.held, func(a, b HeldChange) int { return strings.Compare(a.Device, b.Device) })
	v.moreClaims(inv, unserved, filled)
	for _, c := range v.loosened {
		v.state.Changed = slices.DeleteFunc(slices.Clone(v.state.Changed), func(have countedChange) bool { return have.Device == c.Device })
		v.state.Changed = append(v.state.Changed, countedChange{Device: c.Device, At: now})
	}
	// The policy can release a device by itself: its old values give no key any more, so prevPol refuses it.
	for name := range was {
		old, ok := prevPol.Admitted(name)
		if is, here := v.next.Admitted(name); ok && here && old.Refused != "" && is.Refused == "" && !slices.ContainsFunc(v.held, func(c HeldChange) bool { return c.Device == name }) {
			v.released = append(v.released, releasedLine(name, "with its old values it "+old.Refused))
		}
	}
	slices.Sort(v.released)
	v.replaced = v.replacedLine(shown)
	v.settle(now)
	return v, nil
}

// settle writes the list that waits into v's state: the names, the removals, the claims, and the list's ID, which is kept shown.
func (v *verdict) settle(now time.Time) {
	v.state.Held, v.state.HeldID, v.state.Claims, v.state.Removals = nil, "", v.claims, v.removals
	slices.SortFunc(v.held, func(a, b HeldChange) int { return strings.Compare(a.Device, b.Device) })
	names := map[string]bool{}
	for _, c := range v.held {
		names[c.Device] = true
	}
	for _, r := range v.removals {
		names[r.Device] = true
	}
	v.state.Held = slices.Sorted(maps.Keys(names))
	if len(names) == 0 {
		return
	}
	id := listID(v.held, v.removals)
	if !slices.ContainsFunc(v.state.Shown, func(l shownList) bool { return l.ID == id }) {
		v.state = v.state.showing(id, v.held, v.removals, now)
	}
	v.state.HeldID = id
}

// moreClaims adds the claims that holdBack can't see. unserved is the devices that the sources gave and port49 can't serve, such as one
// without a platform yet: port49 takes one for the held device all the same. And while a source can't be read, a claim of its device
// from before stays, since one that was left out isn't in the bundle in force and so isn't filled in. source is the sources' inventory,
// and filled as in hold.
func (v *verdict) moreClaims(source admission.Inventory, unserved []admission.Device, filled map[string]bool) {
	if len(v.held) == 0 {
		return
	}
	held := map[string]HeldChange{}
	for _, c := range v.held {
		held[c.Device] = c
	}
	gives := devicesByName(source)
	for _, c := range bundle.AddressClaims(v.inv, admission.Inventory{Devices: unserved}) {
		change, ok := held[c.Device]
		left := !slices.ContainsFunc(gives[c.Device].Addresses, func(a netip.Addr) bool { return a.String() == c.Address })
		if filled[c.Device] { // its source gave the list that was shown, and nothing now
			left = change.Leaves(c.Address)
		}
		if ok && left { // otherwise two devices have the address in the source, and nothing is held back there
			v.claims = append(v.claims, c)
		}
	}
	if len(filled) > 0 {
		here := devicesByName(admission.Inventory{Devices: slices.Concat(source.Devices, unserved)})
		for _, c := range v.state.Claims {
			_, known := here[c.ClaimedBy]
			_, ok := held[c.Device]
			if ok && (!known || filled[c.ClaimedBy]) && !slices.Contains(v.claims, c) {
				v.claims = append(v.claims, c)
			}
		}
	}
	slices.SortFunc(v.claims, bundle.CompareClaims)
}

// replacedLine is the line about the devices of shown, the list held before this sync, that don't keep their old key because
// the policy gives their old values another one now. Nothing the service could do keeps it: the inventory holds no key.
func (v *verdict) replacedLine(shown []HeldChange) string {
	var replaced []HeldChange
	for _, c := range shown {
		is, ok := v.next.Admitted(c.Device)
		if !ok || is.Refused != "" || is.Device.EffectiveTransport() == admission.TransportTLS || !strings.HasPrefix(c.From, "key ") ||
			"key "+is.KeyRef == c.From || slices.ContainsFunc(slices.Concat(v.allowed, v.loosened), func(o HeldChange) bool { return o.Device == c.Device }) {
			continue
		}
		replaced = append(replaced, HeldChange{Device: c.Device, From: c.From, To: "key " + is.KeyRef})
	}
	if len(replaced) == 0 {
		return ""
	}
	do, get := "don't", "them"
	if len(replaced) == 1 {
		do, get = "doesn't", "it"
	}
	return fmt.Sprintf("%s that this service holds back %s keep the old TACACS+ key any longer, because the policy now gives %s another one: "+
		"%s. Logins there fail once port49d has this policy. Put the key groups for the old values back until the change is allowed or undone",
		countOf(len(replaced)), do, get, bundle.ChangesText(replaced))
}

func releasedLine(device, why string) string {
	return fmt.Sprintf("%s gets its new TACACS+ key, transport or address, although the change was held: %s. Its logins fail until the "+
		"device matches", device, why)
}

// holdBack keeps the devices of changes as they were: the address, the rest of the old record, or both, whichever the change is
// about. What is published is always valid, because a held device's old address can't be another's too. A device that port49 knows and
// that has it now keeps its own old addresses as well, also if an operator allowed its change. A new device is left out. Each round adds
// to what is kept, so it ends.
func (v *verdict) holdBack(policyRaw []byte, prev *Published, prevPol *policy.Policy, changes []HeldChange, removals []HeldRemoval, now time.Time) error {
	source, sourcePol := v.inv, v.next
	was, is := devicesByName(prev.Inv), devicesByName(source)
	held, record, address := map[string]HeldChange{}, map[string]bool{}, map[string]bool{}
	allowed := map[string]HeldChange{}
	for _, c := range v.allowed {
		allowed[c.Device] = c
	}
	// A device with an entry is held whole, whatever its change is.
	hold := func(c HeldChange) {
		held[c.Device] = c
		record[c.Device], address[c.Device] = c.MovesKey() || v.entry[c.Device], c.MovesAddress() || v.entry[c.Device]
	}
	// A change that passed is the device's own as well, if another held device takes its address.
	passed := map[string]HeldChange{}
	for _, c := range bundle.ConnectionChanges(prevPol, v.next, now) {
		passed[c.Device] = c
	}
	for _, c := range changes {
		hold(c)
	}
	// A removal keeps the whole old record, the address too, so that a new device can't take it over. A removed device is not in
	// the source: it is put back as it was.
	for _, r := range removals {
		record[r.Device], address[r.Device] = true, true
	}
	if v.leftOut == nil {
		v.leftOut = map[string]string{}
	}
	if v.pulled == nil {
		v.pulled = map[string]bool{}
	}
	for again := true; again; {
		again = false
		inv := admission.Inventory{KeyGroups: source.KeyGroups}
		keeps := map[netip.Addr]string{} // who is held on an address
		for name := range address {
			if address[name] {
				for _, a := range was[name].Addresses {
					keeps[a] = name
				}
			}
		}
		for _, d := range source.Devices {
			if _, out := v.leftOut[d.Name]; out {
				continue
			}
			old, known := was[d.Name]
			if record[d.Name] {
				d.Attributes, d.Platform, d.Transport = old.Attributes, old.Platform, old.Transport
			}
			if address[d.Name] {
				d.Addresses = old.Addresses
			} else if i := slices.IndexFunc(d.Addresses, func(a netip.Addr) bool { return keeps[a] != "" }); i >= 0 {
				again = true
				if !known {
					v.leftOut[d.Name] = fmt.Sprintf("is left out: it has %s, the old address of %s, whose change is held. Until someone "+
						"approves or undoes that, port49 treats whatever connects from %s as %s", d.Addresses[i], keeps[d.Addresses[i]],
						d.Addresses[i], keeps[d.Addresses[i]])
					continue
				}
				c, ok := held[d.Name]
				if !ok {
					c, ok = allowed[d.Name]
				}
				if !ok {
					c = passed[d.Name]
				}
				whole := record[d.Name] || v.whole[d.Name]
				hold(bundle.Readdressed(c, sourcePol, d.Name, old.Addresses, is[d.Name].Addresses))
				record[d.Name] = record[d.Name] || whole
			}
			inv.Devices = append(inv.Devices, d)
		}
		if again {
			continue
		}
		for _, r := range removals {
			if _, there := is[r.Device]; !there && r.Has(bundle.Removed) {
				inv.Devices = append(inv.Devices, was[r.Device])
			}
		}
		next, err := bundle.Parse(policyRaw, inv, policy.Env{})
		if err != nil {
			return err
		}
		other := map[string]bool{} // held, and still with another key or transport than before
		for _, c := range bundle.ConnectionChanges(prevPol, next, now) {
			other[c.Device] = true
		}
		for name := range held {
			before, _ := prevPol.Admitted(name)
			after, _ := next.Admitted(name)
			meant, _ := sourcePol.Admitted(name) // refused by the edit itself, so it stays refused
			if !other[name] && (after.Refused == "" || before.Refused != "" || meant.Refused != "") || record[name] && address[name] {
				continue
			}
			// Its key comes from the address, or with the old address it needs the old values.
			record[name], address[name], again = true, true, true
		}
		v.next, v.inv = next, inv
	}
	v.loosened = nil
	for _, c := range held {
		if v.entry[c.Device] {
			v.joined = append(v.joined, c)
			continue
		}
		v.held = append(v.held, c)
	}
	v.allowed = slices.DeleteFunc(v.allowed, func(c HeldChange) bool { _, v.pulled[c.Device] = held[c.Device]; return v.pulled[c.Device] })
	v.claims = append(v.claims, bundle.AddressClaims(v.inv, source)...)
	slices.SortFunc(v.claims, bundle.CompareClaims)
	v.claims = slices.Compact(v.claims)
	return nil
}

// joinEntries is waiting with the entries of the devices in joined that didn't wait yet: a device with an entry whose change is held
// waits with it, whole, and counts in no hourly count. Each says in its Held why its change waits, with the real limit.
// A device that joins here was counted in the limit decision of the others, which only errs towards waiting: when that count is over the limit, all
// of them wait, this one with them.
func (v *verdict) joinEntries(waiting []HeldRemoval, j judged, limit, changed int, noRecord bool) []HeldRemoval {
	done := map[string]bool{}
	for _, c := range v.joined {
		if done[c.Device] {
			continue
		}
		done[c.Device] = true
		if j.waits[c.Device] {
			continue
		}
		e := j.all[c.Device]
		e.Note, e.Held = NoteChange, changeWaits(c, limit, changed, noRecord)
		if e.Change == "" { // a device with no address has none to change on: say what it would get
			e.Held += "; it would get " + c.Text()
		}
		waiting = append(waiting, e)
	}
	v.gone = slices.DeleteFunc(slices.Clone(j.gone), func(g goneRecord) bool { return done[g.Device] })
	// What waits counts in no hourly count.
	for _, e := range waiting {
		if e.Note != NoteChange || j.waits[e.Device] { // one that waited before was left out of the count then
			continue
		}
		for hours, has := range map[*map[string]HourCount]bool{&j.hours: e.FirstRemoval() != "", &j.lossHours: e.lostSomething()} {
			if h, ok := (*hours)[e.Source]; ok && has && h.Would > 0 {
				h.Would--
				(*hours)[e.Source] = h
			}
		}
	}
	return sortEntries(waiting)
}

// changeWaits is why c, the key, transport or address change of a device that waits with its entry, is held.
func changeWaits(c HeldChange, limit, changed int, noRecord bool) string {
	what := "address"
	if c.MovesKey() {
		what = "transport"
		if strings.HasPrefix(c.From, "key") && strings.HasPrefix(c.To, "key") {
			what = "key"
		}
		if c.MovesAddress() {
			what += " and address"
		}
	}
	switch {
	case limit == 0:
		return fmt.Sprintf("its %s change is held: port49 holds back every such change (safety.max_connection_changes: 0)", what)
	case noRecord:
		return fmt.Sprintf("its %s change is held: port49 has no record of the last hour", what)
	case changed > limit:
		return fmt.Sprintf("its %s change is over the limit of %d an hour (safety.max_connection_changes)", what, limit)
	}
	return fmt.Sprintf("its %s change is held: another device has its address, or a longer list of changes waits", what)
}

// changeText is what a device's changes are, in the words of a held change: the key and the address it would get.
func changeText(changes []HeldChange) string {
	var out []string
	for _, c := range changes {
		out = append(out, c.Text())
	}
	return strings.Join(out, "; ")
}

func devicesByName(inv admission.Inventory) map[string]admission.Device {
	out := make(map[string]admission.Device, len(inv.Devices))
	for _, d := range inv.Devices {
		out[d.Name] = d
	}
	return out
}

// stillHeld is the devices of allow that v holds all the same, because another held device has one of their new addresses, and every
// device that has to be allowed with them: that one, the one with its new address, and so on.
func (v *verdict) stillHeld(allow *allowance) (still, with []string) {
	if allow == nil {
		return nil, nil
	}
	needs := map[string][]string{}
	for _, c := range v.claims {
		needs[c.ClaimedBy] = append(needs[c.ClaimedBy], c.Device)
	}
	named := map[string]bool{}
	for c := range allow.changes {
		named[c.Device] = true
	}
	for _, c := range v.held {
		if len(needs[c.Device]) > 0 && (allow.changes[c] || v.pulled[c.Device]) {
			still = append(still, c.Device)
		}
	}
	seen := maps.Clone(named)
	for todo := slices.Clone(still); len(todo) > 0; todo = todo[1:] {
		for _, name := range needs[todo[0]] {
			if !seen[name] {
				seen[name] = true
				with, todo = append(with, name), append(todo, name)
			}
		}
	}
	slices.Sort(with)
	return still, with
}

// stillHeldLine is the line about stillHeld.
func stillHeldLine(still, with []string) string { return StillHeldLine(still, with) }

// StillHeldLine is the line about devices that an approval named and that stay held, with the ones to approve together with them.
func StillHeldLine(still, with []string) string {
	if len(still) == 0 {
		return ""
	}
	stays, whose := "stays held, because its new address still belongs to a device whose change is held", "it"
	if len(still) > 1 {
		stays, whose = "stay held, because their new addresses still belong to devices whose change is held", "them"
	}
	return fmt.Sprintf("%s %s. Approve %s together with %s: give --device for each one, or leave --device out to approve the whole list",
		upTo(still, maxLostNamed), stays, whose, upTo(with, maxLostNamed))
}

func upTo(names []string, n int) string {
	if len(names) > n {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:n], ", "), len(names)-n)
	}
	return strings.Join(names, ", ")
}

// AddressClaim is an address that port49 keeps for a held device, though the sources give it to another one now.
type AddressClaim = bundle.AddressClaim

// claimsLine is the line about claims, and id what allows the held list. It names one that isn't in said, if there is one.
func claimsLine(claims, said []AddressClaim, id string) string {
	if len(claims) == 0 {
		return ""
	}
	first := claims[max(0, slices.IndexFunc(claims, func(c AddressClaim) bool { return !slices.Contains(said, c) }))]
	more := ""
	switch n := len(claims) - 1; {
	case n == 1:
		more = ". The same goes for 1 more address: `port49-inventory sync --dry-run` lists both"
	case n > 1:
		more = fmt.Sprintf(". The same goes for %d more addresses: `port49-inventory sync --dry-run` lists them all", n)
	}
	return fmt.Sprintf("%s%s. Planned? Allow the held change on port49-inventory's host with `port49-inventory sync --approve %s`. Not planned? Undo the edit "+
		"in your source of truth", first.Line(), more, id)
}

func countOf(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

// WhyChangesWait is why n changes of a key, transport or address wait, with limit the devices that may change so in an hour and noCount
// that the count of the last hour is lost.
func WhyChangesWait(n, limit int, noCount bool) string {
	switch {
	case limit == 0:
		return "port49 holds back every such change (safety.max_connection_changes: 0)"
	case noCount:
		return "port49 holds back every such change in the first hour without " + changesName
	case n <= limit: // left of a longer list, or of that hour
		return "port49 holds back such a change until someone approves or undoes it"
	}
	return fmt.Sprintf("port49 lets at most %d devices change so in an hour (safety.max_connection_changes)", limit)
}

// heldLine is the line about held, as the log, `port49 inventory sync` and a dry run say it. noCount is a service that
// doesn't know yet what changed in the last hour, because changesName was missing.
func heldLine(held []HeldChange, limit int, noCount bool) string {
	if len(held) == 0 {
		return ""
	}
	why := WhyChangesWait(len(held), limit, noCount)
	key := slices.ContainsFunc(held, HeldChange.MovesKey)
	what := "TACACS+ key and transport"
	if slices.ContainsFunc(held, HeldChange.MovesAddress) {
		what = "address"
		if key {
			what = "TACACS+ key, transport and address"
		}
	}
	n := countOf(len(held)) + " keep their old " + what + ", and their logins go on. The source of truth now gives them others"
	if len(held) == 1 {
		other := "others"
		if !key {
			other = "another one"
		}
		n = "1 device keeps its old " + what + ", and its logins go on. The source of truth now gives it " + other
	}
	return fmt.Sprintf("%s, and %s: %s. Not planned? Undo the edit in your source of truth. Planned? On port49-inventory's host, run `port49-inventory sync "+
		"--dry-run` to see every device, then `port49-inventory sync --approve %s`. %s Until then the "+
		"same people may log in to them, a device you already changed can't log in, and the policy must keep the key groups for "+
		"the old values", n, why, bundle.ChangesText(held), bundle.ChangeID(held), AfterApproval(key, slices.ContainsFunc(held, HeldChange.MovesAddress)))
}

// sayHeld says the held list when it changes, what an operator allowed, and each device released.
func (s *Syncer) sayHeld(res Result, allow *allowance) {
	if allow != nil && len(res.Allowed) > 0 {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s approved change %s: %s. %s\n",
			res.Sequence, allow.caller, allow.id, bundle.ChangesText(res.Allowed), AfterApproval(slices.ContainsFunc(res.Allowed, HeldChange.MovesKey),
				slices.ContainsFunc(res.Allowed, HeldChange.MovesAddress)))
	}
	if allow != nil && len(res.ApprovedRemovals) > 0 {
		names := make([]string, len(res.ApprovedRemovals))
		for i, r := range res.ApprovedRemovals {
			names[i] = r.Device
		}
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s approved %s: %s\n",
			res.Sequence, allow.caller, countOf(len(names)), upTo(names, maxLostNamed))
	}
	for _, l := range res.Released {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, l)
	}
	if res.KeysReplaced != "" {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, res.KeysReplaced)
	}
	if res.StillHeldSummary != "" {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, res.StillHeldSummary)
	}
	if res.HeldID != s.heldSaid && res.HeldID != "" {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, res.HeldSummary)
	}
	s.heldSaid = res.HeldID
	// A new device can claim an address without a change of the held list.
	if !slices.Equal(res.Claims, s.claimsSaid) && res.ClaimsSummary != "" {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, res.ClaimsSummary)
	}
	s.claimsSaid = res.Claims
}

// Approve runs one sync that lets through the changes and removals of the list shown as id that are still the same, or of those
// only the ones of devices. It reads the sources of what it approves, and every source when it approves a change. Everything else
// stays held.
func (s *Syncer) Approve(ctx context.Context, caller, id string, devices []string) (Result, error) {
	allow, err := s.allowance(caller, id, devices)
	if err != nil {
		return Result{}, err
	}
	res, quiet := s.syncLocked(ctx, "api", nil, allow)
	if !quiet {
		s.mirror(ctx)
	}
	res.Approval, res.Approving, res.ApprovingDevices = approvalOf(res, allow), id, len(allow.devices())
	s.spend(id, res, allow)
	s.sayApproval(res, allow)
	return res, nil
}

// spend notes that the devices of an approval that went through, or were gone already, no longer wait on the list: not the ones that
// still wait, nor anything when the approval did not go through.
func (s *Syncer) spend(id string, res Result, allow *allowance) {
	if res.Approval != ApprovalDone && res.Approval != ApprovalGone {
		return
	}
	waits := map[string]bool{}
	for _, c := range res.Held {
		waits[c.Device] = true
	}
	for _, r := range res.HeldRemovals {
		waits[r.Device] = true
	}
	s.spentMu.Lock()
	defer s.spentMu.Unlock()
	if s.spent == nil {
		s.spent = map[string]map[string]bool{}
	}
	if s.spent[id] == nil {
		s.spent[id] = map[string]bool{}
	}
	for _, name := range allow.devices() {
		if !waits[name] {
			s.spent[id][name] = true
		}
	}
}

// The words of Result.Approval.
const (
	ApprovalDone    = "approved"
	ApprovalGone    = "nothing_left"
	ApprovalChanged = "list_changed"
)

// devices is the devices of the entries that the approval names, sorted.
func (a *allowance) devices() []string {
	names := map[string]bool{}
	for c := range a.changes {
		names[c.Device] = true
	}
	for device := range a.removals {
		names[device] = true
	}
	return slices.Sorted(maps.Keys(names))
}

// approvalOf says what an approval's sync did. A sync that failed says nothing: its reason is the answer.
func approvalOf(res Result, allow *allowance) string {
	if res.Outcome != OutcomePublished && res.Outcome != OutcomeUnchanged {
		return ""
	}
	if len(res.Allowed) > 0 || len(res.ApprovedRemovals) > 0 || len(res.Back) > 0 {
		return ApprovalDone
	}
	waits := map[string]bool{}
	for _, c := range res.Held {
		waits[c.Device] = true
	}
	for _, r := range res.HeldRemovals {
		waits[r.Device] = true
	}
	for _, name := range allow.devices() {
		if waits[name] {
			return ApprovalChanged
		}
	}
	return ApprovalGone
}

// sayApproval is the log's line for an approval that let nothing through.
func (s *Syncer) sayApproval(res Result, allow *allowance) {
	switch res.Approval {
	case ApprovalGone:
		fmt.Fprintf(s.Log, "port49-inventory: %s asked to approve list %s: its %s are already gone, so there was nothing left to approve\n",
			allow.caller, allow.id, countOf(res.ApprovingDevices))
	case ApprovalChanged:
		fmt.Fprintf(s.Log, "port49-inventory: %s asked to approve list %s: it changed since it was shown, so nothing was approved\n", allow.caller, allow.id)
	}
}

func (s *Syncer) allowance(caller, id string, devices []string) (*allowance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadChanges(s.Now())
	shown := s.changes.at(s.Now()).Shown
	i := slices.IndexFunc(shown, func(l shownList) bool { return l.ID == id })
	if i < 0 {
		return nil, ErrUnknownChange
	}
	allow := &allowance{caller: caller, id: id, changes: map[HeldChange]bool{}, removals: map[string]HeldRemoval{}}
	found := map[string]bool{}
	for _, c := range shown[i].Changes {
		if len(devices) == 0 || slices.Contains(devices, c.Device) {
			allow.changes[c], found[c.Device] = true, true
		}
	}
	for _, r := range shown[i].Removals {
		if len(devices) == 0 || slices.Contains(devices, r.Device) {
			allow.removals[r.Device], found[r.Device] = r, true
		}
	}
	for _, d := range devices {
		if !found[d] {
			return nil, ErrNotOnList
		}
	}
	if len(allow.removals) > bundle.MaxRemovals {
		return nil, ErrTooManyToApprove
	}
	return allow, nil
}

// Reread is port49-inventory.yaml as it is on disk now, for a dry run: the sources it builds, its filters and its two limits, and whether they
// are the ones the service started with.
type Reread struct {
	Sources              []Source
	FilterLines          []string
	MaxRemovedPercent    int
	MaxConnectionChanges int
	PolicyFile           string        // the edited policy_file, "" for the running one
	Timeout              time.Duration // the edited sync_timeout, 0 for the running one
	Same                 bool
}

// CommandWait is how long the sync commands wait for the service's answer: longer than the sync_timeout default, 5m, which bounds the sync
// itself. The commands (internal/synccmd) and a dry run share it, so that a dry run never keeps the service busy after the command gave up.
const CommandWait = 6 * time.Minute

// DryRunMax is the longest a dry run takes, whatever sync_timeout an edited file says. A variable for the test.
var DryRunMax = CommandWait

// Preview is what a sync of every source would do now. It reads the sources through copies of what they remember, and
// leaves nothing behind but the list it shows, so that its ID can be allowed. It waits for a sync that runs.
func (s *Syncer) Preview(ctx context.Context) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadChanges(s.Now())
	sources, filters, percent, changes := s.Sources, s.FilterLines, s.MaxRemovedPercent, s.MaxConnectionChanges
	policyFile, timeout := s.PolicyFile, s.Timeout
	fileTimeout := time.Duration(0) // the edited file's sync_timeout, when the cap below is shorter
	changedFile, edited := "", false
	if s.Reread != nil {
		switch rr, err := s.Reread(); {
		case err != nil:
			changedFile = "port49-inventory.yaml can't be loaded now (" + oneLine(err) + "); this is what the service does with the file it started with"
		case !rr.Same:
			sources, filters, percent, changes = rr.Sources, rr.FilterLines, rr.MaxRemovedPercent, rr.MaxConnectionChanges
			if rr.PolicyFile != "" {
				policyFile = rr.PolicyFile
			}
			if rr.Timeout != 0 {
				timeout = rr.Timeout
			}
			changedFile, edited = "port49-inventory.yaml or a secret it names has changed since the service started; this is what it would do after a restart", true
		}
	}
	// The command gives up after CommandWait, and the dry run holds the service's lock while it reads: it stops there too.
	if t := (&Syncer{Timeout: timeout}).timeout(); t > DryRunMax {
		fileTimeout, timeout = t, DryRunMax
	}
	dry := &Syncer{MaxRemovedPercent: percent, MaxConnectionChanges: changes, PolicyFile: policyFile,
		Key: s.Key, VerifyKeys: s.VerifyKeys, Timeout: timeout, State: s.State, Metrics: NewMetrics(prometheus.NewRegistry()),
		Now: s.Now, Log: io.Discard, changes: s.changes, changesSum: s.changesSum, dry: true,
		leftOutSaid: maps.Clone(s.leftOutSaid), failing: maps.Clone(s.failing), out: map[string]*fetchOut{},
		goesOn: map[string]bool{}}
	prev := s.current.Load()
	dry.current.Store(prev)
	s.judgeStart(s.Now())
	for _, name := range s.names() {
		_, cached := s.fetched[name]
		dry.goesOn[name] = len(s.Sources) > 1 && (cached || s.unread[name] != nil || s.fills(name, prev))
	}
	// The fetches that the service still has out are the dry run's own only when the file is as it was: an edited file may have
	// corrected the source that hung, and a corrected source is asked.
	if !edited {
		for name, o := range s.out {
			dry.out[name] = &fetchOut{done: o.done, abandoned: o.abandoned}
		}
	}
	var notes []*bytes.Buffer
	for _, src := range sources {
		buf := &bytes.Buffer{}
		switch c := src.(type) {
		case DryCopier:
			notes = append(notes, buf)
			src = c.DryCopy(buf)
		case *sot.Source:
			notes = append(notes, buf)
			src = c.Copy(buf)
		}
		dry.Sources = append(dry.Sources, src)
	}
	bounded, cancel := context.WithTimeout(ctx, dry.timeout())
	defer cancel()
	dry.mu.Lock()
	res := dry.sync(bounded, ctx, "api", nil, nil)
	dry.mu.Unlock()
	res.DryRun = true
	if fileTimeout != 0 { // the cap ended it, not the file's timeout: say so in the words the person reads
		res.Reason = strings.ReplaceAll(res.Reason, fmt.Sprintf("sync_timeout (%s)", timeout),
			fmt.Sprintf("%s, the longest a dry run waits (sync_timeout in the file is %s)", timeout, fileTimeout))
	}
	res.Filters = slices.Clone(filters)
	res.ConfigChanged, res.ConfigEdited = changedFile, edited
	if edited && res.HeldID != "" { // a list with an ID follows: it can't be approved yet
		res.ConfigChanged += ". The ID below can't be approved before the restart"
	}
	for _, l := range noTaggedLines(dry.Sources) {
		if !strings.Contains(res.Reason, l) { // a refusal for an empty list says it already
			res.Filters = append(res.Filters, l)
		}
	}
	// What the sources would say that they have not said: a name that two places share, for one, which no change of a device explains.
	for _, buf := range notes {
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			line = strings.TrimPrefix(line, "port49-inventory: ")
			if line != "" && len(res.SourceNotes) < maxSourceNotes && !alreadySaid(res, line) {
				res.SourceNotes = append(res.SourceNotes, line)
			}
		}
	}
	if len(res.Held)+len(res.HeldRemovals) > 0 && !edited { // an edited file's list is not kept for approval
		if err := s.saveChanges(s.changes.at(s.Now()).showing(res.HeldID, res.Held, res.HeldRemovals, s.Now())); err != nil {
			res.Outcome, res.Reason = OutcomeFailed, "state_dir "+s.State.Dir+": "+oneLine(err)
		}
		s.unspend(res.HeldID)
	}
	return res
}

// alreadySaid is whether the reason or a filter line of res has the words of a source's note: the log says "source a: text", and
// the others "source a text".
func alreadySaid(res Result, line string) bool {
	plain := strings.Replace(line, ": ", " ", 1)
	if strings.Contains(res.Reason, plain) {
		return true
	}
	return slices.ContainsFunc(res.Filters, func(f string) bool { return strings.Contains(f, plain) })
}
