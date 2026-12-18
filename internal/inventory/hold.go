package inventory

import (
	"context"
	"crypto/sha256"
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

// This file is spec §10, "Held changes of a key or transport" (decision 64): a device whose key or transport changes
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
	// ErrUnknownChange is Allow's refusal of an ID that the service does not keep.
	ErrUnknownChange = errors.New("no list of held changes with this ID is kept")
	// ErrNotOnList is Allow's refusal of a device that the ID's list does not have.
	ErrNotOnList = errors.New("a device named is not on the list of this ID")
)

// HeldChange is one device's change of key or transport.
type HeldChange = bundle.ConnectionChange

type countedChange struct {
	Device string    `json:"device"`
	At     time.Time `json:"at"`
}

type shownList struct {
	ID      string       `json:"id"`
	At      time.Time    `json:"at"`
	Changes []HeldChange `json:"changes"`
}

// changeState is connection_changes.json. Nothing in it is written to once it is set: every change of it is a new value.
type changeState struct {
	// FullUntil is how long the hour counts as used up, because the file was missing.
	FullUntil time.Time `json:"full_until"`
	// Changed is each device let through in the last hour by the limit, not by an operator.
	Changed []countedChange `json:"changed"`
	Held    []string        `json:"held"`
	// HeldID is the ID of the list held now, which stays in Shown however old it is.
	HeldID string      `json:"held_id"`
	Shown  []shownList `json:"shown"`
}

// at is st at now: what is over is dropped, and a time in the future, after the clock went back, is now.
func (st changeState) at(now time.Time) changeState {
	out := changeState{FullUntil: st.FullUntil, Held: st.Held, HeldID: st.HeldID}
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

// showing is st with changes shown under id at now, as the newest list.
func (st changeState) showing(id string, changes []HeldChange, now time.Time) changeState {
	lists := slices.DeleteFunc(slices.Clone(st.Shown), func(l shownList) bool { return l.ID == id })
	lists = append(lists, shownList{ID: id, At: now, Changes: changes})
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
		fmt.Fprintf(s.Log, "port49-inventory: %s in state_dir %s, so port49 doesn't know how many devices got another shared "+
			"key or transport in the last hour. For one hour it holds every such change until someone allows it. Logins go on\n",
			changesName, why)
	}
	s.changes = &st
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
	s.changes = &st
	return nil
}

// allowance is an operator's leave for the changes of one list that was shown, or of those only the devices named.
type allowance struct {
	caller, id string
	changes    map[HeldChange]bool
}

// verdict is what a sync publishes once the changes to hold are held.
type verdict struct {
	next                    *policy.Policy
	inv                     admission.Inventory
	held, allowed, loosened []HeldChange
	released                []string
	replaced                string // replacedLine
	state                   changeState
}

// hold is spec §10's rule over next, the sources' inventory under the policy, against prev, the bundle in force. inv is
// not written to. filled is the devices of sources that can't be read yet, as prev has them. Called under mu.
func (s *Syncer) hold(policyRaw []byte, prev *Published, prevPol, next *policy.Policy, inv admission.Inventory,
	filled map[string]bool, allow *allowance, now time.Time) (verdict, error) {
	v := verdict{next: next, inv: inv, state: s.changes.at(now)}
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
	for _, c := range bundle.ConnectionChanges(prevPol, next, now) {
		if allow != nil && allow.changes[c] {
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
	if len(rest) > 0 && (allow != nil || stays || now.Before(v.state.FullUntil) || len(counted) > s.MaxConnectionChanges) {
		if err := v.holdBack(policyRaw, prev, prevPol, rest, now); err != nil {
			return verdict{}, err
		}
	}
	v.held = append(v.held, unseen...)
	slices.SortFunc(v.held, func(a, b HeldChange) int { return strings.Compare(a.Device, b.Device) })
	v.state.Held, v.state.HeldID = nil, ""
	for _, c := range v.held {
		v.state.Held = append(v.state.Held, c.Device)
	}
	for _, c := range v.loosened {
		v.state.Changed = slices.DeleteFunc(slices.Clone(v.state.Changed), func(have countedChange) bool { return have.Device == c.Device })
		v.state.Changed = append(v.state.Changed, countedChange{Device: c.Device, At: now})
	}
	// The policy can release a device by itself: its old values give no key any more, so prevPol refuses it.
	for name := range was {
		old, ok := prevPol.Admitted(name)
		if is, here := v.next.Admitted(name); ok && here && old.Refused != "" && is.Refused == "" {
			v.released = append(v.released, releasedLine(name, "with its old values it "+old.Refused))
		}
	}
	slices.Sort(v.released)
	v.replaced = v.replacedLine(shown)
	if len(v.held) > 0 {
		id := bundle.ChangeID(v.held)
		if !slices.ContainsFunc(v.state.Shown, func(l shownList) bool { return l.ID == id }) {
			v.state = v.state.showing(id, v.held, now)
		}
		v.state.HeldID = id
	}
	return v, nil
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
	return fmt.Sprintf("%s that this service holds back %s keep the old shared key any longer, because the policy now gives %s another one: "+
		"%s. Logins there fail once port49d has this policy. Put the key groups for the old values back until the change is allowed or undone",
		countOf(len(replaced)), do, get, bundle.ChangesText(replaced))
}

func releasedLine(device, why string) string {
	return fmt.Sprintf("%s gets its new shared key or transport, although the change was held: %s. Its logins fail until the "+
		"device matches", device, why)
}

// holdBack puts the old record of each device of changes in v's inventory. One whose old record would not work is
// released instead, so what is published is always valid: releasing one can give an address back that another's old
// record has, so it goes on until nothing changes. Each round releases a device or goes back to an old address.
func (v *verdict) holdBack(policyRaw []byte, prev *Published, prevPol *policy.Policy, changes []HeldChange, now time.Time) error {
	old := make(map[string]admission.Device, len(prev.Inv.Devices))
	for _, d := range prev.Inv.Devices {
		old[d.Name] = d
	}
	held := make(map[string]HeldChange, len(changes))
	for _, c := range changes {
		held[c.Device] = c
	}
	oldAddresses := map[string]bool{}
	source := v.inv
	release := func(name, why string) {
		delete(held, name)
		v.released = append(v.released, releasedLine(name, why))
	}
	for again := true; again; {
		again = false
		inv := admission.Inventory{Devices: slices.Clone(source.Devices), KeyGroups: source.KeyGroups}
		holders := map[netip.Addr][]string{}
		for i, d := range inv.Devices {
			if _, ok := held[d.Name]; ok {
				was := old[d.Name]
				d.Attributes, d.Platform, d.Transport = was.Attributes, was.Platform, was.Transport
				if oldAddresses[d.Name] {
					d.Addresses = was.Addresses
				}
				inv.Devices[i] = d
			}
			for _, a := range d.Addresses {
				holders[a] = append(holders[a], d.Name)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(oldAddresses)) {
			if _, ok := held[name]; !ok {
				continue
			}
			for _, a := range old[name].Addresses {
				if i := slices.IndexFunc(holders[a], func(n string) bool { return n != name }); i >= 0 {
					release(name, holders[a][i]+" has its old address now")
					again = true
					break
				}
			}
		}
		if again {
			continue
		}
		next, err := bundle.Parse(policyRaw, inv, policy.Env{})
		if err != nil {
			return err
		}
		other := map[string]bool{} // held, and still with another key or transport than before
		for _, c := range bundle.ConnectionChanges(prevPol, next, now) {
			other[c.Device] = true
		}
		for _, name := range slices.Sorted(maps.Keys(held)) {
			is, _ := next.Admitted(name)
			if is.Refused == "" && !other[name] {
				continue
			}
			again = true
			if !oldAddresses[name] {
				oldAddresses[name] = true // its key comes from its address
				continue
			}
			why := "its old values no longer give the key it had"
			if is.Refused != "" {
				why = "with its old values it " + is.Refused
			}
			release(name, why)
		}
		v.next, v.inv = next, inv
	}
	v.loosened = nil
	for _, c := range changes {
		if _, ok := held[c.Device]; ok {
			v.held = append(v.held, c)
		} else {
			v.loosened = append(v.loosened, c)
		}
	}
	return nil
}

func countOf(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

// heldLine is the line about held, as the log, `port49 inventory sync` and a dry run say it. noCount is a service that
// doesn't know yet what changed in the last hour, because changesName was missing.
func heldLine(held []HeldChange, limit int, noCount bool) string {
	if len(held) == 0 {
		return ""
	}
	why := fmt.Sprintf("port49 lets at most %d devices change so in an hour (safety.max_connection_changes)", limit)
	switch {
	case limit == 0:
		why = "port49 holds back every such change (safety.max_connection_changes: 0)"
	case noCount:
		why = "port49 holds back every such change in the first hour without " + changesName
	case len(held) <= limit: // left of a longer list, or of that hour
		why = "port49 holds back such a change until someone allows or undoes it"
	}
	n := countOf(len(held)) + " keep their old shared key and transport, and their logins go on. The source of truth now gives them others"
	if len(held) == 1 {
		n = "1 device keeps its old shared key and transport, and its logins go on. The source of truth now gives it others"
	}
	return fmt.Sprintf("%s, and %s: %s. Not planned? Undo the edit in your source of truth. Planned? Run `port49 inventory sync "+
		"--dry-run` to see every device, then `port49 inventory sync --allow-changes %s`, then change the devices. Until then the "+
		"same people may log in to them, a device you already changed can't log in, and the policy must keep the key groups for "+
		"the old values", n, why, bundle.ChangesText(held), bundle.ChangeID(held))
}

// sayHeld says the held list when it changes, what an operator allowed, and each device released.
func (s *Syncer) sayHeld(res Result, allow *allowance) {
	if allow != nil && len(res.Allowed) > 0 {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s allowed change %s: %s. Their logins fail until the devices match\n",
			res.Sequence, allow.caller, allow.id, bundle.ChangesText(res.Allowed))
	}
	for _, l := range res.Released {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, l)
	}
	if res.KeysReplaced != "" {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, res.KeysReplaced)
	}
	if res.HeldID != s.heldSaid && res.HeldID != "" {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, res.HeldSummary)
	}
	s.heldSaid = res.HeldID
}

// Allow runs one sync of every source that lets through the changes of the list shown as id that are still the same, or
// of those only the ones of devices. Everything else stays held.
func (s *Syncer) Allow(ctx context.Context, caller, id string, devices []string) (Result, error) {
	allow, err := s.allowance(caller, id, devices)
	if err != nil {
		return Result{}, err
	}
	res, quiet := s.syncLocked(ctx, "api", nil, allow)
	if !quiet {
		s.mirror(ctx)
	}
	return res, nil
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
	allow := &allowance{caller: caller, id: id, changes: map[HeldChange]bool{}}
	found := map[string]bool{}
	for _, c := range shown[i].Changes {
		if len(devices) == 0 || slices.Contains(devices, c.Device) {
			allow.changes[c], found[c.Device] = true, true
		}
	}
	for _, d := range devices {
		if !found[d] {
			return nil, ErrNotOnList
		}
	}
	return allow, nil
}

// Preview is what a sync of every source would do now. It reads the sources through copies of what they remember, and
// leaves nothing behind but the list it shows, so that its ID can be allowed. It waits for a sync that runs.
func (s *Syncer) Preview(ctx context.Context) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadChanges(s.Now())
	dry := &Syncer{Bounds: s.Bounds, Default: s.Default, MaxConnectionChanges: s.MaxConnectionChanges, PolicyFile: s.PolicyFile,
		Key: s.Key, VerifyKeys: s.VerifyKeys, Timeout: s.Timeout, State: s.State, Metrics: NewMetrics(prometheus.NewRegistry()),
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
	for name, o := range s.out {
		dry.out[name] = &fetchOut{done: o.done, abandoned: o.abandoned}
	}
	for _, src := range s.Sources {
		if c, ok := src.(*sot.Source); ok {
			src = c.Copy(io.Discard)
		}
		dry.Sources = append(dry.Sources, src)
	}
	bounded, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	dry.mu.Lock()
	res := dry.sync(bounded, ctx, "api", nil, nil)
	dry.mu.Unlock()
	res.DryRun = true
	if len(res.Held) > 0 {
		if err := s.saveChanges(s.changes.at(s.Now()).showing(res.HeldID, res.Held, s.Now())); err != nil {
			res.Outcome, res.Reason = OutcomeFailed, "state_dir "+s.State.Dir+": "+oneLine(err)
		}
	}
	return res
}
