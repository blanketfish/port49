package inventory

import (
	"cmp"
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
	"github.com/blanketfish/port49/internal/keyset"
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

// HeldChange is one device's change of key or transport: each side is "tls", or "key" and the key_ref's name.
type HeldChange struct {
	Device string `json:"device"`
	From   string `json:"from"`
	To     string `json:"to"`
}

const onTLSNow = "tls"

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

// loadChanges reads the file once. Missing or unreadable beside a published bundle, the hour counts as used up: a restart
// without it must not let more devices through. Called under mu.
func (s *Syncer) loadChanges(now time.Time) {
	if s.changes != nil {
		return
	}
	var st changeState
	raw, err := fence.ReadNoLink(filepath.Join(s.State.Dir, changesName), maxChanges, "record of changes")
	if err == nil {
		err = json.Unmarshal(raw, &st)
	}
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

// connectionOf is how port49d speaks to r's device.
func connectionOf(r admission.Resolved) string {
	if r.Device.EffectiveTransport() == admission.TransportTLS {
		return onTLSNow
	}
	return "key " + r.KeyRef
}

// sameConnection is whether a device that logs in with the connection a logs in with b too: the same one, or a key set that
// admits every key a admits, by the same reference. The service has no secret to compare.
func sameConnection(sets map[string]keyset.Set, a, b string, now time.Time) bool {
	if a == b {
		return true
	}
	from, ok := sets[strings.TrimPrefix(a, "key ")]
	to, ok2 := sets[strings.TrimPrefix(b, "key ")]
	if a == onTLSNow || b == onTLSNow || !ok || !ok2 {
		return false
	}
	has := admits(to, now)
	for ref := range admits(from, now) {
		if !has[ref] {
			return false
		}
	}
	return true
}

func admits(s keyset.Set, now time.Time) map[string]bool {
	refs := map[string]bool{s.Current.SecretRef: true}
	for _, v := range s.Accept {
		if v.RetireAt.IsZero() || now.Before(v.RetireAt) {
			refs[v.SecretRef] = true
		}
	}
	return refs
}

// connectionChanges is each device both policies admit whose key or transport is another in next, by name.
func connectionChanges(prev, next *policy.Policy, now time.Time) []HeldChange {
	sets := next.KeySets()
	var out []HeldChange
	for _, d := range next.Devices() {
		was, ok := prev.Admitted(d.Name)
		is, _ := next.Admitted(d.Name)
		if !ok || was.Refused != "" || is.Refused != "" {
			continue
		}
		if a, b := connectionOf(was), connectionOf(is); !sameConnection(sets, a, b, now) {
			out = append(out, HeldChange{Device: d.Name, From: a, To: b})
		}
	}
	slices.SortFunc(out, func(a, b HeldChange) int { return cmp.Compare(a.Device, b.Device) })
	return out
}

// changeID names a list of changes, which is sorted.
func changeID(changes []HeldChange) string {
	raw, _ := json.Marshal(changes)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:4])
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
	state                   changeState
}

// hold is spec §10's rule over next, the sources' inventory under the policy, against prev, the bundle in force. inv is
// not written to. Called under mu.
func (s *Syncer) hold(policyRaw []byte, prev *Published, prevPol, next *policy.Policy, inv admission.Inventory,
	allow *allowance, now time.Time) (verdict, error) {
	v := verdict{next: next, inv: inv, state: s.changes.at(now)}
	if prev == nil {
		return v, nil
	}
	was := map[string]bool{}
	for _, name := range v.state.Held {
		was[name] = true
	}
	var rest []HeldChange
	stays := false // something held before is held still
	for _, c := range connectionChanges(prevPol, next, now) {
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
	if len(rest) > 0 && (stays || now.Before(v.state.FullUntil) || len(counted) > s.MaxConnectionChanges) {
		if err := v.holdBack(policyRaw, prev, prevPol, rest, now); err != nil {
			return verdict{}, err
		}
	}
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
	if len(v.held) > 0 {
		id := changeID(v.held)
		if !slices.ContainsFunc(v.state.Shown, func(l shownList) bool { return l.ID == id }) {
			v.state = v.state.showing(id, v.held, now)
		}
		v.state.HeldID = id
	}
	return v, nil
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
	sets := v.next.KeySets()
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
		for _, name := range slices.Sorted(maps.Keys(held)) {
			is, _ := next.Admitted(name)
			if is.Refused == "" && sameConnection(sets, held[name].From, connectionOf(is), now) {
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

// ChangesText is changes by kind, the moves off TLS first, since they weaken security.
func ChangesText(changes []HeldChange) string {
	names := map[string][]string{}
	for _, c := range changes {
		kind := "key " + strings.TrimPrefix(c.From, "key ") + " → " + strings.TrimPrefix(c.To, "key ")
		switch {
		case c.From == onTLSNow:
			kind = "from TLS to the shared key, which is less secure"
		case c.To == onTLSNow:
			kind = "from the shared key to TLS"
		}
		names[kind] = append(names[kind], c.Device)
	}
	rank := func(kind string) int {
		return slices.IndexFunc([]string{"from TLS", "key ", "from the shared"}, func(p string) bool { return strings.HasPrefix(kind, p) })
	}
	kinds := slices.SortedFunc(maps.Keys(names), func(a, b string) int { return cmp.Or(rank(a)-rank(b), cmp.Compare(a, b)) })
	for i, kind := range kinds {
		kinds[i] = fmt.Sprintf("%s: %s (%s)", kind, countOf(len(names[kind])), firstOf(names[kind]))
	}
	return strings.Join(kinds, "; ")
}

func countOf(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

// heldLine is the line about held, as the log, `port49 inventory sync` and a dry run say it.
func heldLine(held []HeldChange, limit int) string {
	if len(held) == 0 {
		return ""
	}
	id, they := changeID(held), "they keep their shared key, their transport, their old attributes and who may log in to them, and their logins go on"
	if len(held) == 1 {
		they = "it keeps its shared key, its transport, its old attributes and who may log in to it, and its logins go on"
	}
	return fmt.Sprintf("%s would get another shared key or move between TCP and TLS. port49 holds this back: %s. %s. If nobody "+
		"planned this, undo the edit in your source of truth. If it is planned, look at it with `port49 inventory sync --dry-run`, "+
		"let it through with `port49 inventory sync --allow-changes %s`, and then change the devices. Until then keep the key groups "+
		"for the old values. A device whose own key, transport or address was already changed can't log in until then. At most %d may "+
		"change in an hour (safety.max_connection_changes), and what is held stays held", countOf(len(held)), they, ChangesText(held),
		id, limit)
}

// sayHeld says the held list when it changes, what an operator allowed, and each device released.
func (s *Syncer) sayHeld(res Result, allow *allowance) {
	if allow != nil && len(res.Allowed) > 0 {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s allowed change %s: %s. Their logins fail until the devices match\n",
			res.Sequence, allow.caller, allow.id, ChangesText(res.Allowed))
	}
	for _, l := range res.Released {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, l)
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
		leftOutSaid: maps.Clone(s.leftOutSaid), failing: maps.Clone(s.failing), out: map[string]*fetchOut{}}
	dry.current.Store(s.current.Load())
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
	res := dry.sync(bounded, ctx, nil, nil)
	dry.mu.Unlock()
	res.DryRun = true
	if len(res.Held) > 0 {
		if err := s.saveChanges(s.changes.at(s.Now()).showing(res.HeldID, res.Held, s.Now())); err != nil {
			res.Outcome, res.Reason = OutcomeFailed, "state_dir "+s.State.Dir+": "+oneLine(err)
		}
	}
	return res
}
