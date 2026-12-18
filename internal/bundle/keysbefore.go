package bundle

import (
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/policy"
)

// KeyRefs is the secret_refs that a key set admits, names only, each until its time. A zero time is no end.
type KeyRefs map[string]time.Time

func (k KeyRefs) has(ref string, now time.Time) bool {
	until, ok := k[ref]
	return ok && (until.IsZero() || now.Before(until))
}

// covers is whether a device that logs in under old logs in under k too.
func (k KeyRefs) covers(old KeyRefs, now time.Time) bool {
	for ref := range old {
		if old.has(ref, now) && !k.has(ref, now) {
			return false
		}
	}
	return true
}

func keyRefsOf(s keyset.Set) KeyRefs {
	refs := KeyRefs{}
	for _, v := range s.Accept {
		refs[v.SecretRef] = v.RetireAt
	}
	refs[s.Current.SecretRef] = time.Time{}
	return refs
}

// KeyRefsOf is the secret_refs of each of p's key sets.
func KeyRefsOf(p *policy.Policy) map[string]KeyRefs {
	out := map[string]KeyRefs{}
	for name, s := range p.KeySets() {
		out[name] = keyRefsOf(s)
	}
	return out
}

// wayBackFor is how long a device's earlier key may come back without anyone's leave (spec §10, decision 65).
const wayBackFor = 24 * time.Hour

// wayBackOpen is whether a way back that ends at until is open. One that ends later than it can comes from a clock that was ahead.
func wayBackOpen(until, now time.Time) bool {
	return now.Before(until) && !until.After(now.Add(wayBackFor))
}

// KeyBefore is the connection that a device had before a change that port49d took.
type KeyBefore struct {
	Connection string    `json:"connection"` // as in ConnectionChange
	Refs       KeyRefs   `json:"secret_refs,omitempty"`
	Until      time.Time `json:"until"`
}

// KeysBefore is, by device, the connections that may come back, the oldest first.
type KeysBefore map[string][]KeyBefore

// wayBack is the place in b of the connection c gives back, under a policy whose key sets are is; -1 for none.
func (b KeysBefore) wayBack(c ConnectionChange, is map[string]KeyRefs, now time.Time) int {
	return slices.IndexFunc(b[c.Device], func(k KeyBefore) bool {
		if !wayBackOpen(k.Until, now) || (k.Connection == onTLS) != (c.To == onTLS) {
			return false
		}
		if len(k.Refs) == 0 { // TLS, or a copy that an older port49d saved without them
			return k.Connection == c.To
		}
		return is[strings.TrimPrefix(c.To, "key ")].covers(k.Refs, now)
	})
}

// WaysBack splits changes, which the policy new makes or is loaded with, into those that give a device an earlier connection back
// and the rest.
func (b KeysBefore) WaysBack(changes []ConnectionChange, new *policy.Policy, now time.Time) (back, rest []ConnectionChange) {
	if len(b) == 0 {
		return nil, changes
	}
	is := KeyRefsOf(new)
	for _, c := range changes {
		if b.wayBack(c, is, now) >= 0 {
			back = append(back, c)
		} else {
			rest = append(rest, c)
		}
	}
	return back, rest
}

// After is b once changes are in force: was is the key sets before them, new the policy with them. A device that got an earlier
// connection back loses that one and the later ones, so giving it the other key again needs leave again.
func (b KeysBefore) After(changes []ConnectionChange, was map[string]KeyRefs, new *policy.Policy, now time.Time) KeysBefore {
	out, is := KeysBefore{}, KeyRefsOf(new)
	for device, ks := range b {
		if ks = slices.DeleteFunc(slices.Clone(ks), func(k KeyBefore) bool { return !wayBackOpen(k.Until, now) }); len(ks) > 0 {
			out[device] = ks
		}
	}
	for _, c := range changes {
		if i := out.wayBack(c, is, now); i >= 0 {
			if out[c.Device] = out[c.Device][:i]; i == 0 {
				delete(out, c.Device)
			}
			continue
		}
		out[c.Device] = append(out[c.Device], KeyBefore{Connection: c.From, Refs: was[strings.TrimPrefix(c.From, "key ")],
			Until: now.Add(wayBackFor)})
	}
	return out
}

// UnconfirmedChanges is the changes of keys and transports that port49d took without leave, at a start or as an undo, and nobody
// has allowed yet. Acks is the policy's entries then: only a later one lets them through.
type UnconfirmedChanges struct {
	Changes []ConnectionChange      `json:"changes"`
	Acks    []policy.Acknowledgment `json:"key_acknowledgments,omitempty"`
	Until   time.Time               `json:"until,omitzero"` // zero has no end
}

// Over is whether the time of s is over. An end that is further away than it can be comes from a clock that was ahead.
func (s UnconfirmedChanges) Over(now time.Time) bool {
	return !s.Until.IsZero() && !wayBackOpen(s.Until, now)
}

// Left is the changes of s that are still in force under pol and that no later entry lets through.
func (s UnconfirmedChanges) Left(pol *policy.Policy) []ConnectionChange {
	var left []ConnectionChange
	for _, c := range s.Changes {
		if hasConnection(pol, c.Device, c.To) {
			left = append(left, c)
		}
	}
	return Uncovered(KeyMoves(left, pol, s.Acks))
}

// ChangesSince is the changes between a kept baseline and new, split by what made them. last is the policy of the baseline over
// new's inventory: where it gives a device the same key as new, the policy changed nothing. Without it, nil, a change is the
// policy's for a device whose record in the inventory is the same.
func ChangesSince(old Baseline, last, new *policy.Policy, now time.Time) (byPolicy, byInventory []ConnectionChange) {
	policys := map[string]bool{}
	if last != nil {
		for _, c := range ConnectionChanges(last, new, now) {
			policys[c.Device] = true
		}
	}
	was := map[string]BaselineDevice{}
	for _, d := range old.Devices {
		was[d.Name] = d
	}
	is := KeyRefsOf(new)
	for _, d := range new.Devices() {
		o, ok := was[d.Name]
		n, _ := new.Admitted(d.Name)
		if !ok || o.Refused != "" || n.Refused != "" {
			continue
		}
		from, to := onTLS, connectionOf(n)
		if o.Transport != onTLS {
			from = "key " + o.KeyRef
		}
		if sameConnection(old.KeySets, is, from, to, now) {
			continue
		}
		c := ConnectionChange{Device: d.Name, From: from, To: to}
		made := policys[d.Name] || last != nil && refuses(last, d.Name)
		if last == nil {
			made = d.KeyRef == "" && o.sameRecord(d)
		}
		if from != onTLS && to != onTLS && made {
			byPolicy = append(byPolicy, c)
		} else {
			byInventory = append(byInventory, c)
		}
	}
	byDevice(byPolicy)
	byDevice(byInventory)
	return byPolicy, byInventory
}
