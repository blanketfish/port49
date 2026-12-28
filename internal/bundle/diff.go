package bundle

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

// What a swap can change about a device (spec §10), as `port49 inventory
// diff` prints them and inventory_change records name the security ones.
const (
	DeviceAdded       = "device_added"
	DeviceRemoved     = "device_removed"
	PlatformChanged   = "platform_changed"
	AttributesChanged = "attributes_changed"
	AddressAdded      = "address_added"
	AddressRemoved    = "address_removed"
	AddressMoved      = "address_moved"
	AddressReused     = "address_reused"
	KeyRefChanged     = "key_ref_changed"
	TransportChanged  = "transport_changed"
	AdmissionChanged  = "admission_changed"
	ScopeJoined       = "scope_joined"
	ScopeLeft         = "scope_left"
)

// Change is one thing a swap changed. From and To are the before and after
// where the kind has them.
type Change struct {
	Kind     string `json:"kind,omitempty"`
	Device   string `json:"device,omitempty"`
	Platform string `json:"platform,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Address  string `json:"address,omitempty"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
	// Security marks what the log must carry as an inventory_change record:
	// an address added to a device already in inventory — the mint response
	// hands it to an SSH client, so a rogue one is a credential-capture path —
	// a device joining or leaving a scope with security_log: true (spec §5.5,
	// §10) or one that delivers a deny, a device already in inventory joining
	// a scope that gives access, a platform change, a device's key_ref
	// changing, a device becoming admitted, an address moving from one
	// device to another in the one swap (decision 61), and a new device at an
	// address that another one had a short time ago (decision 67).
	Security bool `json:"security"`
	// GivesAccess is why a scope without security_log has Security: a grant uses it, or its attached roles add access.
	GivesAccess bool `json:"gives_access,omitempty"`
	// NotCounted is a security change that is a record and not in port49_inventory_changes_total: the scopes of a new
	// device and of a removed one. Both are normal work, and nobody can log in to a device that is gone.
	NotCounted bool `json:"-"`
}

// Line is c on one line, `!` first where the log would carry it as a
// security event. addresses is the device's in the new inventory, for an
// added device: each is a new place a mint sends an operator. Empty, where
// the caller has none to give, the line leaves them out.
func (c Change) Line(addresses string) string {
	mark := " "
	if c.Security {
		mark = "!"
	}
	switch c.Kind {
	case DeviceAdded:
		if addresses == "" {
			return fmt.Sprintf("%s device added %s (%s): %s", mark, c.Device, c.Platform, c.To)
		}
		return fmt.Sprintf("%s device added %s (%s) at %s: %s", mark, c.Device, c.Platform, addresses, c.To)
	case DeviceRemoved:
		return fmt.Sprintf("%s device removed %s (%s)", mark, c.Device, c.Platform)
	case AddressAdded:
		return fmt.Sprintf("%s address added %s: %s", mark, c.Device, c.Address)
	case AddressRemoved:
		return fmt.Sprintf("%s address removed %s: %s", mark, c.Device, c.Address)
	case AddressMoved:
		return fmt.Sprintf("%s address moved %s: %s → %s", mark, c.Address, c.From, c.To)
	case AddressReused:
		return fmt.Sprintf("%s address %s of %s now belongs to the new device %s", mark, c.Address, c.From, c.To)
	case ScopeJoined, ScopeLeft:
		verb, tag := "joined", ""
		if c.Kind == ScopeLeft {
			verb = "left"
		}
		switch {
		case c.GivesAccess:
			tag = " (gives access)"
		case c.Security:
			tag = " (security_log)"
		}
		return fmt.Sprintf("%s scope %s%s: %s %s", mark, c.Scope, tag, c.Device, verb)
	}
	return fmt.Sprintf("%s %s %s: %s → %s", mark, c.Kind, c.Device, c.From, c.To)
}

// Report is what one swap changed.
type Report struct {
	From, To                string
	Added, Removed, Changed int
	Changes                 []Change
	// NoAccess is the devices, sorted, that nobody can log in to any more: kept, and no scope that a grant uses selects
	// them now though one selected their record before, both read under the new policy. A device removed, newly
	// refused or left with no address is counted under that reason, not here.
	NoAccess []string
}

// Diff compares two bundles. A scope is compared only where both declare it:
// a scope a policy edit added or removed is the policy diff's (spec §12).
func Diff(old, new *policy.Policy, now time.Time) Report {
	return DiffFrom(BaselineOf(old, now), new, now)
}

// DiffBaselines is Diff over two baselines: it reads nothing of a policy, so
// a swap and a start (#86) share it, and a caller that keeps new's baseline
// builds it once.
func DiffBaselines(old, new Baseline, now time.Time) Report {
	rep := Report{From: old.Bundle, To: new.Bundle}
	before, after := baselineByName(old.Devices), baselineByName(new.Devices)
	names := unionNames(before, after)
	changed := map[string]bool{}
	add := func(c Change) {
		rep.Changes = append(rep.Changes, c)
		if _, was := before[c.Device]; was {
			if _, is := after[c.Device]; is {
				changed[c.Device] = true
			}
		}
	}
	// back is the devices that were removed a short time ago and are here again, as they were then.
	back := map[string]*BaselineDevice{}
	for i := range old.Removed {
		d := &old.Removed[i]
		if before[d.Name] == nil && after[d.Name] != nil && back[d.Name] == nil && now.Before(d.At.Add(removedFor)) {
			back[d.Name] = &d.BaselineDevice
		}
	}
	for _, name := range names {
		o, inOld := before[name]
		n, inNew := after[name]
		switch {
		case !inOld:
			rep.Added++
			// An added device that is admitted starts being answered, and its
			// addresses are new capture targets: a security change, as a
			// device already in inventory becoming admitted is (N5).
			state := admissionState(new, n, now)
			add(Change{Kind: DeviceAdded, Device: name, Platform: n.Platform, To: state, Security: state == "admitted"})
			if o := back[name]; o != nil {
				deviceChanges(add, old, new, o, n, now)
			}
		case !inNew:
			rep.Removed++
			add(Change{Kind: DeviceRemoved, Device: name, Platform: o.Platform})
		default:
			deviceChanges(add, old, new, o, n, now)
		}
	}
	// An address that left one device and landed on another in this swap: the
	// new name's grants are now used from hardware that held another's. Each
	// address has one holder (Parse refuses a shared one), so the old holder
	// is unique. The address_added and address_removed of the two devices are
	// still written: each is true of its device.
	holder := map[netip.Addr]string{}
	for _, d := range old.Devices {
		for _, a := range d.Addresses {
			holder[a] = d.Name
		}
	}
	freed := map[netip.Addr]string{}
	for _, f := range old.Freed {
		if now.Before(f.At.Add(removedFor)) {
			freed[f.Address] = f.Device
		}
	}
	for _, name := range names {
		n, inNew := after[name]
		if !inNew {
			continue
		}
		for _, a := range slices.SortedFunc(slices.Values(n.Addresses), func(x, y netip.Addr) int { return x.Compare(y) }) {
			if from, held := holder[a]; held && from != name {
				add(Change{Kind: AddressMoved, Device: name, Platform: n.Platform, Address: a.String(), From: from,
					To: name, Security: true})
			} else if from, was := freed[a]; !held && was && from != name && before[name] == nil && back[name] == nil {
				// The same in two steps. On a device already known, or one that comes back, the address_added says it.
				add(Change{Kind: AddressReused, Device: name, Platform: n.Platform, Address: a.String(), From: from,
					To: name, Security: true})
			}
		}
	}
	edited := scopeChanges(new, before, after, back)
	scope := func(c Change) {
		key := scopeKey{c.Kind, c.Scope, c.Device}
		if e, ok := edited[key]; ok {
			c.Security, c.GivesAccess = true, e.GivesAccess && !c.Security
			delete(edited, key)
		} else if before[c.Device] == nil || after[c.Device] == nil {
			c.NotCounted = c.Security
		}
		add(c)
	}
	oldScopes := map[string]BaselineScope{}
	for _, s := range old.Scopes {
		oldScopes[s.Name] = s
	}
	for _, s := range new.Scopes {
		os, ok := oldScopes[s.Name]
		if !ok {
			continue
		}
		security := s.SecurityLog || os.SecurityLog
		// Both lists and names are sorted: one walk down each, no map.
		selectedBefore, selectedAfter := cursor{list: os.Selects}, cursor{list: s.Selects}
		for _, name := range names {
			var was, is bool
			platform := ""
			if d, ok := before[name]; ok {
				was, platform = selectedBefore.has(name), d.Platform
			}
			if d, ok := after[name]; ok {
				is, platform = selectedAfter.has(name), d.Platform
			}
			switch {
			case is && !was:
				scope(Change{Kind: ScopeJoined, Device: name, Platform: platform, Scope: s.Name, Security: security})
			case was && !is:
				scope(Change{Kind: ScopeLeft, Device: name, Platform: platform, Scope: s.Name, Security: security})
			}
		}
	}
	// What is left, a policy edit in the same step hides from the two lists, or the old policy has no such scope.
	for _, key := range slices.SortedFunc(maps.Keys(edited), func(x, y scopeKey) int {
		return cmp.Or(strings.Compare(x.scope, y.scope), strings.Compare(x.device, y.device), strings.Compare(x.kind, y.kind))
	}) {
		add(edited[key])
	}
	rep.Changed = len(changed)
	rep.NoAccess = baselineNoAccess(old, new, before, after)
	return rep
}

// baselineNoAccess is lostGrants over the devices in both baselines whose platform or attributes changed, without those
// that are newly refused or left with no address, which the removal bound counts under those reasons.
func baselineNoAccess(old, new Baseline, before, after map[string]*BaselineDevice) []string {
	if len(new.scopes) == 0 || len(new.grants) == 0 {
		return nil
	}
	record := func(d *BaselineDevice) admission.Device {
		return admission.Device{Name: d.Name, Platform: d.Platform, Attributes: d.Attributes}
	}
	was, is := map[string]admission.Device{}, map[string]admission.Device{}
	for name, n := range after {
		o := before[name]
		if o == nil || o.Platform == n.Platform && maps.Equal(o.Attributes, n.Attributes) {
			continue
		}
		// Out of service in old already: nobody could log in to it, so there is no access to lose. Newly refused or left
		// with no address in new: counted under those reasons.
		if o.Refused != "" && old.Assessed || len(o.Addresses) == 0 {
			continue
		}
		if n.Refused != "" && new.Assessed || len(n.Addresses) == 0 {
			continue
		}
		was[name], is[name] = record(o), record(n)
	}
	return lostGrants(new.scopes, new.grants, was, is)
}

// scopeKey is one device's joining or leaving of one scope.
type scopeKey struct{ kind, scope, device string }

// scopeChanges is the scope changes that edits of devices already known made, with both records read under new's policy: a
// policy edit alone makes none. The devices are those in both baselines, and back, the ones that are here again. A join counts
// where the scope gives access. For a device of back, a scope with security_log counts too, joined or left, as its old
// membership is in neither baseline.
func scopeChanges(new Baseline, before, after, back map[string]*BaselineDevice) map[scopeKey]Change {
	out := map[scopeKey]Change{}
	if len(new.scopes) == 0 {
		return out
	}
	record := func(d *BaselineDevice) admission.Device {
		return admission.Device{Name: d.Name, Platform: d.Platform, Attributes: d.Attributes}
	}
	for name, n := range after {
		o, known := before[name], true
		if o == nil {
			o, known = back[name], false
		}
		if o == nil || o.Platform == n.Platform && maps.Equal(o.Attributes, n.Attributes) {
			continue
		}
		was, is := record(o), record(n)
		for _, s := range new.scopes {
			logged := s.SecurityLog && !known
			if !logged && !new.access[s.Name] {
				continue
			}
			c := Change{Kind: ScopeJoined, Device: name, Platform: n.Platform, Scope: s.Name, Security: true,
				GivesAccess: !s.SecurityLog}
			switch before, after := s.Selects(was), s.Selects(is); {
			case !before && after:
			case before && !after && logged:
				c.Kind = ScopeLeft
			default:
				continue
			}
			out[scopeKey{c.Kind, c.Scope, c.Device}] = c
		}
	}
	return out
}

// deviceChanges adds what changed on a device between its records o, of old, and n, of new. Its scopes are not among them.
func deviceChanges(add func(Change), old, new Baseline, o, n *BaselineDevice, now time.Time) {
	if o.Platform != n.Platform {
		// A platform decides which adapter, rules and platform-keyed
		// scopes apply, so moving a device between them can lift a deny.
		add(Change{Kind: PlatformChanged, Device: n.Name, Platform: n.Platform, From: o.Platform, To: n.Platform,
			Security: true})
	}
	if !maps.Equal(o.Attributes, n.Attributes) {
		add(Change{Kind: AttributesChanged, Device: n.Name, Platform: n.Platform, From: attrs(o.Attributes),
			To: attrs(n.Attributes)})
	}
	for _, a := range minus(n.Addresses, o.Addresses) {
		add(Change{Kind: AddressAdded, Device: n.Name, Platform: n.Platform, Address: a.String(), Security: true})
	}
	for _, a := range minus(o.Addresses, n.Addresses) {
		add(Change{Kind: AddressRemoved, Device: n.Name, Platform: n.Platform, Address: a.String()})
	}
	// A key_ref change moves the device onto another key — a pin in
	// the inventory can pick a weaker or a shared one — and a device
	// becoming admitted starts being answered: both are security
	// changes (plan 6a, I5). A refused entry carries no key_ref, so
	// the keys are compared only where both sides admit the device;
	// a flip is the admission_changed below.
	// A transport change swaps the device's credential, a shared key
	// for a certificate or back (decision 50 ruling 4): a security
	// change, and the key_ref change it implies is not said twice.
	if ot, nt := o.Transport, n.Transport; ot != nt {
		add(Change{Kind: TransportChanged, Device: n.Name, Platform: n.Platform, From: ot, To: nt, Security: true})
	} else if o.Refused == "" && n.Refused == "" && o.KeyRef != n.KeyRef {
		add(Change{Kind: KeyRefChanged, Device: n.Name, Platform: n.Platform, From: o.KeyRef, To: n.KeyRef,
			Security: true})
	}
	if so, sn := admissionState(old, o, now), admissionState(new, n, now); so != sn {
		add(Change{Kind: AdmissionChanged, Device: n.Name, Platform: n.Platform, From: so, To: sn,
			Security: sn == "admitted"})
	}
}

// Summary is the one line port49d writes for a swap (spec §10, "Every swap
// logs a summary").
func (r Report) Summary() string {
	return fmt.Sprintf("bundle %s → %s: +%d device(s), -%d, %d changed", r.From, r.To, r.Added, r.Removed, r.Changed)
}

// Security is the changes the log carries as inventory_change records.
func (r Report) Security() []Change {
	var out []Change
	for _, c := range r.Changes {
		if c.Security {
			out = append(out, c)
		}
	}
	return out
}

// Check is what port49d refuses a new inventory for beyond Parse's refusals
// (spec §10, bounded change): an inventory with no device, and one that
// takes more than maxRemovedPercent of the devices in old out of service —
// removed, or kept and newly refused admission, which a dropped key-group
// block or a mistyped pin does to a whole fleet (plan 6a, I4), or kept with
// no address left (Unaddressed; plan 6c, pre-flight I2), or kept with no scope
// that a grant uses selecting it any more (NoAccess at now; decision 75), each
// device under one reason. 100 turns the
// share off; nothing turns the empty check off.
func Check(old, new *policy.Policy, maxRemovedPercent int, now time.Time) error {
	return checkFrom(old, new, maxRemovedPercent, "fix the file", nil, now, true)
}

// CheckFrom is Check with fix, what the bound's refusal tells the operator to
// fix: "fix the file" for inventory_file, "fix the source of truth" for the
// inventory service's document (spec §10). The hint that key_groups was
// deleted from the inventory file is given only when the inventory in force
// carries key groups: a document from the service never does, and the hint
// would send an operator looking for a file there is none of.
//
// approved is the devices a person approved the removal of, device to how (Document.ApprovedSince): one that leaves service
// the way its entry says does not count toward the limit, and nothing else is excused. Pass nil for none. A refusal says how
// many were not counted.
//
// CheckFrom judges by the plain percentage. Check, a reload of a file an operator edited, also lets one device go
// (OverLimit); a reload of the inventory service's document, which a sync that runs unattended feeds, does not, so a
// source that drops one device per sync cannot empty a fleet step by step.
func CheckFrom(old, new *policy.Policy, maxRemovedPercent int, fix string, approved map[string]string, now time.Time) error {
	return checkFrom(old, new, maxRemovedPercent, fix, approved, now, false)
}

// OverLimit reports whether gone of was devices is more than percent allows: gone*100 > was*percent, the one rule
// every bound applies. With oneFree, a single device, while another stays, is never over, so a fleet too small to
// have a whole device in its percentage (under ten devices at the default 10) can still remove one; two or more are
// judged by the percentage, and an explicit 0 refuses every removal, one included.
func OverLimit(gone, was, percent int, oneFree bool) bool {
	if oneFree && percent > 0 && gone == 1 && was >= 2 {
		return false
	}
	return gone*100 > was*percent
}

func checkFrom(old, new *policy.Policy, maxRemovedPercent int, fix string, approved map[string]string, now time.Time,
	oneFree bool) error {
	if len(new.Devices()) == 0 {
		return errors.New("the new inventory names no device; an empty inventory admits nothing, so it is never " +
			"loaded; " + StopLast)
	}
	hint := len(old.Inventory().KeyGroups) > 0
	if err := admitsNone("inventory", new, hint); err != nil {
		return err
	}
	was := len(old.Devices())
	if was == 0 || maxRemovedPercent >= 100 {
		return nil
	}
	l := lossesOf(old, new, now)
	// What was approved stays in was: a list that takes out 80 of 100 with approval and 10 more without is judged at 10 of 100,
	// never above what the limit allows without any approval. Counting the rest against the unapproved devices alone would
	// refuse good lists after a missed one (2 of 20 unapproved, then 10 approved: 2 of 10).
	removed, refused, bare, lost := l.removed, l.refused, l.bare, l.lost
	excused := len(removed) + len(refused) + len(bare) + len(lost)
	removed = notApproved(removed, approved, Removed)
	refused = slices.DeleteFunc(slices.Clone(refused), func(r admission.Resolved) bool { return approved[r.Device.Name] == Refused })
	bare = notApproved(bare, approved, NoAddress)
	lost = notApproved(lost, approved, NoLogin)
	excused -= len(removed) + len(refused) + len(bare) + len(lost)
	if gone := len(removed) + len(refused) + len(bare) + len(lost); OverLimit(gone, was, maxRemovedPercent, oneFree) {
		msg := fmt.Sprintf("the new inventory removes %d of %d devices and refuses %d more", len(removed), was, len(refused))
		if len(bare) > 0 {
			msg += fmt.Sprintf(" and leaves %d more with no address", len(bare))
		}
		if len(lost) > 0 {
			msg += fmt.Sprintf(", and nobody could log in to %d more", len(lost))
		}
		msg += fmt.Sprintf(" (%d%%), more than inventory.max_removed_percent (%d%%)", share(gone, was), maxRemovedPercent)
		if excused > 0 {
			msg += fmt.Sprintf(" (%d more were approved and are not counted)", excused)
		}
		if len(removed) > 0 { // whoever has to decide reads these names
			msg += "; removed"
			if excused > 0 {
				msg += " and not approved"
			}
			msg += ": " + nameList(removed)
		}
		if len(bare) > 0 {
			msg += "; left with no address: " + nameList(bare)
		}
		if len(refused) > 0 {
			msg += "; newly refused: " + names(refused)
			if hint {
				msg += " (if key_groups was deleted from the inventory file, add it to the policy file first)"
			}
		}
		if len(lost) > 0 {
			msg += "; nobody could log in to: " + nameList(lost) + ", because no scope with a grant selects them now"
		}
		if fix == "fix the source of truth" {
			// The service lets through at most the limit in an hour, so more than that means this port49d missed lists.
			return errors.New(msg + "; " + fix + ", or, if the change is meant, " + RaiseBound + ". The service lets through at most this share " +
				"in an hour, so if nobody removed this many at once, port49d missed lists, for example while it was off or could not reach the service; " +
				"then the change is meant. Raising the limit is for this one list: put it back afterwards")
		}
		return errors.New(msg + "; " + fix + ", or, if the change is meant, " + RaiseBound)
	}
	return nil
}

// losses is what takes devices of old out of service in new, each device under one reason.
type losses struct {
	removed []string
	refused []admission.Resolved
	bare    []string
	lost    []string
}

func lossesOf(old, new *policy.Policy, now time.Time) losses {
	after := byName(new.Devices())
	var l losses
	for _, d := range old.Devices() {
		if _, ok := after[d.Name]; !ok {
			l.removed = append(l.removed, d.Name)
		}
	}
	l.refused = NewlyRefused(old, new)
	l.bare = Unaddressed(old, new)
	l.lost = withoutCounted(NoAccess(old, new, now), l.refused, l.bare)
	return l
}

// ApprovedUsed is the devices of old that new takes out of service the way approved says, sorted: what CheckFrom leaves out of
// its limit for this pair.
func ApprovedUsed(old, new *policy.Policy, approved map[string]string, now time.Time) []string {
	if len(approved) == 0 {
		return nil
	}
	l := lossesOf(old, new, now)
	var out []string
	for _, n := range l.removed {
		if approved[n] == Removed {
			out = append(out, n)
		}
	}
	for _, r := range l.refused {
		if approved[r.Device.Name] == Refused {
			out = append(out, r.Device.Name)
		}
	}
	for _, n := range l.bare {
		if approved[n] == NoAddress {
			out = append(out, n)
		}
	}
	for _, n := range l.lost {
		if approved[n] == NoLogin {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// notApproved is names without the devices approved as how.
func notApproved(names []string, approved map[string]string, how string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return approved[n] == how })
}

// withoutCounted is lost without the devices in refused and bare, which the bound counts under those reasons.
func withoutCounted(lost []string, refused []admission.Resolved, bare []string) []string {
	if len(lost) == 0 {
		return nil
	}
	counted := map[string]bool{}
	for _, r := range refused {
		counted[r.Device.Name] = true
	}
	for _, n := range bare {
		counted[n] = true
	}
	return slices.DeleteFunc(slices.Clone(lost), func(n string) bool { return counted[n] })
}

// Quarantined is a device a reload would quarantine, with the cause the new
// policy gives.
type Quarantined struct {
	Device string
	Cause  string
}

// inService reports whether p serves name at now: admitted (on a policy that
// assesses admission), and not quarantined.
func inService(p *policy.Policy, name string, now time.Time) bool {
	if r, _ := p.Admitted(name); r.Refused != "" && p.AdmissionAssessed() {
		return false
	}
	_, q := p.Quarantined(name, now)
	return !q
}

// inServiceCount is how many of its devices p serves at now.
func inServiceCount(p *policy.Policy, now time.Time) int {
	n := 0
	for _, d := range p.Devices() {
		if inService(p, d.Name, now) {
			n++
		}
	}
	return n
}

// keptInService is how many of the devices in old's inventory new holds and
// serves at now. A device only new holds is not counted: a reload that adds
// devices never offsets the ones it takes out of service (spec §10).
func keptInService(old, new *policy.Policy, now time.Time) int {
	n := 0
	for _, d := range old.Devices() {
		if _, held := new.Admitted(d.Name); held && inService(new, d.Name, now) {
			n++
		}
	}
	return n
}

// NewlyQuarantined is every device, by name, that old serves at now and new
// admits and quarantines at now, with new's cause: what a policy reload
// would take out of service by its joint check (spec §10; plan 4b's
// candidate guard, decision 34). A device new refuses is NewlyRefused's.
func NewlyQuarantined(old, new *policy.Policy, now time.Time) []Quarantined {
	_, q := takenOut(old, old, new, now)
	return q
}

// takenOut is what new's policy takes out of service at now: every device
// old serves and base serves too that new refuses or admits and
// quarantines. base is old's policy over new's inventory, what the
// inventory alone would put in force, so a device the inventory change
// takes out is not the policy's: it is Check's, and quarantines as decision
// 20 says. A nil base, a policy in force that does not parse over the new
// inventory, counts every one (fail closed).
func takenOut(old, base, new *policy.Policy, now time.Time) ([]admission.Resolved, []Quarantined) {
	var refused []admission.Resolved
	var quarantined []Quarantined
	for _, d := range new.Devices() {
		if _, inOld := old.Admitted(d.Name); !inOld || !inService(old, d.Name, now) ||
			base != nil && !inService(base, d.Name, now) {
			continue
		}
		r, _ := new.Admitted(d.Name)
		if r.Refused != "" {
			// As NewlyRefused reads it: an unassessed policy refuses what
			// no group admits and no pin assigns (I1).
			refused = append(refused, r)
			continue
		}
		if cause, q := new.Quarantined(d.Name, now); q {
			quarantined = append(quarantined, Quarantined{Device: d.Name, Cause: cause})
		}
	}
	sort.Slice(refused, func(i, j int) bool { return refused[i].Device.Name < refused[j].Device.Name })
	sort.Slice(quarantined, func(i, j int) bool { return quarantined[i].Device < quarantined[j].Device })
	return refused, quarantined
}

// OverBound is CheckAdmission's refusal for the bound, as against its
// refusal of a policy that admits no device: a start refuses that one too,
// but has no policy in force to bound against, so it would load a file this
// refuses (pre-flight I4).
type OverBound struct{ msg string }

func (e *OverBound) Error() string { return e.msg }

// Over is an OverBound that says format, for a limit that port49d counts itself.
func Over(format string, args ...any) error { return &OverBound{fmt.Sprintf(format, args...)} }

// NameList is up to five names, and how many more.
func NameList(names []string) string { return nameList(names) }

// reloadRemedy ends a guard refusal: how to apply the change on purpose,
// then undo the raise, since the same bound holds inventory syncs
// (pre-flight M14).
const reloadRemedy = "if the change is meant, " + RaiseBound + ", then lower it again, since it bounds " +
	"inventory syncs too"

// RaiseBound, KeyRefsFile, StopFleet and StopLast are the words of these refusals that
// name port49d: the process that runs a reload says them as its own
// (port49d's reload guard rewrites them for port49-broker, whose config is
// port49-broker.yaml and which serves no device). Each is rewritten by its
// exact text, so a change here is caught by the test that pins both.
const (
	RaiseBound  = "raise inventory.max_removed_percent in port49d.yaml and send SIGHUP, which re-reads it with the reload"
	KeyRefsFile = "the key sets the policy file's keys: block defines"
	StopFleet   = "to take the whole fleet off deliberately, stop port49d"
	StopLast    = "to take the last device off port49, stop port49d; the device then uses its local account"
)

// share is n of was as a percentage rounded up, so a share over the bound
// never prints as the bound.
func share(n, was int) int { return (n*100 + was - 1) / was }

// CheckAdmission is a policy reload's bound (plan 6a, N1; plan 4b's
// candidate guard, decision 34), for a reload of the policy alone:
// CheckAdmissionOver with the policy in force as its own base.
func CheckAdmission(old, new *policy.Policy, maxRemovedPercent int, now time.Time) error {
	return CheckAdmissionOver(old, old, new, maxRemovedPercent, now)
}

// CheckAdmissionOver is the policy's bound on a reload of new against old,
// where base is old's policy over new's inventory (takenOut; nil counts
// every device as the policy's). Key groups and the joint check are policy,
// so one edit can take the fleet out of service: a refused device's
// contexts are revoked and its tokens deleted (I2), and a quarantined
// device's connections are closed, so it falls to its local method
// (tests/lab/results/quarantine-*.md). Unbounded, one bad edit puts the
// fleet on break-glass. Of the devices old admits, quarantined ones
// included, it refuses a policy that newly refuses more than
// maxRemovedPercent, always (plan 6a's bound): a refusal deletes tokens a
// revert does not bring back. And of the devices old serves at now, it
// refuses one that newly refuses and newly quarantines, together, more than
// maxRemovedPercent, naming them, unless new serves at now at least as many
// of the devices old's inventory holds as old does: a net release, as an
// incident fix that releases fifty and quarantines five is, passes
// (pre-flight M14), and a device the reload adds never counts toward it. A
// quarantine an expiry brings on later is not judged here (port49 policy
// diff fails on it). An inventory-only reload is Check's, and quarantines
// as decision 20 says. A cause quotes policy text: whoever prints the error
// redacts it (spec §5.8).
func CheckAdmissionOver(old, base, new *policy.Policy, maxRemovedPercent int, now time.Time) error {
	if err := admitsNone("policy", new, false); err != nil {
		return err
	}
	if maxRemovedPercent >= 100 {
		return nil
	}
	// Plan 6a's bound, as it was: the devices old admits, quarantined ones
	// included, since a refusal deletes the contexts a quarantine keeps for
	// the device's release.
	admitted := len(old.Devices())
	if old.AdmissionAssessed() {
		admitted -= len(old.AdmissionRefusals())
	}
	var refusedAdmitted []admission.Resolved
	for _, r := range NewlyRefused(old, new) {
		if base != nil {
			if rb, ok := base.Admitted(r.Device.Name); !ok || rb.Refused != "" {
				continue // the inventory's refusal: Check's
			}
		}
		refusedAdmitted = append(refusedAdmitted, r)
	}
	refusedOver := admitted > 0 && OverLimit(len(refusedAdmitted), admitted, maxRemovedPercent, true)
	// The combined bound: the devices in service, which a net release passes.
	was := inServiceCount(old, now)
	refused, quarantined := takenOut(old, base, new, now)
	gone := len(refused) + len(quarantined)
	combinedOver := was > 0 && OverLimit(gone, was, maxRemovedPercent, true) && keptInService(old, new, now) < was
	if !refusedOver && !combinedOver {
		return nil
	}
	switch {
	case len(quarantined) == 0 && refusedOver:
		return &OverBound{fmt.Sprintf("the new policy refuses admission to %d of %d devices (%d%%), more than "+
			"inventory.max_removed_percent (%d%%): %s; check key_groups, or, %s", len(refusedAdmitted), admitted,
			share(len(refusedAdmitted), admitted), maxRemovedPercent, names(refusedAdmitted), reloadRemedy)}
	case len(quarantined) == 0:
		return &OverBound{fmt.Sprintf("the new policy refuses admission to %d of %d devices in service (%d%%), "+
			"more than inventory.max_removed_percent (%d%%): %s; check key_groups, or, %s", len(refused), was,
			share(len(refused), was), maxRemovedPercent, names(refused), reloadRemedy)}
	}
	msg := fmt.Sprintf("the new policy takes %d of %d devices in service out of it (%d%%), more than "+
		"inventory.max_removed_percent (%d%%):", gone, was, share(gone, was), maxRemovedPercent)
	if len(refused) > 0 {
		msg += fmt.Sprintf(" it refuses admission to %d: %s (check key_groups);", len(refused), names(refused))
	}
	q := make([]string, len(quarantined))
	for i, d := range quarantined {
		q[i] = fmt.Sprintf("%s (%s)", d.Device, d.Cause)
	}
	msg += fmt.Sprintf(" it quarantines %d: %s; `port49 policy diff` names each cause", len(quarantined), nameList(q))
	if refusedOver {
		msg += fmt.Sprintf("; it refuses admission to %d of the %d devices admitted (%d%%), and a release "+
			"elsewhere never offsets a refusal, since it deletes tokens a revert does not bring back",
			len(refusedAdmitted), admitted, share(len(refusedAdmitted), admitted))
	}
	return &OverBound{msg + "; the policy in force keeps serving (to cut someone off now, use `port49 revoke`); " +
		reloadRemedy}
}

// admitsNone refuses a bundle that admits no device of a non-empty inventory,
// whatever the bound, as a start is (spec §10): that is no device's fault, and
// taking the whole fleet off is done by stopping port49d, not by a reload.
// what is the file the reload read: "inventory" or "policy"; hint adds the
// key-group move done in the wrong order, for an inventory in force that
// carries key groups. A bundle an offline tool loaded unassessed — no key
// groups, no keys: block — is read as port49d, always assessing, reads it: only
// its pinned devices are admitted (AdmissionRefusals; plan 6a, I1), as
// `policy test` judges it.
func admitsNone(what string, p *policy.Policy, hint bool) error {
	n := len(p.Devices())
	if n == 0 || len(p.AdmissionRefusals()) < n {
		return nil
	}
	check := "check key_groups and " + KeyRefsFile
	if hint {
		// The key-group move done in the wrong order (plan 6a, C3).
		check += " (if key_groups was deleted from the inventory file, add it to the policy file first)"
	}
	return fmt.Errorf("the new %s admits none of the %d device(s) in the inventory; a reload that refuses the "+
		"whole fleet is never loaded, whatever inventory.max_removed_percent says; %s, or, "+StopFleet,
		what, n, check)
}

// NewlyRefused is every device in both bundles that old admits and new
// refuses, by name. A new bundle that does not assess admission — no key
// groups, and no keys: block, as only an offline tool loads one — is read as
// port49d reads it: a device no group admits and no pin assigns is refused
// (I1), so the edit that deletes key_groups is seen.
func NewlyRefused(old, new *policy.Policy) []admission.Resolved {
	var out []admission.Resolved
	for _, r := range new.AdmissionRefusals() {
		if ro, ok := old.Admitted(r.Device.Name); ok && ro.Refused == "" {
			out = append(out, r)
		}
	}
	return out
}

// Unaddressed is every device, by name and sorted, that old admits and gives
// at least one address and new keeps under its name with none, and that new
// does not newly refuse (NewlyRefused counts those). A device old refuses
// was out of service already, as NewlyRefused reads it. port49d admits a
// connection by its source address, so such a device is out of service even
// while an attribute key group keeps it "admitted" (plan 6c, pre-flight I2).
func Unaddressed(old, new *policy.Policy) []string {
	before := byName(old.Devices())
	refused := map[string]bool{}
	for _, r := range NewlyRefused(old, new) {
		refused[r.Device.Name] = true
	}
	var out []string
	for _, d := range new.Devices() {
		o, ok := before[d.Name]
		if !ok || len(o.Addresses) == 0 || len(d.Addresses) > 0 || refused[d.Name] {
			continue
		}
		if ro, ok := old.Admitted(d.Name); ok && ro.Refused == "" {
			out = append(out, d.Name)
		}
	}
	slices.Sort(out)
	return out
}

// nameList is up to five names, and how many more.
func nameList(ns []string) string {
	if len(ns) > 5 {
		return strings.Join(ns[:5], ", ") + fmt.Sprintf(" and %d more", len(ns)-5)
	}
	return strings.Join(ns, ", ")
}

// names is up to five devices by name, and how many more.
func names(rs []admission.Resolved) string {
	n := make([]string, len(rs))
	for i, r := range rs {
		n[i] = r.Device.Name
	}
	return nameList(n)
}

// admissionState is a device's admission in one word. On a policy that does
// not assess admission every device reads as refused, which nothing acts on,
// so it is read as admitted: a change there is never classed benign by it.
func admissionState(b Baseline, d *BaselineDevice, now time.Time) string {
	if d.Refused != "" && b.Assessed {
		return "refused"
	}
	for _, s := range d.Quarantine {
		if s.current(now) {
			return "quarantined"
		}
	}
	return "admitted"
}

func baselineByName(devices []BaselineDevice) map[string]*BaselineDevice {
	out := make(map[string]*BaselineDevice, len(devices))
	for i := range devices {
		out[devices[i].Name] = &devices[i]
	}
	return out
}

// cursor answers "is name in list" for names asked in ascending order, over a
// sorted list: it only moves forward.
type cursor struct {
	list []string
	i    int
}

func (c *cursor) has(name string) bool {
	for c.i < len(c.list) && c.list[c.i] < name {
		c.i++
	}
	return c.i < len(c.list) && c.list[c.i] == name
}

func byName(devices []admission.Device) map[string]admission.Device {
	out := make(map[string]admission.Device, len(devices))
	for _, d := range devices {
		out[d.Name] = d
	}
	return out
}

func unionNames[A, B any](a map[string]A, b map[string]B) []string {
	seen := map[string]bool{}
	for n := range a {
		seen[n] = true
	}
	for n := range b {
		seen[n] = true
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// minus is the addresses in a and not in b, sorted.
func minus(a, b []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
	return out
}

func attrs(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + ": " + m[k]
	}
	return "{" + strings.Join(parts, ", ") + "}"
}
