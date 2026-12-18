package sot

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/admission"
)

// One new device with a hidden field used to fail the sync of its source, and a stolen device that was removed there stayed in port49
// (#160). A few such devices are left out instead, if that takes nothing from anybody: port49 serves none of them now.

// maxWithheld is how many new devices of a source may be left out for a hidden field, virtual machines included. More look like a
// permission that is missing.
const maxWithheld = 3

// fleet is every device published now, whichever source it came from. It is never written to.
type fleet struct {
	names map[string]admission.Device
	at    map[netip.Addr]string
}

// PublishedAnywhere gives the source every device of the bundle in force, before each Fetch. ok is whether there is one.
func (s *Source) PublishedAnywhere(devices []admission.Device, ok bool) {
	if s.machines != nil {
		s.machines.PublishedAnywhere(devices, ok)
	}
	var f *fleet
	if ok {
		f = &fleet{names: map[string]admission.Device{}, at: map[netip.Addr]string{}}
		for _, d := range devices {
			f.names[d.Name] = d
			for _, a := range d.Addresses {
				f.at[a] = d.Name
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fleet = f
}

func (s *Source) inForce() *fleet {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fleet
}

// withheld is the devices of one list to leave out.
type withheld struct {
	// hidden is the fields that the token can't see, and unchecked the ones that port49 couldn't check, by the device's ID.
	hidden, unchecked map[string][]wanted
	cause             map[string]string // why, by ID, for unchecked
	// fail is the error of the sync if the hidden ones may not be left out.
	fail func() error
}

func newWithheld() *withheld {
	return &withheld{hidden: map[string][]wanted{}, unchecked: map[string][]wanted{}, cause: map[string]string{}}
}

// of is raw's entry, if it is left out. d is the device without what is missing.
func (h *withheld) of(p Profile, raw map[string]any, d admission.Device) (admission.Withheld, bool) {
	id := keyOf(raw, "id")
	fields, cause := h.hidden[id], ""
	if len(fields) == 0 {
		fields, cause = h.unchecked[id], h.cause[id]
	}
	out := admission.Withheld{Device: d, Product: productName(p.Product), Cause: cause}
	for _, w := range fields {
		out.Fields = append(out.Fields, w.label)
		if !slices.Contains(out.Permissions, w.permission) {
			out.Permissions = append(out.Permissions, w.permission)
		}
	}
	return out, len(fields) > 0
}

// addresses is the addresses of a device by both answers: where the token can't see one, only REST names it.
func (s *Source) addresses(p Profile, raw, rest map[string]any) []netip.Addr {
	d, _, _ := s.cfg.Mapping.device(p, "graphql", raw)
	r, _, _ := s.cfg.Mapping.device(p, "rest", rest)
	return slices.Concat(d.Addresses, r.Addresses)
}

func (f *fleet) has(name string) bool {
	_, ok := f.names[name]
	return ok
}

// served is whether port49 serves the device now, by its name or under another one, and then at which address.
func (f *fleet) served(name string, addresses []netip.Addr) (byName bool, at netip.Addr, as string) {
	if f == nil {
		return false, netip.Addr{}, ""
	}
	if f.has(name) {
		return true, netip.Addr{}, name
	}
	for _, a := range addresses {
		if as := f.at[a]; as != "" {
			return false, a, as
		}
	}
	return false, netip.Addr{}, ""
}

// mayBeNew is whether f is of the kind that a new device can be left out for: the filter doesn't read it, and the list names it.
// NetBox refuses the whole list over a role or site of a device.
func (f hiddenField) mayBeNew(p Profile) bool {
	return !f.byFilter && f.tag == "" && f.path == nil && f.key != "interfaces" && (p.Product != "netbox" || f.empty != "")
}

// leaveOut is the devices of found to leave out, nil if the sync has to fail: not all of them are known, port49 serves one of them now, or
// they are too many. raws is the list they are in.
func (s *Source) leaveOut(p Profile, found []hiddenField, raws []map[string]any) *withheld {
	in := s.inForce()
	if in == nil || len(found) == 0 {
		return nil
	}
	byID := byKey(raws)
	out := newWithheld()
	for _, f := range found {
		if !f.mayBeNew(p) || len(f.devices) == 0 || f.n != len(f.devices) {
			return nil
		}
		for _, d := range f.devices {
			id := keyOf(d, "id")
			raw := byID[id]
			if raw == nil || !idShape.MatchString(id) {
				return nil
			}
			at := s.addresses(p, raw, d)
			if _, _, as := in.served(str(raw["name"]), at); as != "" {
				return nil
			}
			if r, _, _ := s.cfg.Mapping.device(p, "rest", d); strings.HasPrefix(f.key, eitherAddress) && len(r.Addresses) == 0 {
				return nil // port49 can't tell whether it serves this address now
			}
			out.hidden[id] = append(out.hidden[id], f.wanted)
		}
	}
	if len(out.hidden) > maxWithheld {
		return nil
	}
	out.fail = func() error { return s.hiddenLine(p, found, raws) }
	return out
}

func byKey(raws []map[string]any) map[string]map[string]any {
	out := make(map[string]map[string]any, len(raws))
	for _, raw := range raws {
		out[keyOf(raw, "id")] = raw
	}
	return out
}

// stillHidden asks GraphQL for each device to leave out again, since someone may have filled the field in between the two answers.
func (s *Source) stillHidden(ctx context.Context, p Profile, h *withheld) bool {
	ctx, cancel := checkContext(ctx)
	defer cancel()
	for id, fields := range h.hidden {
		raw, err := s.c.graphqlDevice(ctx, p, s.cfg.Mapping.selection(p), id)
		if err != nil || raw == nil || !s.cfg.Mapping.keeps(p, "graphql", raw) ||
			slices.ContainsFunc(fields, func(w wanted) bool { return !w.none(p, raw) }) {
			return false
		}
	}
	return true
}

// leaveUnchecked adds the new devices that have no w to h, where cause kept port49 from checking whether the token may see it: without
// its tenant, a deny on the tenant wouldn't apply to one. The published ones go on as they are.
func (s *Source) leaveUnchecked(p Profile, w wanted, raws []map[string]any, cause error, h *withheld) error {
	if len(w.attrs) == 0 {
		return nil // without an address nobody gets in
	}
	in := s.inForce() // nil at the first sync: nothing is served yet, and a check that never works must not keep port49 from starting
	end := fmt.Sprintf("port49 could not check whether the token may see it: %s. This sync changed nothing, and the next one tries again", cause)
	for _, raw := range without(p, w, s.kept(p, raws)) {
		byName, at, as := in.served(str(raw["name"]), s.addresses(p, raw, nil))
		if byName {
			continue
		}
		if as != "" {
			return fmt.Errorf("%s has no %s, and %s. It can't be left out, because it has %s, which port49 serves as %s now",
				namesOf(p, []map[string]any{raw}), w.label, end, at, as)
		}
		id := keyOf(raw, "id")
		h.unchecked[id] = append(h.unchecked[id], w)
		h.cause[id] = cause.Error()
	}
	return nil
}

// whyNow is why devices of found aren't left out, for the end of the failing line, "" if port49 serves one of them now or it can't tell.
func (s *Source) whyNow(p Profile, found []hiddenField, raws []map[string]any) string {
	in := s.inForce()
	if in == nil || raws == nil {
		return ""
	}
	byID := byKey(raws)
	var clashes []string
	n, ids, few := 0, map[string]bool{}, true
	for _, f := range found {
		few = few && f.mayBeNew(p) && f.n > 0
		n = max(n, f.n)
		for _, d := range f.devices {
			id := keyOf(d, "id")
			if ids[id] || byID[id] == nil {
				continue
			}
			ids[id] = true
			byName, at, as := in.served(str(byID[id]["name"]), s.addresses(p, byID[id], d))
			few = few && !byName
			if as != "" && !byName {
				clashes = append(clashes, fmt.Sprintf("%s has %s, which port49 serves as %s now", namesOf(p, []map[string]any{d}), at, as))
			}
		}
	}
	switch n = max(n, len(ids)); {
	case len(clashes) > 0:
		return ". It can't be left out: " + strings.Join(clashes[:min(len(clashes), 3)], "; ")
	case few && n > maxWithheld:
		return tooManyNew(n)
	}
	return ""
}

func tooManyNew(n int) string {
	return fmt.Sprintf(". port49 leaves out at most %d new devices for this, and there are %d", maxWithheld, n)
}

// judgeWithheld fails the read if its lists together leave out too many devices for a hidden field, or every one.
func (l listing) judgeWithheld() error {
	var hidden []map[string]any
	var permissions []string
	for _, w := range l.inv.Withheld {
		if w.Cause == "" {
			hidden = append(hidden, map[string]any{"name": w.Device.Name})
			permissions = append(permissions, w.Permissions...)
		}
	}
	if len(hidden) == 0 && len(l.inv.Devices) == 0 && len(l.inv.Withheld) > 0 {
		w := l.inv.Withheld[0]
		return fmt.Errorf("no device is left, because port49 could not check whether the token may see the %s of any: %s. This sync changed "+
			"nothing, and the next one tries again", strings.Join(w.Fields, " and "), w.Cause)
	}
	if len(hidden) == 0 || len(hidden) <= maxWithheld && len(l.inv.Devices) > 0 {
		return nil
	}
	err := l.fail[0]()
	why := ". Without them this source would give no device at all"
	if len(hidden) > maxWithheld {
		why = tooManyNew(len(hidden)) + ", virtual machines included: " + strings.Join(safeNames(hidden), ", ")
	}
	if e := (*hiddenError)(nil); errors.As(err, &e) {
		// e is about one of the two lists.
		slices.Sort(permissions)
		for _, p := range slices.Compact(permissions) {
			if !strings.Contains(e.text, p) {
				why += ". The token's user also needs view permission on " + p
			}
		}
		return &hiddenError{e.text + why}
	}
	return err
}
