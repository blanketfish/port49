package sot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
)

// A token that may not view a related object gets null for it over GraphQL and no error, which reads like a device
// that has none (L99). REST still names the object. So where GraphQL gives a field in use as null, REST is asked how
// many devices have none, and only if that differs, which ones do. A field hidden on one device fails the sync: to
// publish would take devices out of service, or out of the scopes that give access to them.

// checkTime bounds what one check asks REST, so that a slow one can't use up sync_timeout. A variable for the tests.
var checkTime = 30 * time.Second

// checkContext is ctx for one check: checkTime, or less where sync_timeout is short, so that the sync itself can go on.
func checkContext(ctx context.Context) (context.Context, context.CancelFunc) {
	d := checkTime
	if end, ok := ctx.Deadline(); ok {
		d = min(d, time.Until(end)/4)
	}
	return context.WithTimeout(ctx, d)
}

// wanted is one related object that the map, the filter or the addresses read.
type wanted struct {
	related
	// attrs is the attributes the map fills from it, "platform" among them.
	attrs []string
	// byFilter is whether the filter reads it, so a hidden one drops the device: it is judged on every device, and
	// any other on the devices the filter keeps.
	byFilter bool
	// tag is the tag, for one of filter.tags.
	tag string
}

// inUse is what m reads of p that a token may be forbidden to view, what the filter reads first.
func (m Mapping) inUse(p Profile) []wanted {
	var first, rest []wanted
	for _, tag := range m.Filter.Tags {
		first = append(first, wanted{related: related{key: "tags", value: p.tagKey, label: "tag " + strconv.Quote(tag),
			permission: "extras.tag"}, byFilter: true, tag: tag})
	}
	mp := m.mapOf(p)
	for _, r := range p.hides {
		w := wanted{related: r}
		for _, attr := range sortedKeys(mp) {
			f, _ := p.fieldOf(mp[attr])
			path := f.graphql
			if mp[attr] == "status" {
				path = p.status.graphql
			}
			if at := r.at(); len(path) > len(at) && slices.Equal(path[:len(at)], at) {
				w.attrs = append(w.attrs, attr)
			}
		}
		address := strings.HasPrefix(r.key, "primary_ip")
		w.byFilter = address && m.Filter.HasPrimaryIP || r.key == "status" && len(m.Filter.Status) > 0
		switch {
		case w.byFilter:
			first = append(first, w)
		case len(w.attrs) > 0 || address && m.Addresses.Primary:
			rest = append(rest, w)
		}
	}
	return append(first, rest...)
}

// none is whether raw gives nothing for w: null, or no such tag. An object whose value is empty is not none.
func (w wanted) none(p Profile, raw map[string]any) bool {
	if w.tag != "" {
		return !carriesTag(p, raw, w.tag)
	}
	if at := w.at(); len(at) > 1 && lookup(raw, at[:len(at)-1]) == nil {
		return false // what it is in is empty or hidden itself, and that is looked at on its own
	}
	return !w.gives(raw)
}

// gives is whether raw names the object of w, seen or not.
func (w wanted) gives(raw map[string]any) bool {
	if w.key == eitherAddress {
		return raw["primary_ip4"] != nil || raw["primary_ip6"] != nil
	}
	return lookup(raw, w.at()) != nil
}

// had is whether the published device d had a value from w.
func (w wanted) had(d admission.Device) bool {
	switch {
	case w.byFilter:
		return true
	}
	return slices.ContainsFunc(w.attrs, func(attr string) bool {
		return attr == "platform" && d.Platform != "" || d.Attributes[attr] != ""
	})
}

// loses is whether publishing raw, which gives nothing for w, takes something from the device as it is published now.
// An address may come from an interface too, so the addresses themselves are compared.
func (s *Source) loses(p Profile, w wanted, raw map[string]any) bool {
	d, was := s.wasPublished(raw)
	if !was {
		return false
	}
	if !strings.HasPrefix(w.key, eitherAddress) {
		return w.had(d)
	}
	now, keep, _ := s.cfg.Mapping.device(p, "graphql", raw)
	return !keep || slices.ContainsFunc(d.Addresses, func(a netip.Addr) bool {
		return (w.key == eitherAddress || a.Is4() == (w.key == "primary_ip4")) && !slices.Contains(now.Addresses, a)
	})
}

// hiddenField is one thing the token can't see.
type hiddenField struct {
	wanted
	// devices is the ones found, and n how many there are in all, 0 when that isn't known.
	devices []map[string]any
	n       int
}

// hiddenError is a sync that fails because the token may not view what the source uses.
type hiddenError struct{ text string }

func (e *hiddenError) Error() string { return e.text }

// stuck is the one device a failed check is tried on again before the whole list is read.
type stuck struct {
	w   wanted
	id  string
	err error
}

// LastPublished gives the source the devices the bundle in force holds from it, before each Fetch: a check that
// itself fails must not take a value from one of them.
func (s *Source) LastPublished(devices []admission.Device) {
	byName := make(map[string]admission.Device, len(devices))
	for _, d := range devices {
		byName[d.Name] = d
	}
	if s.machines != nil {
		s.machines.LastPublished(devices)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.published = byName
}

// wasPublished is the published device raw names, also one that another source gave: someone may move a device here.
func (s *Source) wasPublished(raw map[string]any) (admission.Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.published[str(raw["name"])]
	if !ok && s.fleet != nil {
		d, ok = s.fleet.names[str(raw["name"])]
	}
	return d, ok
}

// within is the devices w is judged on.
func (s *Source) within(p Profile, w wanted, raws []map[string]any) []map[string]any {
	if w.byFilter {
		return raws
	}
	return s.kept(p, raws)
}

func (s *Source) kept(p Profile, raws []map[string]any) []map[string]any {
	var out []map[string]any
	for _, raw := range raws {
		if s.cfg.Mapping.keeps(p, "graphql", raw) {
			out = append(out, raw)
		}
	}
	return out
}

func without(p Profile, w wanted, raws []map[string]any) []map[string]any {
	var out []map[string]any
	for _, raw := range raws {
		if w.none(p, raw) {
			out = append(out, raw)
		}
	}
	return out
}

// seen is the GraphQL list, taken only when the token can see every field in use, but for the few new devices to leave out of it.
func (s *Source) seen(ctx context.Context, p Profile) ([]map[string]any, *withheld, error) {
	if err := s.stillStuck(ctx, p); err != nil {
		return nil, nil, err
	}
	sel := s.cfg.Mapping.selection(p)
	uses := s.cfg.Mapping.inUse(p)
	var found []hiddenField
	var places []int // of the first device NetBox named, for each of found
	raws, err := s.graphql(ctx, p, sel)
	// NetBox fails the whole list over a hidden role or site, and names one at a time: each is left out of the next
	// read, so that one line has everything that is missing.
	for {
		var null *nullField
		if !errors.As(err, &null) {
			break
		}
		i := slices.IndexFunc(uses, func(w wanted) bool { return w.key == null.key })
		if i < 0 {
			return nil, nil, err
		}
		found = append(found, hiddenField{wanted: uses[i]})
		uses = slices.Delete(uses, i, i+1)
		delete(sel, null.key)
		places = append(places, null.at)
		raws, err = s.graphql(ctx, p, sel)
	}
	for i, at := range places {
		if err == nil && at < len(raws) {
			found[i].devices = raws[at : at+1]
		}
	}
	if err != nil {
		if len(found) > 0 && ctx.Err() == nil {
			return nil, nil, s.hiddenLine(p, found, nil)
		}
		return nil, nil, err
	}

	type doubt struct {
		w      wanted
		unsure bool // the counts differ and the time ran out before a device was found
		field  hiddenField
	}
	var doubts []doubt
	broken := map[string]error{}
	cctx, cancel := checkContext(ctx)
	defer cancel()
	for _, w := range uses {
		f, unsure, err := s.look(cctx, p, w, raws)
		switch {
		case ctx.Err() != nil:
			return nil, nil, ctx.Err()
		case err != nil:
			if gone := (*noSuchTag)(nil); errors.As(err, &gone) {
				return nil, nil, err
			}
			broken[w.label] = err
		case unsure || len(f.devices) > 0:
			doubts = append(doubts, doubt{w, unsure, f})
		}
		if err == nil {
			s.forget("unchecked " + w.label) // so that it is said again if the check breaks again
		}
	}
	out := newWithheld()
	first := raws
	var left []hiddenField
	if fields := make([]hiddenField, 0, len(doubts)); len(doubts) > 0 && len(found) == 0 && !slices.ContainsFunc(doubts, func(d doubt) bool { return d.unsure }) {
		for _, d := range doubts {
			fields = append(fields, d.field)
		}
		// With these asked for again, no field can be empty in a second read alone, and nothing is read twice at every sync.
		if h := s.leaveOut(p, fields, raws); h != nil && s.stillHidden(ctx, p, h) {
			out, left, doubts = h, fields, nil
		}
	}
	if len(doubts) > 0 {
		// Someone may have filled the field in between the two answers, so GraphQL is read once more, and that read
		// is the one published. A new device that is empty only in it stays out until the next sync.
		if raws, err = s.graphql(ctx, p, sel); err != nil {
			return nil, nil, err
		}
		byID := make(map[string]map[string]any, len(raws))
		for _, raw := range raws {
			byID[keyOf(raw, "id")] = raw
		}
		again, cancel := checkContext(ctx)
		defer cancel()
		for _, d := range doubts {
			if d.unsure {
				nulls := without(p, d.w, s.within(p, d.w, raws))
				n, err := s.countNone(again, p, d.w, raws)
				if err != nil {
					broken[d.w.label] = err // a new device without it must not come in
				} else if len(nulls) > n {
					d.field.n = len(nulls) - n
					found = append(found, d.field)
				}
				continue
			}
			var still []map[string]any
			for _, was := range d.field.devices {
				raw := byID[keyOf(was, "id")]
				if raw != nil && d.w.none(p, raw) && (d.w.byFilter || s.cfg.Mapping.keeps(p, "graphql", raw)) {
					still = append(still, was) // REST's, which may name the address
				}
			}
			if d.field.devices = still; len(still) > 0 {
				found = append(found, d.field)
			}
		}
	}
	for _, w := range uses {
		if err := broken[w.label]; err != nil {
			if err := s.unchecked(p, w, raws, err); err != nil && len(found) == 0 {
				return nil, nil, err
			}
			if err := s.leaveUnchecked(p, w, raws, err, out); err != nil && len(found) == 0 {
				return nil, nil, err
			}
		}
	}
	if len(doubts) > 0 {
		before := byKey(first)
		for _, w := range uses {
			late := slices.DeleteFunc(slices.Clone(raws), func(raw map[string]any) bool {
				was := before[keyOf(raw, "id")]
				return broken[w.label] != nil || was != nil && w.none(p, was) && (w.byFilter || s.cfg.Mapping.keeps(p, "graphql", was))
			})
			for _, raw := range without(p, w, s.within(p, w, late)) {
				if s.loses(p, w, raw) && len(found) == 0 {
					return nil, nil, fmt.Errorf("the %s of %s is gone, and port49 could not check whether the token may see it: %w. This sync "+
						"changed nothing, and the next one tries again", w.label, namesOf(p, []map[string]any{raw}), errLate)
				}
			}
			if err := s.leaveUnchecked(p, w, late, errLate, out); err != nil && len(found) == 0 {
				return nil, nil, err
			}
		}
	}
	if f, err := s.interfaces(ctx, p, raws); err != nil && len(found) == 0 {
		return nil, nil, err
	} else if f != nil {
		found = append(found, *f)
	}
	if len(found) > 0 {
		return nil, nil, s.hiddenLine(p, append(found, left...), raws)
	}
	return raws, out, nil
}

// errLate is why a device that is empty only in the second read couldn't be checked: if it were published, a field that the token can't
// see would fail every later sync.
var errLate = errors.New("it was added or changed while port49 was reading")

// noSuchTag is a tag of filter.tags that the source refuses to filter by, because it doesn't have it. Nautobot 2 and 3 answer
// a tag made for other objects with an empty list (limits/nautobot-2). elsewhere is what isn't recorded of the other releases:
// the objects that the tag may not be made for, or "".
type noSuchTag struct {
	product, tag, key, elsewhere string
	isDefault                    bool // the config wrote no filter.tags: the tag is the default
}

// noDeviceWithTag is a read that kept no device, where the tag a device needs is the default one the config never wrote.
type noDeviceWithTag struct {
	product string
	filter  Filter
}

func (e *noDeviceWithTag) Error() string {
	who := "device"
	if len(e.filter.Status) > 0 {
		who = strings.Join(e.filter.Status, " or ") + " device"
	}
	return fmt.Sprintf("no %s has the tag %s in %s, which port49 reads by default: make the tag in %[3]s and put it on the devices "+
		"port49 should know, or set filter.tags in port49-inventory.yaml (filter.tags: [] reads every device that is active); nothing was changed",
		who, strconv.Quote(e.filter.Tags[0]), e.product)
}

func (e *noSuchTag) Error() string {
	if e.isDefault {
		return fmt.Sprintf("%s has no tag %s, which port49 reads by default: make the tag in %[2]s and put it on the devices port49 "+
			"should know, or set filter.tags in port49-inventory.yaml (filter.tags: [] reads every device); nothing was changed",
			e.product, strconv.Quote(e.tag))
	}
	or, create := "", "create"
	if e.elsewhere != "" {
		or, create = ", or doesn't allow it for "+e.elsewhere, "create or allow"
	}
	return fmt.Sprintf("%s has %s, and %s has no such tag%s, so nothing could be kept: correct the tag in "+
		"port49-inventory.yaml and restart port49-inventory, or %s it in %[3]s", e.key, strconv.Quote(e.tag), e.product, or, create)
}

// look is whether the token is kept from seeing w on a device in raws, and which: none found and no error is a field
// that is really empty wherever it is null. unsure is counts that differ, with no time left to find a device.
func (s *Source) look(ctx context.Context, p Profile, w wanted, raws []map[string]any) (f hiddenField, unsure bool, err error) {
	f.wanted = w
	in := s.within(p, w, raws)
	nulls := without(p, w, in)
	if w.lostOnly {
		nulls = slices.DeleteFunc(nulls, func(raw map[string]any) bool {
			a, b := primary(raw)
			return !s.loses(p, w, raw) || a == "" && b == "" // with neither it is eitherAddress's
		})
	}
	if len(nulls) == 0 {
		return f, false, nil
	}
	if w.tag != "" {
		// A tag is hidden everywhere or nowhere.
		if len(nulls) < len(in) {
			return f, false, nil
		}
		f.n, f.devices, err = s.c.restListAt(ctx, p.kind().path, url.Values{p.tagFilter: {w.tag}, "limit": {"3"}})
		var bad *statusErr
		if errors.As(err, &bad) && bad.status == http.StatusBadRequest {
			gone := &noSuchTag{productName(p.Product), w.tag, p.kind().filter + ".tags", p.kind().many,
				s.cfg.TagIsDefault && !p.machines || s.cfg.VMTagIsDefault && p.machines}
			if p.Name == Nautobot2 {
				gone.elsewhere = ""
			}
			err = gone
		}
		return f, false, err
	}
	// Counted first: one small request, whatever the size of the fleet. Where every device must have one there is
	// nothing to count.
	n := 0
	counted := w.empty == ""
	if !counted {
		got, cerr := s.countNone(ctx, p, w, raws)
		if cerr == nil {
			if n, counted = got, true; n == len(nulls) {
				return f, false, nil
			}
		}
		if w.path != nil {
			// The list doesn't name it, so no device can be found: the counts alone tell.
			return f, cerr == nil && len(nulls) > n, cerr
		}
	}
	// All are looked for only if they may be left out.
	enough := func() bool {
		in := s.inForce()
		return len(f.devices) > 0 && (in == nil || !f.mayBeNew(p) || f.n > maxWithheld || len(f.devices) >= f.n ||
			slices.ContainsFunc(f.devices, func(d map[string]any) bool { return in.has(str(d["name"])) }))
	}
	// The devices that had a value first, then the new ones, then the rest.
	ranked := [3][]map[string]any{}
	for _, raw := range nulls {
		r := s.rank(p, w, raw)
		ranked[r] = append(ranked[r], raw)
	}
	nulls = slices.Concat(ranked[0], ranked[1], ranked[2])
	for batch := range slices.Chunk(nulls, p.idsPerRequest) {
		q := url.Values{"limit": {strconv.Itoa(p.idsPerRequest)}}
		for _, raw := range batch {
			if id := keyOf(raw, "id"); idShape.MatchString(id) {
				q.Add("id", id)
			}
		}
		_, devs, err := s.c.restListAt(ctx, p.kind().path, q)
		if err != nil {
			if len(f.devices) > 0 {
				return f, false, nil
			}
			late := errors.Is(ctx.Err(), context.DeadlineExceeded)
			if late && w.empty != "" && counted && len(nulls) > n {
				return f, true, nil
			}
			if late {
				err = errors.New("REST took too long")
			}
			return f, false, err
		}
		for _, d := range devs {
			if w.gives(d) {
				f.devices = append(f.devices, d)
			}
		}
		if len(f.devices) > 0 {
			switch {
			case w.empty == "":
				f.n = len(nulls)
			case counted && len(nulls) > n:
				f.n = len(nulls) - n
			}
			if enough() {
				return f, false, nil
			}
		}
	}
	return f, false, nil
}

// rank is the order in which w's empty devices are asked for.
func (s *Source) rank(p Profile, w wanted, raw map[string]any) int {
	_, was := s.wasPublished(raw)
	in := s.inForce()
	switch {
	case s.loses(p, w, raw):
		return 0
	case in != nil && !was:
		if _, _, as := in.served(str(raw["name"]), s.addresses(p, raw, nil)); as != "" {
			return 0 // the line has to name it
		}
		return 1
	case !was:
		return 1
	}
	return 2
}

// countNone is how many devices REST says have no w, of those w is judged on.
func (s *Source) countNone(ctx context.Context, p Profile, w wanted, raws []map[string]any) (int, error) {
	q, err := url.ParseQuery(w.empty)
	if err != nil {
		return 0, err
	}
	q.Set("limit", "1")
	if f := s.cfg.Mapping.Filter; !w.byFilter {
		if len(f.Tags) > 0 {
			q[p.tagFilter] = f.Tags
		}
		if f.HasPrimaryIP {
			q.Set("has_primary_ip", "true")
		}
		if len(f.Status) > 0 {
			q["status"] = spelled(p, f.Status, raws)
		}
	}
	n, _, err := s.c.restListAt(ctx, p.kind().path, q)
	return n, err
}

// spelled is the filter's statuses as REST takes them: NetBox's are the filter's own, and Nautobot's the names GraphQL
// gave.
func spelled(p Profile, statuses []string, raws []map[string]any) []string {
	if p.Product == "netbox" {
		return statuses
	}
	names := map[string]bool{}
	for _, raw := range raws {
		if name := str(lookup(raw, p.status.graphql)); slices.Contains(statuses, strings.ToLower(name)) {
			names[name] = true
		}
	}
	return sortedKeys(names)
}

// unchecked is what a check that itself failed means: REST answered with an error or too late, so an empty w may be
// real or hidden. The sync fails only if that would take something away, or publish a fleet nobody can log in to.
// Otherwise it goes on, and one line says that the check didn't work.
func (s *Source) unchecked(p Profile, w wanted, raws []map[string]any, cause error) error {
	var lost []map[string]any
	for _, raw := range without(p, w, s.within(p, w, raws)) {
		if s.loses(p, w, raw) {
			lost = append(lost, raw)
		}
	}
	end := fmt.Sprintf("port49 could not check whether the token may see it: %s. This sync changed nothing, and the next "+
		"one tries again", cause)
	if len(lost) > 0 {
		return fmt.Errorf("the %s of %s is gone, and %s", w.label, devicesText(p, lost, len(lost)), end)
	}
	kept := s.kept(p, raws)
	all := len(kept) > 0 && len(without(p, w, kept)) == len(kept)
	if all && slices.Contains(w.attrs, "platform") {
		return fmt.Errorf("no %s has a platform, and %s", p.kind().one, end)
	}
	if all && strings.HasPrefix(w.key, "primary_ip") && !slices.ContainsFunc(kept, func(raw map[string]any) bool {
		a, b := primary(raw)
		return a != "" || b != "" || hasInterfaceAddress(raw)
	}) {
		return fmt.Errorf("no %s has an address, and %s", p.kind().one, end)
	}
	s.noteAs("unchecked "+w.label, fmt.Sprintf("port49 could not check whether the token may see the %s of every %s: "+
		"%s. If a %[2]s has one in %[4]s and none in port49, give the token's user view permission on %[5]s", w.label,
		p.kind().one, cause,
		productName(p.Product), w.permission))
	return nil
}

// allLost is whether the interface addresses were there before: an earlier read gave one, or no device in kept has an
// address and one of them is published with one. restart is whether a new process would publish what is left: some
// device has an address, and only this process's memory holds the sync back.
func (s *Source) allLost(p Profile, kept []map[string]any) (lost, restart bool) {
	s.mu.Lock()
	had := s.hadInterfaces
	s.mu.Unlock()
	for _, raw := range kept {
		if now, _, _ := s.cfg.Mapping.device(p, "graphql", raw); len(now.Addresses) > 0 {
			return had, had
		}
		d, was := s.wasPublished(raw)
		lost = lost || was && len(d.Addresses) > 0
	}
	return lost || had, false
}

func hasInterfaceAddress(raw map[string]any) bool {
	return slices.ContainsFunc(list(raw["interfaces"]), func(i any) bool { return len(list(asMap(i)["ip_addresses"])) > 0 })
}

// interfaces looks further when no device kept has an interface, or no interface an address: that is a permission that
// is missing, or a source that has none yet.
func (s *Source) interfaces(ctx context.Context, p Profile, raws []map[string]any) (*hiddenField, error) {
	kept := s.kept(p, raws)
	if !s.cfg.Mapping.needsInterfaces() || len(kept) == 0 {
		return nil, nil
	}
	if slices.ContainsFunc(kept, hasInterfaceAddress) {
		s.mu.Lock()
		s.hadInterfaces = true
		s.mu.Unlock()
		return nil, nil
	}
	ctx, cancel := checkContext(ctx)
	defer cancel()
	r, path := related{key: "interfaces", label: "interfaces", permission: p.kind().interfacePermission}, p.kind().interfaces
	if slices.ContainsFunc(kept, func(raw map[string]any) bool { return len(list(raw["interfaces"])) > 0 }) {
		r, path = related{key: "interfaces", label: "interface addresses", permission: "ipam.ipaddress"}, "/api/ipam/ip-addresses/"
	}
	f := &hiddenField{wanted: wanted{related: r}}
	if p.Product == "netbox" && r.label == "interfaces" {
		// NetBox's REST device counts its interfaces, whatever the token may see (L99).
		q := url.Values{"limit": {strconv.Itoa(p.idsPerRequest)}}
		for _, raw := range kept[:min(len(kept), p.idsPerRequest)] {
			q.Add("id", keyOf(raw, "id"))
		}
		if _, devs, err := s.c.restListAt(ctx, p.kind().path, q); err == nil {
			for _, d := range devs {
				if n, _ := strconv.Atoi(keyOf(d, "interface_count")); n > 0 {
					f.devices = append(f.devices, d)
				}
			}
			if len(f.devices) > 0 {
				return f, nil
			}
		}
	}
	n, _, err := s.c.restListAt(ctx, path, url.Values{"limit": {"1"}})
	var bad *statusErr
	switch {
	case errors.As(err, &bad) && bad.denied:
		return f, nil
	case err == nil && n == 0:
		if lost, restart := s.allLost(p, kept); lost {
			text := fmt.Sprintf("no %s has any %s now, and some had before. %s lists none to this token, so port49 can't "+
				"tell whether they were removed or the token may no longer see them. If port49 went on, logins from these "+
				"addresses would be refused, so this sync changed nothing. A device removed from %[3]s also stays in port49 "+
				"until this is fixed. Give the token's user view permission on %[4]s", p.kind().one, r.label, productName(p.Product), r.permission)
			if restart {
				text += ". If they were removed on purpose, restart port49-inventory, and it goes on without them"
			}
			return nil, errors.New(text)
		}
		s.noteAs("can't tell "+r.label, fmt.Sprintf("no %s has any %s, and %s lists none to this token. port49 can't tell "+
			"whether there are none yet or the token may not see them: if there are some, give the token's user view "+
			"permission on %s", p.kind().one, r.label, productName(p.Product), r.permission))
	case err != nil:
		if !slices.ContainsFunc(kept, func(raw map[string]any) bool { a, b := primary(raw); return a != "" || b != "" }) {
			return nil, fmt.Errorf("no %s has an address, and port49 could not check whether the token may see the %s: "+
				"%w. This sync changed nothing, and the next one tries again", p.kind().one, r.label, err)
		}
		s.noteAs("unchecked "+r.label, fmt.Sprintf("port49 could not check whether the token may see the %s: %s", r.label, err))
	}
	return nil, nil
}

// hiddenAtDepth is what the REST list hides on a release that needs depth=1: an object without its name or address
// (L99). It asks nothing more.
func (s *Source) hiddenAtDepth(p Profile, raws []map[string]any) (*withheld, error) {
	if !p.depthOne {
		return nil, nil
	}
	var found []hiddenField
	for _, w := range s.cfg.Mapping.inUse(p) {
		if w.path != nil {
			continue // REST gives only its id, seen or not
		}
		f := hiddenField{wanted: w}
		for _, raw := range raws {
			hidden := false
			if w.tag != "" {
				hidden = slices.ContainsFunc(list(raw["tags"]), func(t any) bool {
					m := asMap(t)
					return m != nil && m[w.value] == nil && str(m["display"]) == w.tag
				})
			} else if m := asMap(raw[w.key]); m != nil {
				_, named := m[w.value]
				hidden = !named
			}
			if hidden && (w.byFilter || s.cfg.Mapping.keeps(p, "rest", raw)) {
				f.devices = append(f.devices, raw)
			}
		}
		if f.n = len(f.devices); f.n > 0 {
			found = append(found, f)
		}
	}
	if len(found) == 0 {
		return nil, nil
	}
	if h := s.leaveOut(p, found, raws); h != nil {
		h.fail = func() error { return s.hiddenLine(p, found, nil) }
		return h, nil
	}
	err := s.hiddenLine(p, found, nil)
	return nil, &hiddenError{err.Error() + s.whyNow(p, found, raws)}
}

// stillStuck asks about the one device the last check found, before the whole list is read for nothing. Its error is
// the last one again, if the field is still hidden and still matters: the operator may have taken the device out with
// the filter.
func (s *Source) stillStuck(ctx context.Context, p Profile) error {
	s.mu.Lock()
	at := s.stuckOn
	s.stuckOn = nil
	s.mu.Unlock()
	if at == nil || ctx.Err() != nil {
		return nil
	}
	ctx, cancel := checkContext(ctx)
	defer cancel()
	raw, err := s.c.graphqlDevice(ctx, p, s.cfg.Mapping.selection(p), at.id)
	if in := s.inForce(); in != nil && raw != nil && !in.has(str(raw["name"])) {
		return nil // it may be left out by now
	}
	if err != nil || raw == nil || !at.w.none(p, raw) || !at.w.byFilter && !s.cfg.Mapping.keeps(p, "graphql", raw) {
		return nil
	}
	q := url.Values{"id": {at.id}, "limit": {"1"}}
	if at.w.tag != "" {
		q.Set(p.tagFilter, at.w.tag)
	}
	if _, devs, err := s.c.restListAt(ctx, p.kind().path, q); err != nil || len(devs) != 1 || !at.w.gives(devs[0]) {
		return nil
	}
	s.mu.Lock()
	s.stuckOn = at
	s.mu.Unlock()
	return at.err
}

// hiddenLine is the error for what the token can't see: which, what it would do, and what to do.
func (s *Source) hiddenLine(p Profile, found []hiddenField, raws []map[string]any) error {
	product := productName(p.Product)
	var what, effects, scopes, permissions []string
	wayOut, served := true, map[string]bool{}
	for _, f := range found {
		switch {
		case len(f.devices) == 0 && f.n == 0:
			what = append(what, "the "+f.label)
		case len(f.devices) == 0:
			what = append(what, fmt.Sprintf("the %s of %s, and port49 could not find out which", f.label, p.count(f.n)))
		case f.n == 0:
			what = append(what, fmt.Sprintf("the %s of %s and maybe others", f.label, namesOf(p, f.devices)))
		default:
			what = append(what, fmt.Sprintf("the %s of %s", f.label, devicesText(p, f.devices, f.n)))
		}
		if e := f.effect(p); e == "" {
			scopes = append(scopes, f.attrs...)
		} else if !slices.Contains(effects, e) {
			effects = append(effects, e)
		}
		if !slices.Contains(permissions, f.permission) {
			permissions = append(permissions, f.permission)
		}
		// Taking out a device that is served now would be what the failed sync prevents.
		// NetBox fails the whole list over a hidden role or site, whatever the filter leaves out.
		wholeList := p.Product == "netbox" && f.empty == ""
		if !f.byFilter && f.key != "interfaces" && !wholeList {
			for _, raw := range without(p, f.wanted, s.kept(p, raws)) {
				if s.loses(p, f.wanted, raw) {
					served[str(raw["name"])] = true
				}
			}
		}
		for _, d := range f.devices {
			if _, _, as := s.inForce().served(str(d["name"]), s.addresses(p, d, d)); as != "" {
				served[str(d["name"])] = true // also under another name
			}
		}
		wayOut = wayOut && raws != nil && !wholeList && !f.byFilter && f.key != "interfaces" && len(f.devices) > 0
	}
	if len(scopes) > 0 {
		effects = append(effects, "people could lose access through policy scopes that match on "+strings.Join(scopes, " or "))
	}
	text := fmt.Sprintf("the token can't see %s. If port49 went on, %s, so this sync changed nothing. A device removed from "+
		"%s also stays in port49 until this is fixed. In %[3]s, give the token's user view permission on %[4]s",
		strings.Join(what, "; "), strings.Join(effects, ", and "), product, strings.Join(permissions, ", "))
	filter := "this source's filter"
	if p.machines {
		filter = "this source's " + p.kind().filter // its filter is for devices alone
	}
	switch {
	case wayOut && len(served) > 0:
		text += fmt.Sprintf(". port49 serves %d of them now, so don't take them out with %s", len(served), filter)
	case wayOut:
		text += ". If you can't do that now, keep these " + p.kind().many + " out with " + filter + ", for example by status"
	}
	err := &hiddenError{text + s.whyNow(p, found, raws)}
	if !p.machines && len(found) == 1 && len(found[0].devices) > 0 && found[0].key != "interfaces" && raws != nil {
		if id := keyOf(found[0].devices[0], "id"); idShape.MatchString(id) {
			s.mu.Lock()
			s.stuckOn = &stuck{w: found[0].wanted, id: id, err: err}
			s.mu.Unlock()
		}
	}
	return err
}

// effect is what publishing without f would do, "" for an attribute that only a policy's scopes read.
func (f hiddenField) effect(p Profile) string {
	switch {
	case f.byFilter:
		return "the filter would remove these " + p.kind().many
	case f.key == "interfaces" || strings.HasPrefix(f.key, "primary_ip"):
		return "logins from these addresses would be refused"
	case slices.Contains(f.attrs, "platform"):
		return "it could not serve these " + p.kind().many
	}
	return ""
}

// devicesText is n devices with the first three names in devs: "412 devices (leaf-01, leaf-02, leaf-03 and 409 more)".
func devicesText(p Profile, devs []map[string]any, n int) string {
	names := safeNames(devs)
	if len(names) == 0 {
		return p.count(n)
	}
	shown := names[:min(len(names), 3)]
	text := strings.Join(shown, ", ")
	if more := n - len(shown); more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	return p.count(n) + " (" + text + ")"
}

func namesOf(p Profile, devs []map[string]any) string {
	if names := safeNames(devs); len(names) > 0 {
		return strings.Join(names[:min(len(names), 3)], ", ")
	}
	return "one " + p.kind().one
}

// safeNames is the names in devs a line can show, sorted.
func safeNames(devs []map[string]any) []string {
	names := map[string]bool{}
	for _, d := range devs {
		if name := str(d["name"]); bundle.NameOK(name) {
			names[name] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// restListAt is what the REST list at path gives for q, and its count. Never paged: q asks for as many as it wants.
func (c *client) restListAt(ctx context.Context, path string, q url.Values) (int, []map[string]any, error) {
	var page struct {
		Count   *int             `json:"count"`
		Results []map[string]any `json:"results"`
	}
	if err := c.getJSON(ctx, c.at(path, q), &page); err != nil {
		return 0, nil, err
	}
	if page.Count == nil || *page.Count < 0 {
		return 0, nil, fmt.Errorf("GET %s gives no count", path)
	}
	return *page.Count, page.Results, nil
}

// graphqlDevice is the device or virtual machine with id over GraphQL, nil when it isn't there. limits recorded device(id). For
// virtual_machine(id) there is no recording; if a release doesn't answer it, the whole list is read again.
func (c *client) graphqlDevice(ctx context.Context, p Profile, sel selection, id string) (map[string]any, error) {
	if !idShape.MatchString(id) {
		return nil, errors.New("not an id")
	}
	if p.Product == "nautobot" {
		id = strconv.Quote(id)
	}
	body, err := json.Marshal(map[string]string{"query": fmt.Sprintf("{ %s(id: %s) { %s } }", p.kind().graphql, id, sel)})
	if err != nil {
		return nil, err
	}
	u := c.at(p.graphqlPath, nil)
	a, err := c.do(ctx, http.MethodPost, u, body, true)
	if err != nil {
		return nil, err
	}
	var r struct {
		Data map[string]map[string]any `json:"data"`
	}
	if a.status != http.StatusOK || json.Unmarshal(a.body, &r) != nil {
		return nil, fmt.Errorf("%s gave no device", what(http.MethodPost, u))
	}
	return r.Data[p.kind().graphql], nil
}
