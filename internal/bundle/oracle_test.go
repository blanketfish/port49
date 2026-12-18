package bundle

import (
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/blanketfish/port49/internal/policy"
)

// oracleDiff is Diff as it was before it read a Baseline (git 192bf5ea^),
// kept here so a test can ask whether the baseline path loses a field the
// policy path read: it reads the two policies directly. It follows what counts as a security change since.
func oracleDiff(old, new *policy.Policy, now time.Time) Report {
	rep := Report{From: old.Bundle, To: new.Bundle}
	before, after := byName(old.Devices()), byName(new.Devices())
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
	for _, name := range names {
		o, inOld := before[name]
		n, inNew := after[name]
		switch {
		case !inOld:
			rep.Added++
			state := oracleAdmissionState(new, name, now)
			add(Change{Kind: DeviceAdded, Device: name, Platform: n.Platform, To: state, Security: state == "admitted"})
		case !inNew:
			rep.Removed++
			add(Change{Kind: DeviceRemoved, Device: name, Platform: o.Platform})
		default:
			if o.Platform != n.Platform {
				add(Change{Kind: PlatformChanged, Device: name, Platform: n.Platform, From: o.Platform, To: n.Platform,
					Security: true})
			}
			if !maps.Equal(o.Attributes, n.Attributes) {
				add(Change{Kind: AttributesChanged, Device: name, Platform: n.Platform, From: attrs(o.Attributes),
					To: attrs(n.Attributes)})
			}
			for _, a := range minus(n.Addresses, o.Addresses) {
				add(Change{Kind: AddressAdded, Device: name, Platform: n.Platform, Address: a.String(), Security: true})
			}
			for _, a := range minus(o.Addresses, n.Addresses) {
				add(Change{Kind: AddressRemoved, Device: name, Platform: n.Platform, Address: a.String()})
			}
			ro, _ := old.Admitted(name)
			rn, _ := new.Admitted(name)
			if ot, nt := o.EffectiveTransport(), n.EffectiveTransport(); ot != nt {
				add(Change{Kind: TransportChanged, Device: name, Platform: n.Platform, From: ot, To: nt, Security: true})
			} else if ro.Refused == "" && rn.Refused == "" && ro.KeyRef != rn.KeyRef {
				add(Change{Kind: KeyRefChanged, Device: name, Platform: n.Platform, From: ro.KeyRef, To: rn.KeyRef,
					Security: true})
			}
			if so, sn := oracleAdmissionState(old, name, now), oracleAdmissionState(new, name, now); so != sn {
				add(Change{Kind: AdmissionChanged, Device: name, Platform: n.Platform, From: so, To: sn,
					Security: sn == "admitted"})
			}
		}
	}
	holder := map[netip.Addr]string{}
	for _, d := range old.Devices() {
		for _, a := range d.Addresses {
			holder[a] = d.Name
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
			}
		}
	}
	oldScopes := map[string]*policy.Scope{}
	for _, s := range old.Scopes() {
		oldScopes[s.Name] = s
	}
	access := new.AccessScopes(now)
	for _, s := range new.Scopes() {
		os, ok := oldScopes[s.Name]
		if !ok {
			continue
		}
		security := s.SecurityLog || os.SecurityLog
		for _, name := range names {
			var was, is bool
			platform := ""
			if d, ok := before[name]; ok {
				was, platform = os.Selects(d), d.Platform
			}
			if d, ok := after[name]; ok {
				is, platform = s.Selects(d), d.Platform
			}
			switch {
			case is && !was:
				c := Change{Kind: ScopeJoined, Device: name, Platform: platform, Scope: s.Name, Security: security}
				if d, ok := before[name]; !ok {
					c.NotCounted = security
				} else if access[s.Name] && !s.Selects(d) {
					c.Security, c.GivesAccess = true, !security
				}
				add(c)
			case was && !is:
				_, known := after[name]
				add(Change{Kind: ScopeLeft, Device: name, Platform: platform, Scope: s.Name, Security: security, NotCounted: security && !known})
			}
		}
	}
	rep.Changed = len(changed)
	return rep
}

func oracleAdmissionState(p *policy.Policy, name string, now time.Time) string {
	if r, _ := p.Admitted(name); r.Refused != "" && p.AdmissionAssessed() {
		return "refused"
	}
	if _, q := p.Quarantined(name, now); q {
		return "quarantined"
	}
	return "admitted"
}
