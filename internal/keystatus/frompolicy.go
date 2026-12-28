package keystatus

import (
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
)

// KeysOf is each key's versions in the roles they hold at now.
func KeysOf(sets map[string]keyset.Set, now time.Time) []Key {
	var out []Key
	for _, ref := range keyset.Sorted(sets) {
		ks := sets[ref]
		k := Key{Ref: ref, Versions: []Version{{Number: ks.Current.Version, State: "current"}}}
		for _, v := range ks.Accept {
			state := "accept"
			if !v.RetireAt.IsZero() && !now.Before(v.RetireAt) {
				state = "retired"
			}
			k.Versions = append(k.Versions, Version{Number: v.Version, State: state, RetireAt: v.RetireAt})
		}
		for _, v := range ks.Retired {
			k.Versions = append(k.Versions, Version{Number: v.Version, State: "retired"})
		}
		out = append(out, k)
	}
	return out
}

// FromPolicy is what a report reads from the policy and inventory in force: the
// devices that have a key (devices), those on TLS, which have none to phase
// out (tls), and each key's versions. A device port49d refuses or has in
// quarantine says why in Refused, with what the policy hides redacted: the
// reason may quote a key group.
func FromPolicy(p *policy.Policy, now time.Time) (devices, tls []Device, keys []Key) {
	rules, values := p.Redactions(), p.HiddenValues()
	for _, d := range p.Devices() {
		r, _ := p.Admitted(d.Name)
		why := r.Refused
		// A quarantined device's connection is closed unread too (§10).
		if cause, bad := p.Quarantined(d.Name, now); bad && why == "" {
			why = "quarantined: " + cause
			if d.Platform == "" {
				why = "has no platform in the inventory"
			}
		}
		why = platform.RedactValues(values, platform.RedactQuoted(rules, why))
		if d.EffectiveTransport() == admission.TransportTLS {
			tls = append(tls, Device{Name: d.Name, Addresses: d.Addresses, Refused: why})
			continue // no key to phase out (decision 50 ruling 3)
		}
		devices = append(devices, Device{Name: d.Name, KeyRef: r.KeyRef, Addresses: d.Addresses, Refused: why})
	}
	return devices, tls, KeysOf(p.KeySets(), now)
}
