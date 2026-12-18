package bundle

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

// BaselineVersion is the version a kept baseline carries. A file of any other
// version is passed over, never half-read.
const BaselineVersion = 1

// Baseline is exactly what Diff reads of a bundle, as data: what a process
// keeps of the bundle it last had in force, so a start can be compared with it
// (#86). Nothing in it is a secret, a token or a policy body.
type Baseline struct {
	Version  int              `json:"version"`
	Bundle   string           `json:"bundle"`
	Assessed bool             `json:"admission_assessed"` // policy.AdmissionAssessed()
	Devices  []BaselineDevice `json:"devices"`            // by name
	Scopes   []BaselineScope  `json:"scopes"`             // by name
	// What a start needs to judge changes of keys as a reload does (spec §10, decision 65): the key sets' secret_refs, the
	// policy's acknowledge: entries for keys, and the keys that may come back. Not read by Diff.
	KeySets    map[string]KeyRefs      `json:"key_sets,omitempty"`
	KeyAcks    []policy.Acknowledgment `json:"key_acknowledgments,omitempty"`
	KeysBefore KeysBefore              `json:"keys_before,omitempty"`
	AtStart    UnconfirmedChanges      `json:"start_changes,omitzero"`
	Undone     UnconfirmedChanges      `json:"undone_changes,omitzero"`
	Policy     string                  `json:"policy,omitempty"` // the policy file's sha256
}

// sameRecord is whether the inventory has the same record for d as it had for o.
func (o BaselineDevice) sameRecord(d admission.Device) bool {
	return o.Platform == d.Platform && o.Transport == d.EffectiveTransport() && slices.Equal(o.Addresses, d.Addresses) &&
		maps.Equal(o.Attributes, d.Attributes)
}

// BaselineDevice is one inventory device as Diff reads it.
type BaselineDevice struct {
	Name       string            `json:"name"`
	Platform   string            `json:"platform"`
	Addresses  []netip.Addr      `json:"addresses"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Transport  string            `json:"transport"`         // EffectiveTransport()
	KeyRef     string            `json:"key_ref,omitempty"` // Admitted(name).KeyRef
	Refused    string            `json:"refused,omitempty"` // Admitted(name).Refused
	Quarantine []QuarantineSpan  `json:"quarantine,omitempty"`
}

// QuarantineSpan is one of a device's quarantine entries, current or
// scheduled when the baseline was taken.
type QuarantineSpan struct {
	From    time.Time `json:"from"`
	Until   time.Time `json:"until,omitzero"`
	Lapsing bool      `json:"lapsing,omitempty"`
}

// current is policy.QuarantineEntry.Current over a span.
func (s QuarantineSpan) current(now time.Time) bool {
	return (!s.Lapsing || !now.Before(s.From)) && (s.Until.IsZero() || now.Before(s.Until))
}

// BaselineScope is one scope and the devices it selected.
type BaselineScope struct {
	Name        string   `json:"name"`
	SecurityLog bool     `json:"security_log"`
	Selects     []string `json:"selects"` // device names, sorted
}

// BaselineOf is what Diff reads of p at now.
func BaselineOf(p *policy.Policy, now time.Time) Baseline {
	devices := p.Devices()
	b := Baseline{Version: BaselineVersion, Bundle: p.Bundle, Assessed: p.AdmissionAssessed(),
		Devices: make([]BaselineDevice, 0, len(devices)), Scopes: []BaselineScope{}, KeySets: KeyRefsOf(p), KeyAcks: KeyAcks(p), Policy: p.Source}
	spans := map[string][]QuarantineSpan{}
	for _, q := range p.Quarantines(now) {
		for _, e := range q.Entries {
			spans[q.Device] = append(spans[q.Device], QuarantineSpan{From: e.From, Until: e.Until, Lapsing: e.Lapsing != ""})
		}
	}
	for _, d := range devices {
		r, _ := p.Admitted(d.Name)
		b.Devices = append(b.Devices, BaselineDevice{Name: d.Name, Platform: d.Platform, Addresses: d.Addresses,
			Attributes: d.Attributes, Transport: d.EffectiveTransport(), KeyRef: r.KeyRef, Refused: r.Refused,
			Quarantine: spans[d.Name]})
	}
	slices.SortFunc(b.Devices, func(x, y BaselineDevice) int { return strings.Compare(x.Name, y.Name) })
	for _, s := range p.Scopes() {
		bs := BaselineScope{Name: s.Name, SecurityLog: s.SecurityLog, Selects: []string{}}
		for _, d := range devices {
			if s.Selects(d) {
				bs.Selects = append(bs.Selects, d.Name)
			}
		}
		slices.Sort(bs.Selects)
		b.Scopes = append(b.Scopes, bs)
	}
	slices.SortFunc(b.Scopes, func(x, y BaselineScope) int { return strings.Compare(x.Name, y.Name) })
	return b
}

// DiffFrom compares a kept baseline with new, as a swap compares two
// bundles: the same Report, so a start and a swap share one path.
func DiffFrom(old Baseline, new *policy.Policy, now time.Time) Report {
	return DiffBaselines(old, BaselineOf(new, now), now)
}
