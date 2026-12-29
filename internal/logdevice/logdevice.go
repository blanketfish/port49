// Package logdevice finds the inventory device a decision record is from. The
// log hides a secret pasted into a device's name (spec §5.8), so a record may
// hold less than the name, and two devices may read the same there.
package logdevice

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/platform"
)

// hideSecrets is slow on a name of many words, so a Finder reads each name
// once (Logged). A test counts the reads.
var hideSecrets = platform.HideSecrets

// Device is an inventory device: its name and its addresses.
type Device struct {
	Name      string
	Addresses []netip.Addr
}

// Finder finds devices by the records they are from. It is for one goroutine.
type Finder struct {
	logged map[string]string // Logged's answers so far
	names  map[string]bool
	hidden map[string][]string      // a name as the log writes it → the devices that read so
	at     map[netip.Addr][]string  // an address → the devices the inventory gives it
	moved  map[netip.Addr]time.Time // an address → its latest inventory_change
	// changed is a device's name as the log writes it → its latest
	// inventory_change that may be another device under the name.
	changed map[string]time.Time
}

// another is each kind of inventory_change after which a name may be another
// device's, or an address may. A new key_ref, transport, scope or admission
// says nothing of the kind, and a key rotation gives the whole fleet one.
var another = map[string]bool{"device_added": true, "address_added": true, "address_moved": true, "address_reused": true, "platform_changed": true}

// Logged is name as the log writes it.
func (f *Finder) Logged(name string) string {
	h, ok := f.logged[name]
	if !ok {
		h = hideSecrets(name)
		f.logged[name] = h
	}
	return h
}

// New is a Finder over devices. log is every record at hand, whatever window
// the caller reports on: an address that changed hands after a record does
// not say whose the record is.
func New(devices []Device, log []decision.Record) *Finder {
	f := &Finder{logged: map[string]string{}, names: map[string]bool{}, hidden: map[string][]string{},
		at: map[netip.Addr][]string{}, moved: map[netip.Addr]time.Time{}, changed: map[string]time.Time{}}
	has := map[string][]netip.Addr{} // a name as the log writes it → the addresses of the devices that read so
	for _, d := range devices {
		f.names[d.Name] = true
		h := f.Logged(d.Name)
		f.hidden[h] = append(f.hidden[h], d.Name)
		has[h] = append(has[h], d.Addresses...)
		for _, a := range d.Addresses {
			f.at[a.Unmap()] = append(f.at[a.Unmap()], d.Name)
		}
	}
	for _, r := range log {
		if r.Event != decision.EventInventoryChange || r.Change == nil {
			continue
		}
		if a, err := netip.ParseAddr(r.Change.Address); err == nil {
			f.change(a, r.TS)
		}
		if r.Device == nil || !another[r.Change.Kind] {
			continue
		}
		h := f.Logged(r.Device.Name)
		if r.TS.After(f.changed[h]) {
			f.changed[h] = r.TS
		}
		// A device_added names no address: each the device has is new to it.
		if r.Change.Kind == "device_added" {
			for _, a := range has[h] {
				f.change(a, r.TS)
			}
		}
	}
	return f
}

// ChangedAfter reports whether the log shows an inventory change after at
// that may have given the name, or an address, to another device. One to a
// device whose name reads the same there counts too.
func (f *Finder) ChangedAfter(name string, at time.Time) bool {
	return f.changed[f.Logged(name)].After(at)
}

func (f *Finder) change(a netip.Addr, at time.Time) {
	if a = a.Unmap(); at.After(f.moved[a]) {
		f.moved[a] = at
	}
}

// Find is the device r is from: by its name whole, then by its address among
// the devices its hidden name fits, then as the one device the name fits.
// Where none of these settles it, name is empty and among is every device it
// may be from: those the hidden name fits, then those that have its address
// now, since a device renamed since is in the log under its old name. others
// says it may be from a device outside among too, one renamed and renumbered
// since, or gone: its address changed hands after it, or is no device's. All
// are empty for a whole name no inventory device has.
func (f *Finder) Find(r decision.Record) (name string, among []string, others bool) {
	if r.Device == nil || r.Device.Name == "" {
		return "", nil, false
	}
	if f.names[r.Device.Name] {
		return r.Device.Name, nil, false
	}
	if !strings.Contains(r.Device.Name, platform.Redacted) {
		return "", nil, false // a whole name, and no device's
	}
	fits := f.hidden[r.Device.Name]
	a, err := netip.ParseAddr(r.Device.Address)
	a = a.Unmap()
	if err != nil {
		if len(fits) == 1 {
			return fits[0], nil, false
		}
		return "", fits, true
	}
	among = slices.Clone(fits)
	for _, n := range f.at[a] {
		if !slices.Contains(among, n) {
			among = append(among, n)
		}
	}
	if f.moved[a].After(r.TS) || len(f.at[a]) == 0 {
		return "", among, true
	}
	var here []string
	for _, n := range fits {
		if slices.Contains(f.at[a], n) {
			here = append(here, n)
		}
	}
	switch len(here) {
	case 0:
		return "", among, false
	case 1:
		return here[0], nil, false
	}
	return "", here, false
}
