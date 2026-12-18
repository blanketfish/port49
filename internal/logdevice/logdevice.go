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

// Device is an inventory device: its name and its addresses.
type Device struct {
	Name      string
	Addresses []netip.Addr
}

// Finder finds devices by the records they are from.
type Finder struct {
	names  map[string]bool
	hidden map[string][]string      // a name as the log writes it → the devices that read so
	at     map[netip.Addr][]string  // an address → the devices the inventory gives it
	moved  map[netip.Addr]time.Time // an address → its latest inventory_change
}

// New is a Finder over devices. log is every record at hand, whatever window
// the caller reports on: an address that changed hands after a record does
// not say whose the record is.
func New(devices []Device, log []decision.Record) *Finder {
	f := &Finder{names: map[string]bool{}, hidden: map[string][]string{}, at: map[netip.Addr][]string{},
		moved: map[netip.Addr]time.Time{}}
	for _, d := range devices {
		f.names[d.Name] = true
		h := platform.HideSecrets(d.Name)
		f.hidden[h] = append(f.hidden[h], d.Name)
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
		// A device_added names no address: each the device has is new to it.
		if r.Change.Kind == "device_added" && r.Device != nil {
			h := platform.HideSecrets(r.Device.Name)
			for _, d := range devices {
				if platform.HideSecrets(d.Name) == h {
					for _, a := range d.Addresses {
						f.change(a, r.TS)
					}
				}
			}
		}
	}
	return f
}

func (f *Finder) change(a netip.Addr, at time.Time) {
	if a = a.Unmap(); at.After(f.moved[a]) {
		f.moved[a] = at
	}
}

// Find is the device r is from: by its name whole, then by its address among
// the devices its hidden name fits, then as the one device the name fits.
// Where none of these settles it, name is empty and among is every device it
// may be from, one alone where the record's address is not that device's: it
// may be from a device the inventory no longer holds. Both are empty where no
// inventory device fits.
func (f *Finder) Find(r decision.Record) (name string, among []string) {
	if r.Device == nil || r.Device.Name == "" {
		return "", nil
	}
	if f.names[r.Device.Name] {
		return r.Device.Name, nil
	}
	if !strings.Contains(r.Device.Name, platform.Redacted) {
		return "", nil // a whole name, and no device's
	}
	among = f.hidden[r.Device.Name]
	a, err := netip.ParseAddr(r.Device.NAS)
	a = a.Unmap()
	if err != nil {
		if len(among) == 1 {
			return among[0], nil
		}
		return "", among
	}
	if f.moved[a].After(r.TS) {
		return "", among
	}
	var here []string
	for _, n := range among {
		if slices.Contains(f.at[a], n) {
			here = append(here, n)
		}
	}
	switch len(here) {
	case 0:
		return "", among
	case 1:
		return here[0], nil
	}
	return "", here
}
