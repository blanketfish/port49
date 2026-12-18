package bundle

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/admission"
)

// AddressClaim is an address that belongs to Device in the inventory in force and to ClaimedBy in one that is held back or refused.
type AddressClaim struct {
	Address   string `json:"address"`
	Device    string `json:"device"`
	ClaimedBy string `json:"claimed_by"`
}

// Line is what c means.
func (c AddressClaim) Line() string {
	return fmt.Sprintf("port49 still treats whoever connects from %s as %s. The inventory says it's %s now", c.Address, c.Device, c.ClaimedBy)
}

// AddressClaims is each address that inForce has for one device and new for another, by the device that has it.
func AddressClaims(inForce, new admission.Inventory) []AddressClaim {
	holder := map[netip.Addr]string{}
	for _, d := range inForce.Devices {
		for _, a := range d.Addresses {
			holder[a] = d.Name
		}
	}
	var out []AddressClaim
	for _, d := range new.Devices {
		for _, a := range d.Addresses {
			if h := holder[a]; h != "" && h != d.Name {
				out = append(out, AddressClaim{Address: a.String(), Device: h, ClaimedBy: d.Name})
			}
		}
	}
	slices.SortFunc(out, CompareClaims)
	return out
}

// CompareClaims sorts claims by the device that has the address.
func CompareClaims(a, b AddressClaim) int {
	return strings.Compare(a.Device+"\x00"+a.Address+"\x00"+a.ClaimedBy, b.Device+"\x00"+b.Address+"\x00"+b.ClaimedBy)
}
