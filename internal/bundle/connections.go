package bundle

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

// ConnectionChange is one device's change of key, transport or address, after which it can't log in until someone changes the
// device too (spec §10, decision 64). From and To are "tls", or "key" and the key_ref's name, the same where only the address
// changes. The addresses are empty where they don't change, and otherwise the ones of each family (IPv4, IPv6) in which the device
// loses an address or gets another first one, as one text.
type ConnectionChange struct {
	Device      string `json:"device"`
	From        string `json:"from"`
	To          string `json:"to"`
	FromAddress string `json:"from_address,omitempty"`
	ToAddress   string `json:"to_address,omitempty"`
}

// readdressed is whether c changes the address.
func (c ConnectionChange) readdressed() bool { return c.FromAddress != "" || c.ToAddress != "" }

// parts is c's change of key or transport, and its change of address; ok is whether there is one.
func (c ConnectionChange) parts() (conn ConnectionChange, ok bool, address ConnectionChange, ok2 bool) {
	conn = ConnectionChange{Device: c.Device, From: c.From, To: c.To}
	address = ConnectionChange{Device: c.Device, From: c.To, To: c.To, FromAddress: c.FromAddress, ToAddress: c.ToAddress}
	return conn, c.From != c.To, address, c.readdressed()
}

// Text is what c changes: "key a → key b", "address 10.0.0.1 → 10.0.0.2", or both.
func (c ConnectionChange) Text() string {
	var out []string
	if c.From != c.To {
		out = append(out, c.From+" → "+c.To)
	}
	if c.readdressed() {
		out = append(out, "address "+cmp.Or(c.FromAddress, "none")+" → "+cmp.Or(c.ToAddress, "none"))
	}
	return strings.Join(out, ", ")
}

// JoinConnectionChanges is changes with one entry for each device, by name: the policy's change of its key and the inventory's
// change of its address are two.
func JoinConnectionChanges(changes []ConnectionChange) []ConnectionChange {
	at := map[string]int{}
	var out []ConnectionChange
	for _, c := range changes {
		i, ok := at[c.Device]
		if !ok {
			at[c.Device] = len(out)
			out = append(out, c)
			continue
		}
		if c.From != c.To {
			out[i].From, out[i].To = c.From, c.To
		}
		if c.readdressed() {
			out[i].FromAddress, out[i].ToAddress = c.FromAddress, c.ToAddress
		}
	}
	byDevice(out)
	return out
}

// Readdressed is the change of device from old to new with every address in it, for one that is held because another held device has
// one of its new addresses. c is its change, the zero value for a device without one, and then both sides have the key or transport
// that p gives it. A c that changes the address already is kept.
func Readdressed(c ConnectionChange, p *policy.Policy, device string, old, new []netip.Addr) ConnectionChange {
	if c.Device == "" {
		c.Device = device
		if r, ok := p.Admitted(device); ok && r.Refused == "" {
			c.From = connectionOf(r)
			c.To = c.From
		}
	}
	if !c.readdressed() {
		c.FromAddress, c.ToAddress = AddressList(old), AddressList(new)
	}
	return c
}

// MovesAddress is whether c changes the address, and MovesKey whether it changes the key or the transport.
func (c ConnectionChange) MovesAddress() bool { return c.readdressed() }
func (c ConnectionChange) MovesKey() bool     { return c.From != c.To }

// Leaves is whether the device had address before c and doesn't after it.
func (c ConnectionChange) Leaves(address string) bool {
	return slices.Contains(strings.Split(c.FromAddress, ", "), address) && !slices.Contains(strings.Split(c.ToAddress, ", "), address)
}

// AddressList is addresses as a ConnectionChange writes them.
func AddressList(addresses []netip.Addr) string {
	texts := make([]string, len(addresses))
	for i, a := range slices.SortedFunc(slices.Values(addresses), netip.Addr.Compare) {
		texts[i] = a.String()
	}
	return strings.Join(texts, ", ")
}

func ofFamily(addresses []netip.Addr, v4 bool) []netip.Addr {
	return slices.DeleteFunc(slices.Clone(addresses), func(a netip.Addr) bool { return a.Is4() != v4 })
}

// movedAddress is the addresses of each family in which a device loses an address, or gets another first address: before and after. The
// first address is the lowest one, which is the first of the signed list and the one the broker sends with a token. The same addresses in
// another order are no change. A device left with no address at all is no change here: max_removed_percent counts it (Unaddressed), and a
// device that had none gets its first.
func movedAddress(old, new []netip.Addr) (from, to string) {
	if len(old) == 0 || len(new) == 0 || AddressList(old) == AddressList(new) {
		return "", ""
	}
	old, new = slices.SortedFunc(slices.Values(old), netip.Addr.Compare), slices.SortedFunc(slices.Values(new), netip.Addr.Compare)
	first := new[0]
	sent := old[0] != first
	var was, is []netip.Addr
	for _, v4 := range []bool{true, false} {
		o, n := ofFamily(old, v4), ofFamily(new, v4)
		lost := slices.ContainsFunc(o, func(a netip.Addr) bool { return !slices.Contains(n, a) })
		if lost || sent && slices.Contains(n, first) {
			was, is = append(was, o...), append(is, n...)
		}
	}
	return AddressList(was), AddressList(is)
}

// Strands is whether c leaves the device with none of the addresses it had in some family: its logins from there stop. A device that
// keeps one address of each family it had, and loses another or gets a new first one, goes on working.
func (c ConnectionChange) Strands() bool {
	to := strings.Split(c.ToAddress, ", ")
	for _, v4 := range []bool{true, false} {
		had, kept := false, false
		for _, text := range strings.Split(c.FromAddress, ", ") {
			if a, err := netip.ParseAddr(text); err == nil && a.Is4() == v4 {
				had, kept = true, kept || slices.Contains(to, text)
			}
		}
		if had && !kept {
			return true
		}
	}
	return false
}

// Stops is whether c takes logins away: another key or transport, or an address that the device has none of any more.
func (c ConnectionChange) Stops() bool { return c.MovesKey() || c.Strands() }

// Stopping is the changes of changes that take logins away, and Others the rest: a device that loses one of its addresses, or gets another
// first one, and keeps working.
func Stopping(changes []ConnectionChange) (stopping, others []ConnectionChange) {
	for _, c := range changes {
		if c.Stops() {
			stopping = append(stopping, c)
		} else {
			others = append(others, c)
		}
	}
	return stopping, others
}

// hasAddresses is whether addresses are as c says they are after it, in the families c names.
func (c ConnectionChange) hasAddresses(addresses []netip.Addr) bool {
	var is []netip.Addr
	for _, v4 := range []bool{true, false} {
		if named := func(a string) bool { x, err := netip.ParseAddr(a); return err == nil && x.Is4() == v4 }; slices.ContainsFunc(
			slices.Concat(strings.Split(c.FromAddress, ", "), strings.Split(c.ToAddress, ", ")), named) {
			is = append(is, ofFamily(addresses, v4)...)
		}
	}
	return AddressList(is) == c.ToAddress
}

const onTLS = "tls"

// connectionOf is how port49d speaks to r's device.
func connectionOf(r admission.Resolved) string {
	if r.Device.EffectiveTransport() == admission.TransportTLS {
		return onTLS
	}
	return "key " + r.KeyRef
}

// sameConnection is whether a device that logs in with the connection from, under was, logs in with to, under is: the same
// one, or a key set that admits every key from admits, by the same reference. Nothing here reads a secret.
func sameConnection(was, is map[string]KeyRefs, from, to string, now time.Time) bool {
	if from == to {
		return true
	}
	old, ok := was[strings.TrimPrefix(from, "key ")]
	new, ok2 := is[strings.TrimPrefix(to, "key ")]
	return from != onTLS && to != onTLS && ok && ok2 && new.covers(old, now)
}

// inForce is whether p admits c's device with what c changed it to.
func (c ConnectionChange) inForce(p *policy.Policy) bool {
	r, ok := p.Admitted(c.Device)
	return ok && r.Refused == "" && connectionOf(r) == c.To && (!c.readdressed() || c.hasAddresses(r.Device.Addresses))
}

// ConnectionChanges is each device that old and new both admit and whose key, transport or address is another in new, by name.
func ConnectionChanges(old, new *policy.Policy, now time.Time) []ConnectionChange {
	was, is := KeyRefsOf(old), KeyRefsOf(new)
	var out []ConnectionChange
	for _, d := range new.Devices() {
		o, ok := old.Admitted(d.Name)
		n, _ := new.Admitted(d.Name)
		if !ok || o.Refused != "" || n.Refused != "" {
			continue
		}
		if c, ok := connectionChange(was, is, d.Name, connectionOf(o), connectionOf(n), o.Device.Addresses, d.Addresses, now); ok {
			out = append(out, c)
		}
	}
	byDevice(out)
	return out
}

// connectionChange is what changes for device between its connection and addresses before and after; ok is whether anything does.
func connectionChange(was, is map[string]KeyRefs, device, from, to string, old, new []netip.Addr, now time.Time) (ConnectionChange, bool) {
	c := ConnectionChange{Device: device, From: from, To: to}
	same := sameConnection(was, is, from, to, now)
	if same {
		c.From = to
	}
	c.FromAddress, c.ToAddress = movedAddress(old, new)
	return c, !same || c.readdressed()
}

func byDevice(changes []ConnectionChange) {
	slices.SortFunc(changes, func(a, b ConnectionChange) int { return cmp.Compare(a.Device, b.Device) })
}

// SplitConnectionChanges is ConnectionChanges(old, new) split by what makes each: the policy by itself, or the inventory. base is
// new's policy over old's inventory; nil, where it does not load, makes every change the inventory's. A change of address is always
// the inventory's, so a device can be in both.
func SplitConnectionChanges(old, base, new *policy.Policy, now time.Time) (byPolicy, byInventory []ConnectionChange) {
	changes := ConnectionChanges(old, new, now)
	if base == nil || len(changes) == 0 {
		return nil, changes
	}
	policys := map[ConnectionChange]bool{}
	for _, c := range ConnectionChanges(old, base, now) {
		policys[c] = true
	}
	for _, c := range changes {
		// Refused over the old inventory, a device has its new key because of the policy, and the service counted nothing for it.
		conn, _, _, _ := c.parts()
		byPolicy, byInventory = split(byPolicy, byInventory, c, policys[conn] || refuses(base, c.Device))
	}
	return byPolicy, byInventory
}

// split adds c to the changes of the policy and of the inventory. made is whether the policy made its change of key.
func split(byPolicy, byInventory []ConnectionChange, c ConnectionChange, made bool) ([]ConnectionChange, []ConnectionChange) {
	conn, rekeyed, address, moved := c.parts()
	if !rekeyed || !made || c.From == onTLS || c.To == onTLS {
		return byPolicy, append(byInventory, c)
	}
	if moved {
		byInventory = append(byInventory, address)
	}
	return append(byPolicy, conn), byInventory
}

// refuses is whether p knows device and doesn't admit it.
func refuses(p *policy.Policy, device string) bool {
	r, ok := p.Admitted(device)
	return ok && r.Refused != ""
}

// ChangeID names a list of changes, which is sorted.
func ChangeID(changes []ConnectionChange) string {
	raw, _ := json.Marshal(changes)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// ChangesText is changes by kind, the moves off TLS first, since they weaken security.
func ChangesText(changes []ConnectionChange) string {
	const offTLS, toTLS, readdressed = "from TLS to the TACACS+ key, which is less secure", "from the TACACS+ key to TLS", "another address"
	devices := map[string][]string{}
	for _, c := range changes {
		kind := "key " + strings.TrimPrefix(c.From, "key ") + " → " + strings.TrimPrefix(c.To, "key ")
		switch {
		case c.From == onTLS:
			kind = offTLS
		case c.To == onTLS:
			kind = toTLS
		}
		if c.From != c.To {
			devices[kind] = append(devices[kind], c.Device)
		}
		if c.readdressed() {
			devices[readdressed] = append(devices[readdressed], c.Device)
		}
	}
	rank := map[string]int{offTLS: -1, toTLS: 1, readdressed: 2}
	kinds := slices.SortedFunc(maps.Keys(devices), func(a, b string) int {
		return cmp.Or(cmp.Compare(rank[a], rank[b]), cmp.Compare(a, b))
	})
	for i, kind := range kinds {
		kinds[i] = fmt.Sprintf("%s: %s (%s)", kind, deviceCount(len(devices[kind])), nameList(devices[kind]))
	}
	return strings.Join(kinds, "; ")
}

// DeviceCount is "1 device" or "n devices".
func DeviceCount(n int) string { return deviceCount(n) }

func deviceCount(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

// TooManyConnectionChanges says that changes are more than limit, as port49d and `port49 inventory diff` refuse them.
func TooManyConnectionChanges(changes []ConnectionChange, limit int) string {
	return fmt.Sprintf("the new inventory gives %s another TACACS+ key, transport or address, more than "+
		"inventory.max_connection_changes (%d): %s", deviceCount(len(changes)), limit, ChangesText(changes))
}
