package bundle

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

// ConnectionChange is one device's change of key or transport, after which it can't log in until someone changes the device
// too (spec §10, decision 64). Each side is "tls", or "key" and the key_ref's name.
type ConnectionChange struct {
	Device string `json:"device"`
	From   string `json:"from"`
	To     string `json:"to"`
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

// hasConnection is whether p admits device with the connection to, as a ConnectionChange writes it.
func hasConnection(p *policy.Policy, device, to string) bool {
	r, ok := p.Admitted(device)
	return ok && r.Refused == "" && connectionOf(r) == to
}

// ConnectionChanges is each device that old and new both admit and whose key or transport is another in new, by name.
func ConnectionChanges(old, new *policy.Policy, now time.Time) []ConnectionChange {
	was, is := KeyRefsOf(old), KeyRefsOf(new)
	var out []ConnectionChange
	for _, d := range new.Devices() {
		o, ok := old.Admitted(d.Name)
		n, _ := new.Admitted(d.Name)
		if !ok || o.Refused != "" || n.Refused != "" {
			continue
		}
		if from, to := connectionOf(o), connectionOf(n); !sameConnection(was, is, from, to, now) {
			out = append(out, ConnectionChange{Device: d.Name, From: from, To: to})
		}
	}
	byDevice(out)
	return out
}

func byDevice(changes []ConnectionChange) {
	slices.SortFunc(changes, func(a, b ConnectionChange) int { return cmp.Compare(a.Device, b.Device) })
}

// SplitConnectionChanges is ConnectionChanges(old, new) split by what makes each: the policy by itself, or the inventory. base is
// new's policy over old's inventory; nil, where it does not load, makes every change the inventory's.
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
		if policys[c] || c.From != onTLS && c.To != onTLS && refuses(base, c.Device) {
			byPolicy = append(byPolicy, c)
		} else {
			byInventory = append(byInventory, c)
		}
	}
	return byPolicy, byInventory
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
	const offTLS, toTLS = "from TLS to the shared key, which is less secure", "from the shared key to TLS"
	devices := map[string][]string{}
	for _, c := range changes {
		kind := "key " + strings.TrimPrefix(c.From, "key ") + " → " + strings.TrimPrefix(c.To, "key ")
		switch {
		case c.From == onTLS:
			kind = offTLS
		case c.To == onTLS:
			kind = toTLS
		}
		devices[kind] = append(devices[kind], c.Device)
	}
	rank := map[string]int{offTLS: -1, toTLS: 1}
	kinds := slices.SortedFunc(maps.Keys(devices), func(a, b string) int {
		return cmp.Or(cmp.Compare(rank[a], rank[b]), cmp.Compare(a, b))
	})
	for i, kind := range kinds {
		kinds[i] = fmt.Sprintf("%s: %s (%s)", kind, deviceCount(len(devices[kind])), nameList(devices[kind]))
	}
	return strings.Join(kinds, "; ")
}

func deviceCount(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

// TooManyConnectionChanges says that changes are more than limit, as port49d and `port49 inventory diff` refuse them.
func TooManyConnectionChanges(changes []ConnectionChange, limit int) string {
	return fmt.Sprintf("the new inventory gives %s another shared key or transport, more than "+
		"inventory.max_connection_changes (%d): %s", deviceCount(len(changes)), limit, ChangesText(changes))
}
