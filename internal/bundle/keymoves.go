package bundle

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/policy"
)

// KeyMove is the devices that an edit of the policy alone moves from one shared key to another (spec §12, "Acknowledging a
// move to another key").
type KeyMove struct {
	From, To string // key_refs
	Changes  []ConnectionChange
	// Ack is the new policy's entry for the pair, nil for none. It lets the move through only if Covers.
	Ack *policy.Acknowledgment
	// Seen is whether the policy before had the same entry already, so it doesn't count for this edit.
	Seen bool
}

// KeyAcks is p's acknowledge: entries for a move to another key.
func KeyAcks(p *policy.Policy) []policy.Acknowledgment {
	return slices.DeleteFunc(slices.Clone(p.Acknowledgments()), func(a policy.Acknowledgment) bool { return a.KeyFrom == "" })
}

// Covers is whether the entry lets the move through: it is new in this edit, and for enough devices.
func (m KeyMove) Covers() bool { return m.Ack != nil && !m.Seen && len(m.Changes) <= m.Ack.Devices }

// Text is m's keys and devices.
func (m KeyMove) Text() string {
	names := make([]string, len(m.Changes))
	for i, c := range m.Changes {
		names[i] = c.Device
	}
	return fmt.Sprintf("%s → %s (%s)", m.From, m.To, nameList(names))
}

// KeyMoves sorts changes, which the policy new makes, by pair of keys. seen is the entries of the policy before it.
func KeyMoves(changes []ConnectionChange, new *policy.Policy, seen []policy.Acknowledgment) []KeyMove {
	var moves []KeyMove
	for _, c := range changes {
		from, to := strings.TrimPrefix(c.From, "key "), strings.TrimPrefix(c.To, "key ")
		i := slices.IndexFunc(moves, func(m KeyMove) bool { return m.From == from && m.To == to })
		if i < 0 {
			i = len(moves)
			m := KeyMove{From: from, To: to}
			for _, a := range new.Acknowledgments() {
				if a.KeyFrom == from && a.KeyTo == to {
					m.Ack, m.Seen = &a, slices.Contains(seen, a)
				}
			}
			moves = append(moves, m)
		}
		moves[i].Changes = append(moves[i].Changes, c)
	}
	slices.SortFunc(moves, func(a, b KeyMove) int {
		return strings.Compare(a.From+"\x00"+a.To, b.From+"\x00"+b.To)
	})
	return moves
}

// Uncovered is the changes of moves that no entry lets through, by device.
func Uncovered(moves []KeyMove) []ConnectionChange {
	var out []ConnectionChange
	for _, m := range moves {
		if !m.Covers() {
			out = append(out, m.Changes...)
		}
	}
	byDevice(out)
	return out
}

// Entry is the acknowledge: entry for m.
func (m KeyMove) Entry() string {
	return fmt.Sprintf("{key_from: %s, key_to: %s, devices: %d, reason: \"...\"}", m.From, m.To, len(m.Changes))
}

// Remedy is how the author lets m through, or why its entry doesn't.
func (m KeyMove) Remedy() string {
	switch {
	case m.Ack == nil:
		return fmt.Sprintf("If it is meant, add %s under acknowledge: in the same edit", m.Entry())
	case m.Seen:
		return fmt.Sprintf("The entry for %s → %s under acknowledge: is already in the policy before this edit, so it doesn't count. "+
			"If the move is meant, change the entry, for example its reason, in the same edit", m.From, m.To)
	}
	return fmt.Sprintf("The entry for %s → %s under acknowledge: covers %s, and this moves %d. If that is meant, raise its devices to %d",
		m.From, m.To, deviceCount(m.Ack.Devices), len(m.Changes), len(m.Changes))
}

// DroppedVersion is a key set whose current version a policy edit takes away at once, and how many devices use the set.
type DroppedVersion struct {
	KeyRef  string
	Version int
	Devices int
}

// DroppedVersions is each key set that old and new both have, whose current version in old no longer admits a device in new.
// Such an edit is right after a leak, so it is shown and never counted.
func DroppedVersions(old, new *policy.Policy, now time.Time) []DroppedVersion {
	is := new.KeySets()
	var out []DroppedVersion
	for ref, was := range old.KeySets() {
		set, ok := is[ref]
		if !ok || keyRefsOf(set).has(was.Current.SecretRef, now) {
			continue
		}
		n := 0
		for _, d := range new.Devices() {
			o, ok := old.Admitted(d.Name)
			r, _ := new.Admitted(d.Name)
			if ok && connectionOf(o) == "key "+ref && connectionOf(r) == "key "+ref && o.Refused == "" && r.Refused == "" {
				n++
			}
		}
		if n > 0 {
			out = append(out, DroppedVersion{KeyRef: ref, Version: was.Current.Version, Devices: n})
		}
	}
	slices.SortFunc(out, func(a, b DroppedVersion) int { return strings.Compare(a.KeyRef, b.KeyRef) })
	return out
}
