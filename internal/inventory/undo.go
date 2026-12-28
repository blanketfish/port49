package inventory

import (
	"cmp"
	"maps"
	"slices"
	"strings"
)

// Undo is where someone can undo what waits for approval.
type Undo struct {
	// In is the sources whose edit undoes it: for a device that moved the one that gives it now, else the one that had it.
	In []string
	// Gone is the sources that port49-inventory.yaml no longer names, and Missing their devices that no source gives now. Nobody can undo
	// that in Gone. A device is kept by adding it in one of Sources, the ones that the file names.
	Gone, Missing, Sources []string
}

// WhereToUndo is where to undo what waits in r. An answer that names no Sources says of no source that it is gone.
func (r Result) WhereToUndo() Undo {
	in, gone, u := map[string]bool{}, map[string]bool{}, Undo{Sources: slices.Sorted(slices.Values(r.Sources))}
	for _, h := range r.HeldRemovals {
		if r.LeftFile(h) {
			gone[h.Source] = true
			u.Missing = append(u.Missing, h.Device)
			continue
		}
		in[cmp.Or(h.To, h.Source)] = true
	}
	for _, c := range r.Held { // the changes that wait beside the entries
		if src := r.HeldSources[c.Device]; src != "" {
			in[src] = true
		}
	}
	u.In, u.Gone = slices.Sorted(maps.Keys(in)), slices.Sorted(maps.Keys(gone))
	return u
}

// LeftFile is whether no source gives h's device and the one that had it isn't in port49-inventory.yaml any more.
func (r Result) LeftFile(h HeldRemoval) bool {
	return h.To == "" && len(r.Sources) > 0 && !slices.Contains(r.Sources, h.Source)
}

// GoneLine says of the missing devices what to do, without a full stop, "" if there are none.
func (u Undo) GoneLine() string {
	if len(u.Missing) == 0 {
		return ""
	}
	isnt, them := " isn't", "it"
	if len(u.Gone) > 1 {
		isnt = " aren't"
	}
	if len(u.Missing) > 1 {
		them = "them"
	}
	return strings.Join(u.Gone, " and ") + isnt + " in port49-inventory.yaml any more. To keep " + upTo(u.Missing, 3) + ", add " + them + " in " +
		strings.Join(u.Sources, " or ")
}
