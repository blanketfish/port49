package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"

	"github.com/blanketfish/port49/internal/fence"
)

// placeTypesName is the record, beside the published list, of the location type each source read an attribute from, such as
// {"nautobot": {"site": "Site"}}. A source that finds its type gone stops, since the site would otherwise be read as the device's own
// location, which may be a room with a site's name (spec section 10, "The site above a room"). Without the record a restart could not
// tell a Nautobot that never had the type from one whose type was just renamed.
const placeTypesName = "place_types.json"

const maxPlaceTypes = 1 << 20

// placeTypesFile is the record. Sequence is the bundle it was written for: a record for another bundle, as after a crash between the two
// writes, is not trusted. A source read in that bundle has an entry, empty when it read from no type, so a source without one is new,
// renamed or never read, and nothing is known of it.
type placeTypesFile struct {
	Sequence int64                        `json:"sequence"`
	Sources  map[string]map[string]string `json:"sources"`
}

func (s State) readPlaceTypes() (placeTypesFile, error) {
	var f placeTypesFile
	raw, err := fence.ReadNoLink(filepath.Join(s.Dir, placeTypesName), maxPlaceTypes, "record of location types")
	if err == nil {
		err = json.Unmarshal(raw, &f)
	}
	return f, err
}

// loadPlaceTypes reads the record once. It is known when read, or when it is missing and no list is published yet. Missing or unreadable
// beside a published list it is not known: a source then stops where it would otherwise guess. Called under mu.
func (s *Syncer) loadPlaceTypes(prev *Published) {
	if s.placeLoaded {
		return
	}
	s.placeLoaded = true
	f, err := s.State.readPlaceTypes()
	switch {
	case err == nil && (prev == nil || f.Sequence == prev.Doc.Sequence):
		s.placeTypes, s.placeKnown, s.placeSeq = f.Sources, true, f.Sequence
	case errors.Is(err, fs.ErrNotExist) && prev == nil && s.current.Load() == nil:
		s.placeKnown = true
	default:
		s.placeKnown = false
	}
	if s.placeTypes == nil {
		s.placeTypes = map[string]map[string]string{}
	}
}

// placeTypesOf is what the record holds for the source name, and whether the record can be trusted. Called under mu.
func (s *Syncer) placeTypesOf(name string, prev *Published) (map[string]string, bool) {
	s.loadPlaceTypes(prev)
	m, ok := s.placeTypes[name]
	if !ok && s.current.Load() != nil {
		return nil, false // a source this record doesn't name, beside a published list: new, renamed, or never read
	}
	return maps.Clone(m), s.placeKnown
}

// keepPlaceTypes writes the record when what the sources read from differs from it, or when it was not known: a sync that reached a
// list without guessing has learned it again. Called under mu, after a sync that published or changed nothing, never in a dry run.
func (s *Syncer) keepPlaceTypes() {
	s.loadPlaceTypes(nil)
	now := map[string]map[string]string{}
	for _, src := range s.Sources {
		k, ok := src.(TypeKeeper)
		if !ok {
			continue
		}
		if _, read := s.fetched[src.Name()]; !read {
			// Not read in this sync: what the record holds of it stays, and with none kept, nothing is learned.
			if !s.placeKnown {
				return
			}
			if m, ok := s.placeTypes[src.Name()]; ok {
				now[src.Name()] = m
			}
			continue
		}
		now[src.Name()] = k.TypesSeen()
	}
	var seq int64
	if cur := s.current.Load(); cur != nil {
		seq = cur.Doc.Sequence
	}
	same := s.placeKnown && s.placeSeq == seq && len(now) == len(s.placeTypes)
	for name, m := range now {
		old, ok := s.placeTypes[name]
		same = same && ok && maps.Equal(m, old)
	}
	if same {
		return
	}
	raw, err := json.Marshal(placeTypesFile{Sequence: seq, Sources: now})
	if err == nil {
		err = os.MkdirAll(s.State.Dir, 0o700)
	}
	if err == nil {
		err = WriteAtomic(s.State.Dir, placeTypesName, raw, 0o600)
	}
	if err != nil {
		if !s.placeSaid {
			s.placeSaid = true
			fmt.Fprintf(s.Log, "port49-inventory: %s in state_dir %s can't be written (%s), so a restart can't tell whether a location type went missing\n",
				placeTypesName, s.State.Dir, oneLine(err))
		}
		return
	}
	s.placeTypes, s.placeKnown, s.placeSeq, s.placeSaid = now, true, seq, false
}
