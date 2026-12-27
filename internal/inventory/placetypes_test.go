package inventory

import (
	"context"
	"crypto/ed25519"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
)

// typedSource is a source that reads its site from a location type: it is given what the service kept, and says what it read.
type typedSource struct {
	*memSource
	seen  map[string]string // what it read
	given map[string]string
	known *bool
}

func (t *typedSource) SiteTypes(seen map[string]string, known bool) {
	t.given, t.known = maps.Clone(seen), &known
}
func (t *typedSource) TypesSeen() map[string]string { return maps.Clone(t.seen) }
func (t *typedSource) Fetch(ctx context.Context) (admission.Inventory, error) {
	return t.memSource.Fetch(ctx)
}

func placeFile(rig *syncRig) string { return filepath.Join(rig.dir, "state", placeTypesName) }

// The service keeps, with the published list, the type each source read its site from, and gives it back after a restart. A lost or
// unreadable record is not known, and a first install, with no list, has nothing to lose.
func TestTheTypeASiteWasReadFromSurvivesARestart(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	src := &typedSource{memSource: rig.src, seen: map[string]string{"site": "Site"}}
	rig.s.Sources = []Source{src}
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v", res)
	}
	if src.known == nil || !*src.known || len(src.given) != 0 {
		t.Errorf("a first install has nothing to lose: %v %v", src.known, src.given)
	}
	raw, err := os.ReadFile(placeFile(rig))
	if err != nil || string(raw) != `{"sources":{"a":{"site":"Site"}}}` {
		t.Fatalf("%q, %v", raw, err)
	}

	// A restart: what was kept is given before the read.
	_, key, _ := ed25519.GenerateKey(nil)
	again := rig.syncer(key)
	again.Sources = []Source{src}
	again.State = rig.s.State
	src.given, src.known = nil, nil
	if res := again.Sync(context.Background(), "restart"); res.Outcome == OutcomeFailed {
		t.Fatalf("%+v", res)
	}
	if src.known == nil || !*src.known || src.given["site"] != "Site" {
		t.Errorf("after a restart: %v %v", src.known, src.given)
	}

	// The record is lost beside a published list, or can't be read: not known.
	for name, damage := range map[string]func(){
		"missing":    func() { os.Remove(placeFile(rig)) },
		"unreadable": func() { os.WriteFile(placeFile(rig), []byte("{not json"), 0o600) },
	} {
		damage()
		lost := rig.syncer(key)
		lost.Sources, lost.State = []Source{src}, rig.s.State
		lost.current.Store(rig.s.current.Load())
		src.given, src.known = nil, nil
		lost.Sync(context.Background(), "restart")
		if src.known == nil || *src.known {
			t.Errorf("%s: the record was taken for known: %v", name, src.known)
		}
		// A sync that reads without guessing learns it again.
		raw, err := os.ReadFile(placeFile(rig))
		if err != nil || string(raw) != `{"sources":{"a":{"site":"Site"}}}` {
			t.Errorf("%s: not written again: %q, %v", name, raw, err)
		}
	}
}

// What the source reads is kept when it changes, and forgotten when it reads from no type any more. A dry run writes nothing.
func TestTheRecordOfTypesFollowsTheSource(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	src := &typedSource{memSource: rig.src, seen: map[string]string{"site": "Site"}}
	rig.s.Sources = []Source{src}
	rig.sync(t)
	src.seen = map[string]string{}
	rig.s.Preview(context.Background())
	if raw, _ := os.ReadFile(placeFile(rig)); string(raw) != `{"sources":{"a":{"site":"Site"}}}` {
		t.Errorf("a dry run wrote %q", raw)
	}
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged {
		t.Fatalf("%+v", res)
	}
	if raw, _ := os.ReadFile(placeFile(rig)); string(raw) != `{"sources":{}}` {
		t.Errorf("not forgotten: %q", raw)
	}
}
