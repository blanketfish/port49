package inventory

import (
	"context"
	"crypto/ed25519"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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

// placeBody is the record, with the bundle it is for as N: the tests restart a service that publishes again.
func placeBody(rig *syncRig) string {
	raw, _ := os.ReadFile(placeFile(rig))
	return regexp.MustCompile(`"sequence":\d+`).ReplaceAllString(string(raw), `"sequence":N`)
}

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
	if got := placeBody(rig); got != `{"sequence":N,"sources":{"a":{"site":"Site"}}}` {
		t.Fatalf("%q", got)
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
		if got := placeBody(rig); got != `{"sequence":N,"sources":{"a":{"site":"Site"}}}` {
			t.Errorf("%s: not written again: %q", name, got)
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
	if got := placeBody(rig); got != `{"sequence":N,"sources":{"a":{"site":"Site"}}}` {
		t.Errorf("a dry run wrote %q", got)
	}
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged {
		t.Fatalf("%+v", res)
	}
	if got := placeBody(rig); got != `{"sequence":N,"sources":{"a":{}}}` {
		t.Errorf("not forgotten: %q", got)
	}
}

// A source renamed in the config has no entry beside a published list, and a removed one is dropped from the record. Two sources keep
// their own entries. A record written for another bundle, as after a crash between the two writes, is not trusted either, and a dry run
// is given the same answer as the service.
func TestTheRecordOfTypesIsPerSourceAndPerBundle(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	a := &typedSource{memSource: rig.src, seen: map[string]string{"site": "Site"}}
	b := &typedSource{memSource: &memSource{name: "b", inv: admission.Inventory{}}, seen: map[string]string{}}
	rig.s.Sources = []Source{a, b}
	rig.s.Bounds["b"] = 10
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v", res)
	}
	if got := placeBody(rig); got != `{"sequence":N,"sources":{"a":{"site":"Site"},"b":{}}}` {
		t.Fatalf("two sources: %q", got)
	}

	restart := func(srcs ...Source) *Syncer {
		_, key, _ := ed25519.GenerateKey(nil)
		s := rig.syncer(key)
		s.Sources, s.State = srcs, rig.s.State
		s.Bounds["b"] = 10
		s.current.Store(rig.s.current.Load())
		return s
	}
	// The source b is named c now: nothing is known of c, and a is still known.
	c := &typedSource{memSource: &memSource{name: "c", inv: admission.Inventory{}}, seen: map[string]string{}}
	a.given, a.known, c.known = nil, nil, nil
	s := restart(a, c)
	s.Bounds["c"] = 10
	// A dry run is given what the service is given.
	s.Preview(context.Background())
	if c.known == nil || *c.known || a.known == nil || !*a.known || a.given["site"] != "Site" {
		t.Errorf("renamed: c %v, a %v %v", c.known, a.known, a.given)
	}
	s.Sync(context.Background(), "restart")
	if got := placeBody(rig); got != `{"sequence":N,"sources":{"a":{"site":"Site"},"c":{}}}` {
		t.Errorf("b removed, c learned: %q", got)
	}

	// The record is for bundle 1, and bundle 2 is in force: not trusted.
	raw, _ := os.ReadFile(placeFile(rig))
	os.WriteFile(placeFile(rig), []byte(strings.Replace(string(raw), `"sequence":1`, `"sequence":7`, 1)), 0o600)
	a.given, a.known = nil, nil
	restart(a).Preview(context.Background())
	if a.known == nil || *a.known {
		t.Errorf("a record for another bundle was taken for known: %v", a.known)
	}
}
