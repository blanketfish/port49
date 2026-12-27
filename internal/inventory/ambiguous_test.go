package inventory

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

// shared is the devices as the source gives them when two places have the site's name: the site is not set, and says why.
func shared(inv admission.Inventory, names ...string) admission.Inventory {
	out := admission.Inventory{Devices: slices.Clone(inv.Devices)}
	for i, d := range out.Devices {
		if slices.Contains(names, d.Name) {
			out.Devices[i].Attributes = nil
			out.Devices[i].Ambiguous = []string{"site"}
		}
	}
	return out
}

// admitted is what port49d decides for name from the bundle the service published: it opens the document and runs the
// policy over its devices itself.
func (r *holdRig) admitted(t *testing.T, name string) admission.Resolved {
	t.Helper()
	_, inv, err := bundle.Open(r.s.Current().Raw, r.pubs())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(r.dir, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := bundle.Parse(raw, inv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	res, ok := pol.Admitted(name)
	if !ok {
		t.Fatalf("%s is not in the bundle", name)
	}
	return res
}

// A new device whose site is shared is refused by port49d, and is not given the key of its network.
func TestADeviceWithASharedSiteIsRefusedNotGivenTheKeyOfItsNetwork(t *testing.T) {
	rig := newHoldRig(t, 3)
	rig.src.inv = shared(at("room", 4), "leaf-04")
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v", res)
	}
	got := rig.admitted(t, "leaf-04")
	if got.KeyRef != "" || got.Refusal != admission.RefusedTie {
		t.Errorf("key %q, refused %q: %s", got.KeyRef, got.Refusal, got.Refused)
	}
	if rig.device(t, "leaf-04").Attributes["site"] != "" || rig.admitted(t, "leaf-01").KeyRef != "room" {
		t.Errorf("the others changed")
	}
}

// Rooms already served get a second place of their name. A device that was admitted and is refused now is no held change of key
// (it has no key to move to), so the guard is the one for every refusal: a source whose refusals pass max_removed_percent is
// refused whole and the last bundle stays, one under it is published and says which devices lost their admission.
func TestASharedSiteRefusesTheKnownDevicesOnlyWithinTheLimit(t *testing.T) {
	rig := newHoldRig(t, 8)
	base := at("room", 62)
	for i := 8; i < 60; i++ {
		base.Devices[i].Attributes = map[string]string{"site": "core"}
	}
	rig.src.inv = admission.Inventory{Devices: base.Devices[:60]}
	rig.sync(t)
	rig.later(2 * time.Hour)
	marked := func(n int, names ...string) admission.Inventory {
		inv := admission.Inventory{Devices: slices.Clone(base.Devices[:n])}
		inv.Devices[n-1].Attributes = nil
		return shared(inv, names...)
	}

	// Too many: nothing is published, the rooms keep their name, and the new device does not come in beside them.
	rig.src.inv = marked(61, "leaf-01", "leaf-02", "leaf-03", "leaf-04", "leaf-05", "leaf-06", "leaf-07", "leaf-08", "leaf-61")
	res := rig.sync(t)
	if res.Outcome != OutcomeRefused || !strings.Contains(res.Reason, "two places have the same name") {
		t.Fatalf("%s %s", res.Outcome, res.Reason)
	}
	if got := rig.device(t, "leaf-01").Attributes["site"]; got != "room" {
		t.Errorf("leaf-01 has site %q", got)
	}
	for _, d := range rig.s.Current().Inv.Devices {
		if d.Name == "leaf-61" {
			t.Errorf("the new device is in")
		}
	}

	// Undone: the source gives the rooms back.
	rig.src.inv = admission.Inventory{Devices: base.Devices[:60]}
	if res := rig.sync(t); res.Outcome == OutcomeRefused {
		t.Errorf("%s", res.Reason)
	}

	// Within the limit: the three are refused and the new one comes in marked, with no site, and port49d refuses it too.
	rig.src.inv = marked(61, "leaf-01", "leaf-02", "leaf-03", "leaf-61")
	res = rig.sync(t)
	if res.Outcome != OutcomePublished || rig.admitted(t, "leaf-01").Refusal != admission.RefusedTie ||
		rig.admitted(t, "leaf-61").Refusal != admission.RefusedTie || rig.device(t, "leaf-61").Attributes["site"] != "" ||
		rig.device(t, "leaf-09").Attributes["site"] != "core" {
		t.Errorf("%+v", res)
	}
}

// noisy is a source whose dry-run copy says a line to the log it is given when it is read, as sot.Source does for a name that two
// places share.
type noisy struct {
	*memSource
	log io.Writer
}

func (n noisy) Fetch(ctx context.Context) (admission.Inventory, error) {
	if n.log != nil {
		fmt.Fprintf(n.log, "port49-inventory: source a: the name \"dc1\" is used by 2 locations\n")
	}
	return n.memSource.Fetch(ctx)
}

func (n noisy) DryCopy(log io.Writer) Source { return noisy{n.memSource, log} }

// A dry run carries what the sources would say that is new, and a sync says nothing of it to the log of the dry run.
func TestADryRunCarriesWhatTheSourcesWouldSay(t *testing.T) {
	rig := newHoldRig(t, 3)
	rig.s.Sources = []Source{noisy{memSource: rig.src}}
	res := rig.s.Preview(context.Background())
	if !res.DryRun || len(res.SourceNotes) != 1 || res.SourceNotes[0] != `source a: the name "dc1" is used by 2 locations` {
		t.Errorf("%+v", res.SourceNotes)
	}
}
