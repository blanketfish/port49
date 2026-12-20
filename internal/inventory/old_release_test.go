package inventory

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/sot"
	"github.com/blanketfish/port49/internal/sot/sottest"
)

// Decision 71: a source that answers as a release port49 does not support
// fails its sync, the log says what to do, and the last good inventory stays.
func TestAnOlderReleaseKeepsTheLastGoodInventory(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, admission.Inventory{})
	nb := sottest.New(t, "netbox-4", 20)
	rig.s.Sources = []Source{netboxSourceWith(t, rig, nb, "a", sot.Mapping{})}
	if res := rig.sync(t); res.Outcome != "published" || res.Sequence != 1 {
		t.Fatalf("the first sync: %+v", res)
	}
	held := func() string {
		var names []string
		for _, d := range rig.s.current.Load().Inv.Devices {
			names = append(names, d.Name)
		}
		return strings.Join(names, " ")
	}
	before := held()
	if strings.Count(before, "leaf-") != 20 {
		t.Fatalf("the first sync holds %q", before)
	}
	nb.Release = "3.7.8"
	if res := rig.sync(t); res.Outcome != "failed" || res.Sequence != 1 || held() != before {
		t.Fatalf("an older release: %+v, holding %q", res, held())
	}
	if want := "sync (schedule) failed; still publishing bundle 1: source a: NetBox 3.7.8 is too old. port49 supports " +
		"NetBox 4.x and Nautobot 2.x and 3.x. Upgrade NetBox, or keep its devices in an inventory file (a source of " +
		"type: file) until then"; !strings.Contains(rig.out.String(), want) {
		t.Fatalf("said %s", rig.out)
	}
	// After the upgrade the same source reads again.
	nb.Release = ""
	if res := rig.sync(t); res.Outcome != "unchanged" || held() != before {
		t.Fatalf("after the upgrade: %+v, holding %q", res, held())
	}
}
