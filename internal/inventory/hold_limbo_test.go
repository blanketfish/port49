package inventory

// A list that nobody approves: what the service holds, says and serves two hours, and a day, later.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestTenHeldDevicesTwoHoursLater(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.withAddresses(10, func(i int) []string { return []string{addr("10.0.0", i), addr("10.9.0", i)} })
	rig.sync(t)
	rig.later(48 * time.Hour)
	rig.withAddresses(10, func(i int) []string { return []string{addr("10.9.0", i)} })
	res := rig.sync(t)
	t.Logf("the first address is removed from 10: outcome=%s held=%d id=%s; leaf-01 at %v", res.Outcome, len(res.Held), res.HeldID, rig.device(t, "leaf-01").Addresses)
	id := res.HeldID
	for _, d := range []time.Duration{2 * time.Hour, 10 * time.Minute, 26 * time.Hour} {
		rig.later(d)
		rig.out.Reset()
		res = rig.sync(t)
		_, known := rig.s.Waiting(id)
		said := "nothing"
		if s := strings.TrimSpace(rig.out.String()); s != "" {
			said = s
		}
		if len(said) > 260 {
			said = said[:260] + "..."
		}
		t.Logf("%s later: outcome=%s held=%d entries=%d id=%q; leaf-01 at %v; the source wants [10.9.0.1]; state names %d held devices; gauge devices_held=%v; "+
			"the first ID can be approved: %v; the log says: %s", d, res.Outcome, len(res.Held), len(res.HeldRemovals), res.HeldID,
			rig.device(t, "leaf-01").Addresses, len(rig.s.changes.Held), testutil.ToFloat64(rig.s.Metrics.DevicesHeld), known, said)
		if len(res.Held) != 10 || res.HeldID != id || !known {
			t.Errorf("%s later the list is not the one that was shown", d)
		}
	}
	pre := rig.s.Preview(context.Background())
	t.Logf("a dry run now: outcome=%s held=%d id=%q", pre.Outcome, len(pre.Held), pre.HeldID)
}
