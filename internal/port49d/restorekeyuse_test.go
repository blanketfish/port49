package port49d

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/keystatus"
	"github.com/blanketfish/port49/internal/store"
)

// After a restore the records of which key version each device used are the
// snapshot's, not the fleet's: they are deleted with the unspent tokens, every
// device is "not seen" until its next login, and the port49d records stay so
// the servers are still known.
func TestARestoreForgetsWhichKeyDevicesUsed(t *testing.T) {
	g := newPurgeRig(t)
	addr := netip.MustParseAddr("192.0.2.1")
	now := time.Now()
	if err := g.bs.raw.PutKeyUses(g.ctx, []store.KeyUse{{Device: "leaf-01", KeyRef: "prod", Version: 3, Server: "aaa-1",
		Addr: addr, At: now.Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.bs.raw.PutKeyReporter(g.ctx, store.KeyReporter{Server: "aaa-1", At: now, Started: now}); err != nil {
		t.Fatal(err)
	}
	// a purge cut short leaves them: it is owed again, and made then
	cut := &failsPurgeOnce{Store: g.bs.st}
	read, err := g.bs.raw.Witness(g.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.runner("runner-a", openWitness(t.TempDir()+"/w0", "/port49/", g.out), cut).purgeRestored(g.ctx, "a restore was found", read); err == nil {
		t.Fatal("the cut-short purge reported nothing")
	}
	if us, _, _ := g.bs.raw.KeyUses(g.ctx); len(us) != 1 {
		t.Fatalf("a purge cut short deleted the records: %+v", us)
	}
	before := len(g.out.String())
	if err := g.runner("runner-a", openWitness(t.TempDir()+"/w", "/port49/", g.out), g.bs.st).
		purgeRestored(g.ctx, "a restore was found", read); err != nil {
		t.Fatal(err)
	}
	us, rs, err := g.bs.raw.KeyUses(g.ctx)
	if err != nil || len(us) != 0 || len(rs) != 1 {
		t.Fatalf("after the purge: %+v %+v %v", us, rs, err)
	}
	if want := "; " + keyUseForgotten; !strings.Contains(g.out.String()[before:], want) {
		t.Fatalf("the purge line does not say it:\n%s", g.out.String()[before:])
	}
	st := keystatus.Count(keystatus.Input{
		Devices: []keystatus.Device{{Name: "leaf-01", KeyRef: "prod", Addresses: []netip.Addr{addr}}},
		Keys:    []keystatus.Key{{Ref: "prod", Versions: []keystatus.Version{{Number: 3, State: "current"}}}},
		Uses:    us, Reporters: rs, Now: now})
	if d := st.Devices[0]; d.State != "not_seen" {
		t.Fatalf("%+v", d)
	}
}
