package port49d

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/keystatus"
	"github.com/blanketfish/port49/internal/keyuse"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

// e2eClock is the one clock every part of the path reads, moved by the test.
type e2eClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *e2eClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *e2eClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var (
	e2eD1 = netip.MustParseAddr("192.0.2.1")
	e2eD2 = netip.MustParseAddr("192.0.2.2")
)

// answerOf is what the broker's handler does with the store, the policy in
// force and the clock: read both kinds of record, then count.
func answerOf(t *testing.T, s store.KeyUses, now time.Time, versions []keystatus.Version, inMemory bool) api.KeyStatus {
	t.Helper()
	us, rs, err := s.KeyUses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return keystatus.Count(keystatus.Input{
		Devices: []keystatus.Device{{Name: "leaf-01", KeyRef: "prod", Addresses: []netip.Addr{e2eD1}},
			{Name: "leaf-02", KeyRef: "prod", Addresses: []netip.Addr{e2eD2}}},
		Keys: []keystatus.Key{{Ref: "prod", Versions: versions}},
		Uses: us, Reporters: rs, Now: now, InMemory: inMemory})
}

func oldVersion(t *testing.T, st api.KeyStatus, n int) api.KeyVersion {
	t.Helper()
	for _, v := range st.Keys[0].Versions {
		if v.Version == n {
			return v
		}
	}
	t.Fatalf("no version %d in %+v", n, st.Keys[0].Versions)
	return api.KeyVersion{}
}

// The whole path, on a real etcd: two port49d servers write, a broker reads,
// and the answer follows a rotation to "can go", survives a crash and clean
// restarts, drops a version that left the policy, and starts over after a
// restore.
func TestAKeyRotationIsFollowedFromLoginToAnswer(t *testing.T) {
	g := newPurgeRig(t)
	ctx := g.ctx
	raw := g.bs.raw
	clk := &e2eClock{t: time.Now().Truncate(time.Second)}
	v2 := []keystatus.Version{{Number: 2, State: "current"}}
	v3 := []keystatus.Version{{Number: 3, State: "current"}, {Number: 2, State: "accept"}}
	tr1 := keyuse.New("aaa-1", clk.Now)
	tr2 := keyuse.New("aaa-2", clk.Now)
	save := func(trs ...*keyuse.Tracker) {
		t.Helper()
		for _, tr := range trs {
			if err := tr.Save(ctx, raw); err != nil {
				t.Fatal(err)
			}
		}
	}

	// 1. Version 2 is current: both devices log in, one at each server.
	tr1.Mark("leaf-01", "prod", 2, e2eD1)
	tr2.Mark("leaf-02", "prod", 2, e2eD2)
	save(tr1, tr2)
	st := answerOf(t, raw, clk.Now(), v2, false)
	if v := oldVersion(t, st, 2); v.State != "current" || v.Devices != 2 || len(st.Keys[0].Versions) != 1 {
		t.Fatalf("step 1: %+v", st.Keys[0])
	}

	// 2. Version 3 is current, 2 is accepted. One device logs in with 3.
	clk.add(time.Minute)
	tr1.Mark("leaf-01", "prod", 3, e2eD1)
	save(tr1, tr2)
	st = answerOf(t, raw, clk.Now(), v3, false)
	// leaf-01 has the new key, but its old use is within the slack of its first new one, and a day is not over
	if v := oldVersion(t, st, 2); v.Answer != "keep" || v.Devices != 2 || oldVersion(t, st, 3).Devices != 0 {
		t.Fatalf("step 2: %+v", st.Keys[0])
	}

	// 3. The other does so at the other server, and a day passes.
	clk.add(25 * time.Hour)
	tr2.Mark("leaf-02", "prod", 3, e2eD2)
	save(tr1, tr2)
	st = answerOf(t, raw, clk.Now(), v3, false)
	if v := oldVersion(t, st, 2); v.Answer != "can_go" || oldVersion(t, st, 3).Devices != 2 {
		t.Fatalf("step 3: %+v", st.Keys[0])
	}

	// 4. aaa-2 dies with no stop: after two minutes the answer is not sure
	// and names it. Started again, it reports and the answer is back.
	clk.add(keystatus.Silent + time.Minute)
	save(tr1)
	st = answerOf(t, raw, clk.Now(), v3, false)
	if v := oldVersion(t, st, 2); v.Answer != "not_sure" || !strings.Contains(strings.Join(v.Why, " "), "aaa-2") {
		t.Fatalf("step 4, aaa-2 silent: %+v", oldVersion(t, st, 2))
	}
	tr2 = keyuse.New("aaa-2", clk.Now)
	save(tr2)
	st = answerOf(t, raw, clk.Now(), v3, false)
	if v := oldVersion(t, st, 2); v.Answer != "can_go" {
		t.Fatalf("step 4, aaa-2 back: %+v", v)
	}

	// 5. Both restart cleanly: the records stay, the answer stays.
	for _, tr := range []*keyuse.Tracker{tr1, tr2} {
		if err := tr.Stop(ctx, raw); err != nil {
			t.Fatal(err)
		}
	}
	clk.add(time.Minute)
	tr1, tr2 = keyuse.New("aaa-1", clk.Now), keyuse.New("aaa-2", clk.Now)
	save(tr1, tr2)
	st = answerOf(t, raw, clk.Now(), v3, false)
	if v := oldVersion(t, st, 2); v.Answer != "can_go" || oldVersion(t, st, 3).Devices != 2 {
		t.Fatalf("step 5: %+v", st.Keys[0])
	}

	// 6. Version 2 leaves the policy: its records go at the next pass.
	old := map[string]keyset.Set{"prod": {Current: keyset.Version{Version: 3}, Accept: []keyset.Version{{Version: 2}}}}
	next := map[string]keyset.Set{"prod": {Current: keyset.Version{Version: 3}}}
	tr1.Mark("leaf-01", "prod", 2, e2eD1) // a use that is still held
	withdrawGone(tr1, old, next)
	save(tr1)
	us, _, err := raw.KeyUses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range us {
		if u.Version == 2 {
			t.Fatalf("step 6: a record of version 2 is left: %+v", u)
		}
	}

	// 7. A restore: every use is put back, then the purge forgets them.
	if err := raw.PutKeyUses(ctx, []store.KeyUse{{Device: "leaf-01", KeyRef: "prod", Version: 3, Server: "aaa-1", Addr: e2eD1, At: clk.Now()},
		{Device: "leaf-02", KeyRef: "prod", Version: 3, Server: "aaa-2", Addr: e2eD2, At: clk.Now()}}); err != nil {
		t.Fatal(err)
	}
	read, err := raw.Witness(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.runner("runner-a", openWitness(t.TempDir()+"/w", "/port49/", g.out), g.bs.st).
		purgeRestored(ctx, "a restore was found", read); err != nil {
		t.Fatal(err)
	}
	save(tr1, tr2)
	st = answerOf(t, raw, clk.Now(), v3, false)
	if n := st.Keys[0].NotSeen; n != 2 {
		t.Fatalf("step 7: %d devices not seen, want 2: %+v", n, st.Keys[0])
	}
	for _, v := range st.Keys[0].Versions {
		if v.Answer == "can_go" {
			t.Fatalf("step 7: a version can go with no proof: %+v", v)
		}
	}
}

// With no etcd the records are in memory: a restart empties them, and the
// answer says so and never says a version can go.
func TestAMemoryStoreStartsOverAtARestart(t *testing.T) {
	ctx := context.Background()
	clk := &e2eClock{t: time.Now().Truncate(time.Second)}
	v3 := []keystatus.Version{{Number: 3, State: "current"}, {Number: 2, State: "accept"}}
	mem := memory.New(clk.Now)
	tr := keyuse.New("aaa-1", clk.Now)
	tr.Mark("leaf-01", "prod", 3, e2eD1)
	tr.Mark("leaf-02", "prod", 3, e2eD2)
	if err := tr.Save(ctx, mem); err != nil {
		t.Fatal(err)
	}
	st := answerOf(t, mem, clk.Now(), v3, true)
	if st.Keys[0].NotSeen != 0 || !st.InMemory {
		t.Fatalf("before the restart: %+v", st)
	}
	clk.add(time.Hour)
	mem = memory.New(clk.Now) // the restart
	if err := keyuse.New("aaa-1", clk.Now).Save(ctx, mem); err != nil {
		t.Fatal(err)
	}
	st = answerOf(t, mem, clk.Now(), v3, true)
	if st.Keys[0].NotSeen != 2 || !st.InMemory || oldVersion(t, st, 2).Answer == "can_go" {
		t.Fatalf("after the restart: %+v", st)
	}
}
