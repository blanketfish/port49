package broker

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/keystatus"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

func kuAt(f *fixture, device string, age time.Duration) store.KeyUse {
	return store.KeyUse{Device: device, KeyRef: "prod", Version: 2, Server: "s", Addr: netip.MustParseAddr("192.0.2.1"),
		At: f.now.Add(-age)}
}

func kuLeft(t *testing.T, f *fixture) (uses []string, reporters []string) {
	t.Helper()
	us, rs, err := f.st.KeyUses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range us {
		uses = append(uses, u.Device)
	}
	for _, r := range rs {
		reporters = append(reporters, r.Server)
	}
	return
}

// The daily pass deletes a use after 90 days and a server's record after 7,
// at the first pass after a start and then once in 24 hours.
func TestTheDailyPassDeletesAt90And7Days(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, 8)
	f.b.KeyUse = f.st
	put := func() {
		if err := f.st.PutKeyUses(ctx, []store.KeyUse{
			kuAt(f, "old", keystatus.KeepUses+time.Minute), kuAt(f, "edge", keystatus.KeepUses-time.Minute), kuAt(f, "new", time.Minute)}); err != nil {
			t.Fatal(err)
		}
		for name, age := range map[string]time.Duration{"gone": keystatus.KeepReporters + time.Minute, "silent": time.Hour} {
			if _, err := f.st.PutKeyReporter(ctx, store.KeyReporter{Server: name, At: f.now.Add(-age), Started: f.now.Add(-age)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	put()
	if _, err := f.b.RefreshDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	us, rs := kuLeft(t, f)
	if len(us) != 2 || len(rs) != 1 || rs[0] != "silent" {
		t.Fatalf("after the first pass: uses %v reporters %v", us, rs)
	}
	// a second pass within the day deletes nothing
	f.advance(time.Hour)
	if err := f.st.PutKeyUses(ctx, []store.KeyUse{kuAt(f, "old2", keystatus.KeepUses+time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.b.RefreshDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	if us, _ := kuLeft(t, f); !contains(us, "old2") {
		t.Fatalf("a second pass inside the day deleted: %v", us)
	}
	f.advance(24 * time.Hour)
	if _, err := f.b.RefreshDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	if us, _ := kuLeft(t, f); contains(us, "old2") {
		t.Fatalf("the daily pass did not run again: %v", us)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

type failingPrune struct {
	*memory.Store
	calls int
}

func (p *failingPrune) PruneKeyUses(context.Context, time.Time, time.Time) (int, error) {
	p.calls++
	return 0, errors.New("etcd: store is down")
}

// A prune that fails leaves the refresh's result as it was, and is said at
// most once an hour.
func TestAPruneThatFailsLeavesTheRefreshResultAndIsSaidOnce(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, 8)
	want, wantErr := f.b.RefreshDirectory(ctx)
	p := &failingPrune{Store: f.st}
	f.b.KeyUse = p
	f.log.Reset()
	var said strings.Builder
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	rep, err := f.b.RefreshDirectory(ctx)
	if err != wantErr || rep.UnverifiedPrincipals != want.UnverifiedPrincipals {
		t.Fatalf("the prune changed the refresh: %v %+v, was %v %+v", err, rep, wantErr, want)
	}
	if p.calls != 1 {
		t.Fatalf("calls %d", p.calls)
	}
	// the failed pass is owed again at the next refresh, said again only after an hour
	f.advance(5 * time.Minute)
	f.b.RefreshDirectory(ctx)
	if p.calls != 2 {
		t.Fatalf("a failed prune must be tried again at the next refresh, calls %d", p.calls)
	}
	if n := strings.Count(said.String(), "deleting old records of key use"); n != 1 {
		t.Fatalf("said %d times in an hour: %q", n, said.String())
	}
}

// A broker with no key-use store (an offline command) does nothing.
func TestNoKeyUseStoreNoPass(t *testing.T) {
	f := newFixture(t, 8)
	if _, err := f.b.RefreshDirectory(context.Background()); err != nil {
		t.Fatal(err)
	}
}
