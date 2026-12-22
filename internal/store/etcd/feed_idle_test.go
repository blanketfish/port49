package etcd

import (
	"context"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

// A store nobody writes to is quiet, and a watch on it is healthy. etcd answers no progress request on a watch that
// starts past the store's revision (progressIfSync), so legs opened at the revision after the scan's heard nothing on a new
// or idle store: each was taken for dead and opened again every 2.5 s, two log lines a second for three feeds.
func TestAWatchOnAStoreNobodyWritesToIsLeftAlone(t *testing.T) {
	feeds := map[string]func(*Store, context.Context, uint64){
		"contexts": func(s *Store, ctx context.Context, from uint64) {
			s.WatchContexts(ctx, from, func(store.ContextChange) { t.Error("a change was delivered on an idle store") },
				func(uint64) {}, nil)
		},
		"marks": func(s *Store, ctx context.Context, from uint64) {
			s.WatchRevocations(ctx, from, func(store.Revocation, bool, uint64) { t.Error("a mark was delivered on an idle store") },
				func(uint64) {})
		},
	}
	for name, watch := range feeds {
		t.Run(name, func(t *testing.T) {
			s, _, _ := threeBehindProxies(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			// the newest thing in the store is of the watched family, so a watch that starts at it must not deliver it again
			if err := s.PutContext(ctx, store.ContextKey{NAS: "leaf-01", Username: "alice"},
				store.Context{CtxID: "c1", Principal: "user:x", Username: "alice"}, time.Hour); err != nil {
				t.Fatal(err)
			}
			rev, err := s.ScanContexts(ctx, func(store.ContextKey, store.Context) {})
			if err != nil {
				t.Fatal(err)
			}
			tr := traceLegs(t)
			go watch(s, ctx, rev)
			time.Sleep(3 * feedStall)
			tr.waitPlaced(t, 0, 0, time.Second)
			tr.waitPlaced(t, 1, 0, time.Second)
			if tr.saw("quiet, opened again") {
				t.Error("a leg on an idle store was taken for dead and opened again")
				tr.dump(t)
			}
		})
	}
}

// etcd keeps the revision a compaction names, so a watch that starts at the last revision it knows still follows
// after a compaction right up to it, as port49d's do after a quiet hour.
func TestAWatchFollowsAfterACompactionUpToItsRevision(t *testing.T) {
	s, _, _ := threeBehindProxies(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	put := func(name string) {
		t.Helper()
		if err := s.PutContext(ctx, store.ContextKey{NAS: "leaf-01", Username: name},
			store.Context{CtxID: name, Principal: "user:x", Username: name}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	put("before")
	rev, err := s.ScanContexts(ctx, func(store.ContextKey, store.Context) {})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ctx.Compact(ctx, int64(rev)); err != nil {
		t.Fatal(err)
	}
	got, ended := make(chan string, 8), make(chan error, 1)
	go func() {
		ended <- s.WatchContexts(ctx, rev, func(c store.ContextChange) { got <- c.Key.Username }, func(uint64) {}, nil)
	}()
	put("after")
	select {
	case name := <-got:
		if name != "after" {
			t.Fatalf("the watch delivered %q again", name)
		}
	case err := <-ended:
		t.Fatalf("the watch ended after a compaction at its own revision: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the change after the compaction was not delivered")
	}
}
