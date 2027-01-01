package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// secondBroker is another process's store on the same keyspace.
func secondBroker(s *Store, clock func() time.Time) *Store {
	return newStore(s.tok, s.tok, Config{Prefix: strings.TrimSuffix(s.k.root, "v1/"), Now: clock})
}

// A load whose write-back loses the compare still holds the logout: the
// record that won is the same logout, and this load's set has it.
func TestALoadThatLosesTheWriteBackStillHoldsTheLogout(t *testing.T) {
	s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
	b := secondBroker(s, func() time.Time { return t0 })
	plant(t, s, s.k.logout("sub x"), "{")
	repairLogoutFault = func() error {
		repairLogoutFault = nil
		if _, es, err := b.Logouts(ctx); err != nil || len(es) != 1 {
			t.Errorf("the other broker's load: %v %v", es, err)
		}
		return nil
	}
	t.Cleanup(func() { repairLogoutFault = nil })
	_, es, err := s.Logouts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	set := store.NewLogoutSet(func() time.Time { return t0 })
	set.Merge(es)
	if _, ok := set.Get("sub x"); !ok {
		t.Fatal("the load succeeded, the store holds a logout, and this load's set does not")
	}
}

// A good logout racing the write-back is kept: the write-back is a compare on
// the revision it read, so it never writes over a logout that landed first.
func TestAGoodLogoutRacingTheWriteBackIsKept(t *testing.T) {
	s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
	for range 150 {
		plant(t, s, s.k.logout("k"), "{")
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); _, _ = s.GetLogout(ctx, "k") }()
		go func() { defer wg.Done(); _, _, _ = s.Logouts(ctx) }()
		go func() {
			defer wg.Done()
			if err := s.PutLogout(ctx, store.Logout{Key: "k", At: t0.Add(30 * time.Second), Origin: "good"}, 72*time.Hour); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		_, es, err := s.Logouts(ctx)
		if err != nil || len(es) != 1 || es[0].At.Before(t0.Add(30*time.Second)) || es[0].Until.Before(t0.Add(72*time.Hour)) {
			t.Fatalf("%+v %v", es, err)
		}
	}
}

// The write-back lands once and does not move: a later reader finds the same
// time, and the record ends with its lease.
func TestTheWriteBackLandsOnceAndEnds(t *testing.T) {
	now := t0
	s, ctx := onShared(t, func() time.Time { return now }), context.Background()
	plant(t, s, s.k.logout("k"), "null")
	a, _ := s.GetLogout(ctx, "k")
	now = now.Add(47 * time.Hour)
	b, err := secondBroker(s, func() time.Time { return now }).GetLogout(ctx, "k")
	if err != nil || !a.At.Equal(b.At) {
		t.Fatal(a, b, err)
	}
	now = now.Add(2 * time.Hour)
	if _, err := s.GetLogout(ctx, "k"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

// A logout written over an unreadable record by a compare: a good logout that
// lands between the read and the write is kept.
func TestALogoutOverAnUnreadableOneComparesTheRevisionItRead(t *testing.T) {
	s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
	plant(t, s, s.k.logout("k"), "{")
	afterUnreadableRead = func() {
		afterUnreadableRead = nil
		plant(t, s, s.k.logout("k"), `{"at":"`+t0.Add(time.Hour).Format(time.RFC3339)+`","origin":"first","expires_at":"`+t0.Add(2*time.Hour).Format(time.RFC3339)+`"}`)
	}
	t.Cleanup(func() { afterUnreadableRead = nil })
	if err := s.PutLogout(ctx, store.Logout{Key: "k", At: t0, Origin: "second"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	l, err := s.GetLogout(ctx, "k")
	if err != nil || l.Origin != "first" || !l.At.Equal(t0.Add(time.Hour)) {
		t.Fatalf("the record that landed first was written over: %+v %v", l, err)
	}
}

// The same for the count of a source address: a count that landed between the
// read and the write is counted on, never written over by the full count.
func TestASourceCountComparesTheRevisionItRead(t *testing.T) {
	s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
	k := s.k.signInAttempts("source:10.0.0.1")
	plant(t, s, k, "{")
	afterUnreadableRead = func() {
		afterUnreadableRead = nil
		plant(t, s, k, `{"n":2,"end":"`+t0.Add(time.Minute).Format(time.RFC3339)+`"}`)
	}
	t.Cleanup(func() { afterUnreadableRead = nil })
	n, _, err := s.NoteSignInAttempt(ctx, "source:10.0.0.1", time.Minute)
	if err != nil || n != 3 {
		t.Fatalf("%d %v, want the count that landed first, counted on", n, err)
	}
}

// An empty ledger record is written again by the next write of its key, as an
// unreadable one was; a load still refuses it.
func TestAnEmptyLedgerRecordIsWrittenAgain(t *testing.T) {
	eachBody(t, func(t *testing.T, body string) {
		s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
		a, b := store.ContextKey{NAS: "a", Username: "u"}, store.ContextKey{NAS: "b", Username: "u"}
		plant(t, s, s.k.ledgerOf(a), body)
		if _, _, err := s.LedgerMarks(ctx); err == nil {
			t.Fatal("a load over an unreadable ledger record")
		}
		if body == "{" {
			return // an undecodable record stays an error for a write, as it was
		}
		if n, err := s.PutLedgerMarks(ctx, []store.LedgerMark{{Key: a, Seq: 5}, {Key: b, Seq: 6}}); err != nil || n != 2 {
			t.Fatalf("a write over an empty record: %d %v", n, err)
		}
		if _, ms, err := s.LedgerMarks(ctx); err != nil || len(ms) != 2 {
			t.Fatalf("the load after: %+v %v", ms, err)
		}
	})
}

func claimed(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	for _, p := range []string{"user:a", "user:b"} {
		if err := s.PutMembership(ctx, store.Membership{Principal: p, MapKeys: []string{"uid=x"}, VerifiedAt: t0}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.MembershipByKey(ctx, "uid=x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

// A map key's record that is empty is an error, like a damaged one: a key
// that two people claim still answers nobody.
func TestAnEmptyMapKeyRecordIsAnError(t *testing.T) {
	eachBody(t, func(t *testing.T, body string) {
		s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
		claimed(t, s)
		plant(t, s, s.k.membershipKey("uid=x"), body)
		if got, err := s.MembershipByKey(ctx, "uid=x"); err == nil || errors.Is(err, store.ErrNotFound) {
			t.Fatalf("the key answers %s (%v), want an error", got.Principal, err)
		}
		err := s.PutMembership(ctx, store.Membership{Principal: "user:a", MapKeys: []string{"uid=x"}, VerifiedAt: t0.Add(time.Minute)}, time.Hour)
		if got, gerr := s.MembershipByKey(ctx, "uid=x"); gerr == nil {
			t.Fatalf("the key two people claim answers %s (%v)", got.Principal, err)
		}
	})
}

// Nothing port49 writes at mb/, mk/ or x/ reads as empty: tombstones,
// refusals, pins, claims and refusal times included.
func TestRecordsPort49WritesAtMembershipAndIndexKeysAreNotEmpty(t *testing.T) {
	s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
	if err := s.PutMembership(ctx, store.Membership{Principal: "user:a", Refused: true, MapKeys: []string{"uid=a"}, VerifiedAt: t0}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.RefuseMapKeys(ctx, []string{"uid=a", "uid=never"}, t0, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.RefuseMapKeys(ctx, []string{"uid=zero"}, time.Time{}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MembershipByKey(ctx, "uid=a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.MembershipByKey(ctx, "uid=never"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.DeleteMembership(ctx, "user:a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMembership(ctx, "user:a"); !errors.Is(err, store.ErrForgotten) {
		t.Fatal(err)
	}
	if _, err := s.DeleteMembership(ctx, "user:none"); err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.PutPin(ctx, store.Membership{Principal: "user:p", VerifiedAt: t0}, store.PinExpect{Absent: true}); err != nil {
		t.Fatal(err)
	}
	ps, err := s.MembershipPrincipals(ctx)
	if err != nil || !slices.Contains(ps, "user:p") {
		t.Fatal(ps, err)
	}
	k := store.ContextKey{NAS: "n", Username: "u"}
	if err := s.SwapLogin(ctx, k, 0, store.Context{CtxID: "c"}, time.Hour, store.LoginWrite{}); err != nil {
		t.Fatal(err)
	}
	resp, err := s.tok.Get(ctx, s.k.family(famMembershipK), clientv3.WithPrefix())
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range resp.Kvs {
		var r membershipKeyRec
		if err := json.Unmarshal(kv.Value, &r); err != nil || r.undated() {
			t.Errorf("%s holds an empty record: %s", kv.Key, kv.Value)
		}
	}
}

// An empty context-index record is said and counted by every reader that
// walks the index: the walk, the sweep and the list of unindexed contexts.
func TestAnEmptyContextIndexRecordIsCountedByEveryWalk(t *testing.T) {
	counter := prometheus.NewCounter(prometheus.CounterOpts{Name: "idx_undecodable_test"})
	cli := etcdtest.Client(t)
	s := newStore(cli, cli, Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 }, IndexUndecodable: counter})
	ctx := context.Background()
	ref := store.ContextRef{NAS: "n", Username: "u"}
	if err := s.SwapLogin(ctx, store.ContextKey{NAS: "n", Username: "u"}, 0, store.Context{CtxID: "c", Principal: "user:p"},
		time.Hour, store.LoginWrite{Principal: "user:p", IndexTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	plant(t, s, s.k.indexed(ref), "{}")
	// The sweep reads the record twice: in its walk and under each lookup entry.
	for name, walk := range map[string]func() error{
		"ActivePrincipals": func() error { _, err := s.ActivePrincipals(ctx); return err },
		"Sweep":            func() error { _, _, err := s.Sweep(ctx); return err },
		"Unindexed":        func() error { _, err := s.Unindexed(ctx); return err },
	} {
		before := testutil.ToFloat64(counter)
		if err := walk(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := 1.0
		if name == "Sweep" {
			want = 2
		}
		if got := testutil.ToFloat64(counter) - before; got < want {
			t.Errorf("%s counted %v empty index records, want %v", name, got, want)
		}
		if err := s.SwapLogin(ctx, store.ContextKey{NAS: "n", Username: "u"}, 0, store.Context{CtxID: "c", Principal: "user:p"},
			time.Hour, store.LoginWrite{ClearRef: true, Principal: "user:p", IndexTTL: time.Hour}); err != nil && !errors.Is(err, store.ErrConflict) {
			t.Fatal(err)
		}
		plant(t, s, s.k.indexed(ref), "{}") // a sweep may have removed it
	}
}

// A write-back in the watch has a deadline of its own: a member that stops
// answering does not hold the watch, which brings the logout as of now.
func TestTheWatchWriteBackHasADeadline(t *testing.T) {
	proxy := etcdtest.NewProxy(t, strings.TrimPrefix(etcdtest.Endpoint(), "http://"))
	cli, err := clientv3.New(clientv3.Config{Endpoints: []string{proxy.Addr()}, DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	prefix := etcdtest.Prefix()
	s := newStore(cli, cli, Config{Prefix: prefix, Now: func() time.Time { return t0 }})
	direct := newStore(etcdtest.Client(t), etcdtest.Client(t), Config{Prefix: prefix, Now: func() time.Time { return t0 }})
	oldTimeout := writeBackTimeout
	writeBackTimeout = 500 * time.Millisecond
	t.Cleanup(func() { writeBackTimeout = oldTimeout; proxy.Hang(false) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan store.LogoutEntry, 2)
	go s.WatchLogouts(ctx, 0, func(e store.LogoutEntry, deleted bool, _ uint64) {
		if !deleted {
			got <- e
		}
	}, func(uint64) {})
	time.Sleep(300 * time.Millisecond)
	repairLogoutFault = func() error { repairLogoutFault = nil; proxy.Hang(true); return nil }
	t.Cleanup(func() { repairLogoutFault = nil })
	start := time.Now()
	plant(t, direct, direct.k.logout("sub w"), "{")
	select {
	case e := <-got:
		if e.Key != "sub w" || !e.At.Equal(t0) {
			t.Fatalf("%+v", e)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("the watch waited %v", d)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("a member that does not answer holds the watch")
	}
}
