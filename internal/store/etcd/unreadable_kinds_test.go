package etcd

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

var emptyOrDamaged = []string{"{", "{}", "null"}

func eachBody(t *testing.T, f func(t *testing.T, body string)) {
	for _, b := range emptyOrDamaged {
		t.Run(b, func(t *testing.T) { f(t, b) })
	}
}

// An empty token-index entry reads as one that does not decode: a lookup of
// the person's tokens says so, never that there are none.
func TestAnEmptyTokenIndexEntryIsAnError(t *testing.T) {
	eachBody(t, func(t *testing.T, body string) {
		s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
		k := store.TokenKey{NAS: "n", Username: "u"}
		if _, err := s.PutToken(ctx, k, store.Token{ID: "a", ExpiresAt: t0.Add(time.Hour), IndexPrincipal: "user:p", IndexTTL: time.Hour}); err != nil {
			t.Fatal(err)
		}
		plant(t, s, s.k.tokenIndexed(famTokByPrin, "user:p", k), body)
		if ks, err := s.TokensByPrincipal(ctx, "user:p"); err == nil {
			t.Fatalf("a lookup over an unreadable entry gave %v and no error", ks)
		}
	})
}

// A mint's own write replaces an empty index entry, so a mint is not refused.
func TestAMintReplacesAnEmptyTokenIndexEntry(t *testing.T) {
	s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
	k := store.TokenKey{NAS: "n", Username: "u"}
	plant(t, s, s.k.tokenIndexed(famTokByPrin, "user:p", k), "{}")
	if _, err := s.PutToken(ctx, k, store.Token{ID: "a", ExpiresAt: t0.Add(time.Hour), IndexPrincipal: "user:p", IndexTTL: time.Hour}); err != nil {
		t.Fatalf("a mint over an empty index entry: %v", err)
	}
	if ks, err := s.TokensByPrincipal(ctx, "user:p"); err != nil || len(ks) != 1 {
		t.Fatalf("%v %v", ks, err)
	}
}

func TestAnEmptyContextIndexEntryIsAnError(t *testing.T) {
	eachBody(t, func(t *testing.T, body string) {
		s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
		ref := store.ContextRef{NAS: "n", Username: "u"}
		plant(t, s, s.k.family(famByPrincipal)+esc("user:p")+"/n/u", "{}")
		plant(t, s, s.k.indexed(ref), body)
		if rs, err := s.ContextsByPrincipal(ctx, "user:p"); err == nil && len(rs) == 0 {
			t.Fatal("the context is not found by its principal, and no error")
		}
	})
}

func TestAnEmptyOwnerRecordIsAnError(t *testing.T) {
	eachBody(t, func(t *testing.T, body string) {
		s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
		plant(t, s, s.k.oidcOwner("sub x"), body)
		if _, err := s.OIDCOwner(ctx, "sub x"); err == nil || errors.Is(err, store.ErrNotFound) {
			t.Fatalf("an unreadable owner record reads as %v", err)
		}
	})
}

// A mint's own write replaces an empty owner record, so a mint is not refused.
func TestAMintReplacesAnEmptyOwnerRecord(t *testing.T) {
	s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
	plant(t, s, s.k.oidcOwner("sub x"), "{}")
	if err := s.PutOIDCOwner(ctx, "sub x", "user:p", time.Hour); err != nil {
		t.Fatalf("a mint over an empty owner record: %v", err)
	}
	if o, err := s.OIDCOwner(ctx, "sub x"); err != nil || len(o.Principals) != 1 {
		t.Fatalf("%+v %v", o, err)
	}
}

func TestAnEmptyLedgerRecordStopsALoad(t *testing.T) {
	eachBody(t, func(t *testing.T, body string) {
		s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
		plant(t, s, s.k.ledgerOf(store.ContextKey{NAS: "n", Username: "u"}), body)
		if _, ms, err := s.LedgerMarks(ctx); err == nil {
			t.Fatalf("an unreadable ledger record loads as %+v", ms)
		}
	})
}

func TestAnEmptyMembershipRecordIsNotWrittenOver(t *testing.T) {
	eachBody(t, func(t *testing.T, body string) {
		s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
		plant(t, s, s.k.membership("user:p"), body)
		err := s.PutMembership(ctx, store.Membership{Principal: "user:p", VerifiedAt: t0.Add(-time.Hour)}, time.Hour)
		if m, gerr := s.GetMembership(ctx, "user:p"); err == nil && gerr == nil {
			t.Fatalf("an old verification was written over the unreadable record: %+v", m)
		}
	})
}

// A source address's count that cannot be read stands as full for one
// window, is written back on a lease, and then ends.
func TestAnUnreadableSourceCountEndsAfterOneWindow(t *testing.T) {
	eachBody(t, func(t *testing.T, body string) {
		now := t0
		s, ctx := onShared(t, func() time.Time { return now }), context.Background()
		plant(t, s, s.k.signInAttempts("source:10.0.0.1"), body)
		n, end, err := s.NoteSignInAttempt(ctx, "source:10.0.0.1", time.Minute)
		if err != nil || n < 1000 || !end.Equal(t0.Add(time.Minute)) {
			t.Fatalf("the first attempt: %d %v %v, want a full count to the end of one window", n, end, err)
		}
		resp, err := s.tok.Get(ctx, s.k.signInAttempts("source:10.0.0.1"))
		if err != nil || len(resp.Kvs) != 1 || resp.Kvs[0].Lease == 0 || string(resp.Kvs[0].Value) == body {
			t.Fatalf("the record was not written back on a lease: %v %v", resp, err)
		}
		now = t0.Add(time.Minute)
		n, _, err = s.NoteSignInAttempt(ctx, "source:10.0.0.1", time.Minute)
		if err != nil || n != 1 {
			t.Fatalf("after the window: %d %v, want a new count of 1", n, err)
		}
	})
}

// A person's try count stays unreadable until an unlock clears it.
func TestAnUnreadableTryCountStaysUntilUnlocked(t *testing.T) {
	eachBody(t, func(t *testing.T, body string) {
		s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
		plant(t, s, s.k.signInAttempts("user:a"), body)
		if _, err := s.NoteSignInTry(ctx, "user:a", 3); err == nil {
			t.Fatal("a try was counted over it")
		}
	})
}

// A login does not land over a revocation that is empty, or has no time.
func TestALoginDoesNotLandOverAnUnreadableMark(t *testing.T) {
	for _, body := range []string{"{", "{}", "null", `{"kind":"principal","key":"user:p"}`} {
		s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
		plant(t, s, s.k.mark(store.RevocationPrincipal, "user:p"), body)
		err := s.SwapLogin(ctx, store.ContextKey{NAS: "n", Username: "u"}, 0, store.Context{CtxID: "c", Principal: "user:p"},
			time.Hour, store.LoginWrite{Marks: []store.MarkRead{{Kind: store.RevocationPrincipal, Key: "user:p"}}})
		if err == nil {
			t.Errorf("%s: the login landed", body)
		}
		if _, rs, _ := s.Revocations(ctx); len(rs) != 1 || rs[0].At.IsZero() {
			t.Errorf("%s: the feed: %+v", body, rs)
		}
	}
}

// A damaged receipt refuses the login with that token alone.
func TestAnUnreadableReceiptRefusesItsOwnLoginOnly(t *testing.T) {
	eachBody(t, func(t *testing.T, body string) {
		s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
		a := store.ReceiptKey{NAS: "n", Username: "u", CredentialSHA256: [32]byte{1}}
		b := store.ReceiptKey{NAS: "n", Username: "u", CredentialSHA256: [32]byte{2}}
		plant(t, s, s.k.receipt(a), body)
		if _, err := s.GetReceipt(ctx, a); err == nil || errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		if _, err := s.GetReceipt(ctx, b); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	})
}

// Every record port49 writes reads back: none counts as unreadable.
func TestRecordsPort49WritesReadBack(t *testing.T) {
	s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := s.PutOnce(ctx, "o", nil, time.Hour)
	ok(err)
	ok(s.PutLogout(ctx, store.Logout{Key: "k", At: t0}, time.Hour))
	_, err = s.GetLogout(ctx, "k")
	ok(err)
	k := store.TokenKey{NAS: "n", Username: "u"}
	ok(s.SupersedeTokens(ctx, k, time.Time{}))
	ok(s.SupersedeAll(ctx, t0))
	_, err = s.SupersededAt(ctx, k)
	ok(err)
	tr, err := s.NoteSignInTry(ctx, "p", 1)
	ok(err)
	ok(s.UndoSignInTry(ctx, "p", tr))
	_, err = s.NoteSignInTry(ctx, "p", 1)
	ok(err)
	_, err = s.ClearSignInTries(ctx, "p")
	ok(err)
	_, _, err = s.NoteSignInAttempt(ctx, "a", time.Hour)
	ok(err)
	ok(s.UndoSignInAttempt(ctx, "a"))
	_, err = s.ClearSignInAttempts(ctx, "a")
	ok(err)
	_, err = s.PutToken(ctx, k, store.Token{ID: "a", ExpiresAt: t0.Add(time.Hour), IndexPrincipal: "user:p", IndexTTL: time.Hour})
	ok(err)
	_, err = s.TokensByPrincipal(ctx, "user:p")
	ok(err)
	ok(s.PutOIDCOwner(ctx, "sub x", "user:p", time.Hour))
	_, err = s.OIDCOwner(ctx, "sub x")
	ok(err)
	rk := store.ReceiptKey{NAS: "n", Username: "u"}
	ok(s.RedeemAndReceipt(ctx, k, "a", store.ReceiptWrite{Key: rk, Receipt: store.Receipt{RetainUntil: t0.Add(time.Hour)}}))
	ok(s.ExtendReceipt(ctx, rk, t0.Add(time.Minute)))
	ok(s.FailReceipt(ctx, rk))
	_, err = s.GetReceipt(ctx, rk)
	ok(err)
}

// Only the broker's role reads or writes logout records, so only it replaces
// an unreadable one; the daemon's role has no grant on them in any keyspace.
func TestOnlyTheBrokersRoleHoldsLogoutRecords(t *testing.T) {
	k := newKeys("/p/")
	lo := k.family(famLogout)
	for _, scope := range []Scope{ScopeShared, ScopeDirectory, ScopeSession} {
		broker := false
		for _, g := range rolesFor(k, scope) {
			covers := g.Key <= lo && (g.RangeEnd == "" && g.Key == lo || g.RangeEnd != "" && lo < g.RangeEnd)
			switch {
			case g.Role == RoleDaemon && covers:
				t.Errorf("scope %d: the daemon's role holds %q", scope, g.Key)
			case g.Role == RoleBroker && covers && g.Write:
				broker = true
			}
		}
		if !broker {
			t.Errorf("scope %d: the broker's role cannot write logout records", scope)
		}
	}
}

// A bare unlock over a clear time at the last moment the format holds is
// written at its own time: it has no nanosecond after it to order by.
func TestABareUnlockOverTheLastRepresentableTimeIsWritten(t *testing.T) {
	s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
	last := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	plant(t, s, s.k.unlock("user:p"), `{"at":"`+last.Format(time.RFC3339Nano)+`"}`)
	if err := s.PutUnlock(ctx, "user:p", t0); err != nil {
		t.Fatalf("PutUnlock: %v", err)
	}
	if at, err := s.GetUnlock(ctx, "user:p"); err != nil || !at.Equal(t0) {
		t.Fatalf("%v %v", at, err)
	}
}

// A swap on a revision that moved changes nothing.
func TestAnUnlockSwapOnAMovedRevisionIsAConflict(t *testing.T) {
	s, ctx := onShared(t, func() time.Time { return t0 }), context.Background()
	if err := s.PutUnlock(ctx, "user:p", t0); err != nil {
		t.Fatal(err)
	}
	rec, err := s.ReadUnlock(ctx, "user:p")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutUnlock(ctx, "user:p", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.SwapUnlock(ctx, "user:p", t0, []byte("x"), rec.Rev); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a swap on a moved revision: %v", err)
	}
	if err := s.SwapUnlock(ctx, "user:q", t0, []byte("x"), 5); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a swap where none stands, on a revision: %v", err)
	}
	if err := s.SwapUnlock(ctx, "user:q", t0, []byte("x"), 0); err != nil {
		t.Fatalf("a swap where none stands: %v", err)
	}
}
