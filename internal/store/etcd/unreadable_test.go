package etcd

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
)

// A record that is damaged, or valid JSON with no end time, is one that
// cannot be read: it never counts as absent where its presence refuses
// someone.
var unreadableBodies = map[string]string{"damaged": "{", "empty object": "{}", "null": "null"}

func plant(t *testing.T, s *Store, key, body string) {
	t.Helper()
	if _, err := s.tok.Put(context.Background(), key, body); err != nil {
		t.Fatal(err)
	}
}

// A logout that does not read stands in the logouts feed as of the moment it
// is read, for the key it names, in the load and in the watch.
func TestAnUnreadableLogoutStandsInTheFeed(t *testing.T) {
	for name, body := range unreadableBodies {
		t.Run(name, func(t *testing.T) {
			s := onShared(t, func() time.Time { return t0 })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			const key = "sid 1:i 2:s1"
			plant(t, s, s.k.logout(key), body)
			rev, es, err := s.Logouts(ctx)
			if err != nil || len(es) != 1 || es[0].Key != key || !es[0].At.Equal(t0) || !es[0].Until.After(t0) {
				t.Fatalf("the load: %+v %v", es, err)
			}
			got := make(chan store.LogoutEntry, 1)
			go s.WatchLogouts(ctx, rev, func(e store.LogoutEntry, deleted bool, _ uint64) {
				if !deleted && e.Key == "sub 1:i 2:u1" { // the load's own replacement is told too
					got <- e
				}
			}, func(uint64) {})
			time.Sleep(200 * time.Millisecond)
			const other = "sub 1:i 2:u1"
			plant(t, s, s.k.logout(other), body)
			select {
			case e := <-got:
				if e.Key != other || !e.At.Equal(t0) || !e.Until.After(t0) {
					t.Fatalf("the watch: %+v", e)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the watch did not bring the record")
			}
		})
	}
}

// A once-only record with no end time is a mark that may say "used": it
// refuses a second write and is deleted when taken, as damaged bytes are.
func TestAnUndatedOnceRecordIsUnreadable(t *testing.T) {
	for _, body := range []string{"{}", "null"} {
		s := onShared(t, func() time.Time { return t0 })
		ctx := context.Background()
		plant(t, s, s.k.once("jti-1"), body)
		if ok, err := s.PutOnce(ctx, "jti-1", []byte("v"), time.Hour); ok || err == nil {
			t.Fatalf("%s: PutOnce over it = %v %v, want a refusal with an error", body, ok, err)
		}
		if _, err := s.TakeOnce(ctx, "jti-1"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s: TakeOnce = %v", body, err)
		}
		if ok, err := s.PutOnce(ctx, "jti-1", []byte("v"), time.Hour); !ok || err != nil {
			t.Fatalf("%s: after it was taken: %v %v", body, ok, err)
		}
	}
}

// A "tokens withdrawn" record with no end time is unreadable, not absent.
func TestAnUndatedSupersededRecordIsUnreadable(t *testing.T) {
	for _, body := range []string{"{}", "null"} {
		s := onShared(t, func() time.Time { return t0 })
		k := store.TokenKey{NAS: "leaf-01", Username: "netops"}
		plant(t, s, s.k.superseded(k), body)
		if _, err := s.SupersededAt(context.Background(), k); err == nil {
			t.Fatalf("%s: SupersededAt read it as absent", body)
		}
	}
}

// A try count with no end time is unreadable, so a wait it may hold is not
// lifted.
func TestAnUndatedSignInCountIsUnreadable(t *testing.T) {
	for _, body := range []string{"{}", "null"} {
		s := onShared(t, func() time.Time { return t0 })
		ctx := context.Background()
		plant(t, s, s.k.signInAttempts("user:a"), body)
		if _, err := s.NoteSignInTry(ctx, "user:a", 3); err == nil {
			t.Fatalf("%s: a try was counted over it", body)
		}
	}
}

// A revocation that is valid JSON but names nothing stands in the feed and in
// a read of its subject under the kind and key its etcd key names.
func TestAnEmptyRevocationStandsByItsKey(t *testing.T) {
	for _, body := range []string{"{}", "null"} {
		s := onShared(t, func() time.Time { return t0 })
		ctx, cancel := context.WithCancel(context.Background())
		plant(t, s, s.k.mark(store.RevocationPrincipal, "user:bob"), body)
		_, rs, err := s.Revocations(ctx)
		if err != nil || len(rs) != 1 || rs[0].Kind != store.RevocationPrincipal || rs[0].Key != "user:bob" || !rs[0].At.Equal(t0) {
			t.Fatalf("%s: the load: %+v %v", body, rs, err)
		}
		got := make(chan store.Revocation, 1)
		go s.WatchRevocations(ctx, 0, func(r store.Revocation, lifted bool, _ uint64) {
			if !lifted {
				got <- r
			}
		}, func(uint64) {})
		select {
		case r := <-got:
			if r.Kind != store.RevocationPrincipal || r.Key != "user:bob" {
				t.Fatalf("%s: the watch: %+v", body, r)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the watch did not bring the mark", body)
		}
		cancel()
		if rv, err := s.GetRevocation(context.Background(), store.RevocationPrincipal, "user:bob"); err == nil &&
			(rv.Kind != store.RevocationPrincipal || rv.Key != "user:bob") {
			t.Fatalf("%s: a read of the subject gave a mark that names %q %q, which refuses nobody", body, rv.Kind, rv.Key)
		}
	}
}

// An unlock works again when the clear time at its key is the last moment
// the format holds, and an unlock older than the newest real one is never
// taken for newer.
func TestAnUnlockWorksWhenTheClearTimeIsTheLastRepresentable(t *testing.T) {
	var kb [32]byte
	if _, err := rand.Read(kb[:]); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	clock := func() time.Time { return t0 }
	inner := onShared(t, clock)
	e := crypt.WrapEnrollments(inner, crypt.Keys{Current: crypt.NewKey("k1", kb)}, nil)
	const p = "user:alice@example.com"
	last := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	plant(t, inner, inner.k.unlock(p), `{"at":"`+last.Format(time.RFC3339Nano)+`"}`)
	if err := e.PutUnlock(ctx, p, t0); err != nil {
		t.Fatalf("an unlock over the last moment: %v", err)
	}
	if at, err := e.GetUnlock(ctx, p); err != nil || !at.Equal(t0) {
		t.Fatalf("the sealed time: %v %v, want %v", at, err, t0)
	}
	if err := e.PutUnlock(ctx, p, t0.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if at, err := e.GetUnlock(ctx, p); err != nil || !at.After(t0) {
		t.Fatalf("an older unlock was taken for newer: %v %v, want after %v", at, err, t0)
	}
	if err := e.PutUnlock(ctx, p, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if at, err := e.GetUnlock(ctx, p); err != nil || !at.Equal(t0.Add(time.Hour)) {
		t.Fatalf("a newer unlock: %v %v", at, err)
	}
}

func rawLogout(t *testing.T, s *Store, key string) (value string, lease int64) {
	t.Helper()
	resp, err := s.tok.Get(context.Background(), s.k.logout(key))
	if err != nil || len(resp.Kvs) != 1 {
		t.Fatalf("reading the logout record: %v %v", resp, err)
	}
	return string(resp.Kvs[0].Value), resp.Kvs[0].Lease
}

// The reader of an unreadable logout writes a readable one in its place: as
// of now, on a lease, so a record put back by hand ends too.
func TestAnUnreadableLogoutIsReplacedWhereItIsRead(t *testing.T) {
	for name, body := range unreadableBodies {
		t.Run(name, func(t *testing.T) {
			now := t0
			s := onShared(t, func() time.Time { return now })
			ctx := context.Background()
			const key = "sub 1:i 2:u1"
			plant(t, s, s.k.logout(key), body)
			l, err := s.GetLogout(ctx, key)
			if err != nil || !l.At.Equal(t0) || l.Origin != standInOrigin {
				t.Fatalf("GetLogout = %+v %v, want a logout at the moment it was read", l, err)
			}
			if v, lease := rawLogout(t, s, key); v == body || lease == 0 {
				t.Fatalf("the record was not replaced by one on a lease: %q lease %d", v, lease)
			}
			now = t0.Add(72 * time.Hour)
			if l, err := s.GetLogout(ctx, key); err != nil && !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("72 hours later: %+v %v", l, err)
			}
			now = t0.Add(time.Hour)
			if l2, err := s.GetLogout(ctx, key); err != nil || !l2.At.Equal(t0) {
				t.Fatalf("a later read moved the time: %+v %v", l2, err)
			}
		})
	}
}

// Every load and every watch brings the same time, a restart does not move
// it, and the stand-in is held for longer than a logout record can live.
func TestAnUnreadableLogoutHasOneTimeInEveryLoad(t *testing.T) {
	now := t0
	s := onShared(t, func() time.Time { return now })
	ctx := context.Background()
	plant(t, s, s.k.logout("sub x"), "{")
	_, a, err := s.Logouts(ctx)
	if err != nil || len(a) != 1 {
		t.Fatal(a, err)
	}
	if got := a[0].Until.Sub(t0); got < 25*time.Hour {
		t.Fatalf("the stand-in is held %v, shorter than a logout record can live", got)
	}
	now = t0.Add(10 * time.Hour)
	_, b, err := s.Logouts(ctx)
	if err != nil || len(b) != 1 || !b[0].At.Equal(a[0].At) {
		t.Fatalf("a later load: %+v %v, want the first load's time", b, err)
	}
}

func TestTheWatchReplacesAnUnreadableLogout(t *testing.T) {
	s := onShared(t, func() time.Time { return t0 })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan store.LogoutEntry, 4)
	go s.WatchLogouts(ctx, 0, func(e store.LogoutEntry, deleted bool, _ uint64) {
		if !deleted {
			got <- e
		}
	}, func(uint64) {})
	time.Sleep(200 * time.Millisecond)
	plant(t, s, s.k.logout("sub y"), "{}")
	select {
	case e := <-got:
		if e.Key != "sub y" || !e.At.Equal(t0) {
			t.Fatalf("%+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not told")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if v, lease := rawLogout(t, s, "sub y"); v != "{}" && lease != 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the watch left the record unreadable")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A store that refuses the replacement refuses the person it names, and the
// feed still stands the key, so nobody else is refused.
func TestARefusedReplacementRefusesThatLogoutAlone(t *testing.T) {
	s := onShared(t, func() time.Time { return t0 })
	var said []string
	s.logf = func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	repairLogoutFault = func() error { return errors.New("refused") }
	t.Cleanup(func() { repairLogoutFault = nil })
	ctx := context.Background()
	const key = "sub 1:i 2:secret-subject"
	plant(t, s, s.k.logout(key), "{")
	for range 3 {
		_, err := s.GetLogout(ctx, key)
		if err == nil || errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetLogout = %v, want a refusal", err)
		}
		if strings.Contains(err.Error(), "secret-subject") || !strings.Contains(err.Error(), "key_sha256") {
			t.Fatalf("the error should name the key's hash and not the key: %v", err)
		}
	}
	if _, err := s.GetLogout(ctx, "sub other"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another key: %v", err)
	}
	_, es, err := s.Logouts(ctx)
	if err != nil || len(es) != 1 || es[0].Key != key {
		t.Fatalf("the load: %+v %v", es, err)
	}
	if len(said) != 1 || !strings.Contains(said[0], "cannot be read") || !strings.Contains(said[0], "must sign in again") ||
		strings.Contains(said[0], "secret-subject") {
		t.Fatalf("the line, said once per record: %q", said)
	}
}

// A replacement that loses its compare reads again and finds the record that won.
func TestALostReplacementReadsTheWinner(t *testing.T) {
	s := onShared(t, func() time.Time { return t0 })
	ctx := context.Background()
	const key = "sub 1:i 2:u1"
	plant(t, s, s.k.logout(key), "{")
	repairLogoutFault = func() error {
		repairLogoutFault = nil
		return s.PutLogout(ctx, store.Logout{Key: key, At: t0.Add(time.Minute), Origin: "winner"}, time.Hour)
	}
	t.Cleanup(func() { repairLogoutFault = nil })
	l, err := s.GetLogout(ctx, key)
	if err != nil || l.Origin != "winner" {
		t.Fatalf("%+v %v", l, err)
	}
}

// A logout over an unreadable record stores the later of its own time and now.
func TestALogoutOverAnUnreadableOneStoresTheLaterTime(t *testing.T) {
	for name, body := range unreadableBodies {
		t.Run(name, func(t *testing.T) {
			s := onShared(t, func() time.Time { return t0 })
			ctx := context.Background()
			key := store.OIDCKey(store.OIDCSub, "https://idp", "u1")
			plant(t, s, s.k.logout(key), body)
			if err := s.PutLogout(ctx, store.Logout{Key: key, At: t0.Add(-90 * time.Second), Origin: "o"}, time.Hour); err != nil {
				t.Fatal(err)
			}
			l, err := s.GetLogout(ctx, key)
			if err != nil || !l.At.Equal(t0) {
				t.Fatalf("the logout stands at %v, want the moment it replaced the record (%v)", l.At.Sub(t0), err)
			}
			if _, lease := rawLogout(t, s, key); lease == 0 {
				t.Fatal("no lease")
			}
		})
	}
}

// A logout with an end and no time of its own reads as unreadable.
func TestALogoutWithNoTimeIsUnreadable(t *testing.T) {
	s := onShared(t, func() time.Time { return t0 })
	plant(t, s, s.k.logout("sub z"), `{"expires_at":"2099-01-01T00:00:00Z"}`)
	l, err := s.GetLogout(context.Background(), "sub z")
	if err != nil || l.Origin != standInOrigin {
		t.Fatalf("%+v %v", l, err)
	}
}
