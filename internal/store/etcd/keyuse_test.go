package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
	"github.com/blanketfish/port49/internal/store/storetest"
)

func TestTheEtcdStoreHoldsEveryKeyUseProperty(t *testing.T) {
	t.Parallel()
	storetest.RunKeyUses(t, func(t *testing.T) store.KeyUses {
		return onShared(t, func() time.Time { return t0 })
	})
}

// The sealing layer sits over the same etcd store and never touches key use:
// the records are stored in the clear, as the revocations are, and a store the
// layer wraps holds every property.
func TestKeyUsesBesideTheSealingLayerHoldEveryProperty(t *testing.T) {
	t.Parallel()
	storetest.RunKeyUses(t, func(t *testing.T) store.KeyUses {
		raw := onShared(t, func() time.Time { return t0 })
		_ = crypt.Wrap(raw, sealKeys, nil) // port49d wraps the store it also keeps this raw
		return raw
	})
}

func TestAKeyUseIsStoredInTheClearAndHoldsNoSecret(t *testing.T) {
	t.Parallel()
	cli := etcdtest.Client(t)
	s := newStore(cli, cli, Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 }})
	_ = crypt.Wrap(s, sealKeys, nil)
	ctx := context.Background()
	at := t0.Add(time.Minute)
	if err := s.PutKeyUses(ctx, []store.KeyUse{{Device: "leaf-01", KeyRef: "prod", Version: 2, Server: "aaa-1",
		Addr: netip.MustParseAddr("192.0.2.7"), At: at}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutKeyReporter(ctx, store.KeyReporter{Server: "aaa-1", At: at, Started: t0}); err != nil {
		t.Fatal(err)
	}
	resp, err := cli.Get(ctx, s.k.family(famKeyUse), clientv3.WithPrefix())
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Kvs) != 2 {
		t.Fatalf("want 2 records under ku/, got %d", len(resp.Kvs))
	}
	for _, kv := range resp.Kvs {
		var v map[string]any
		if err := json.Unmarshal(kv.Value, &v); err != nil || v["at"] == nil {
			t.Fatalf("%q is not a clear JSON record with a time: %s", kv.Key, kv.Value)
		}
		if kv.Lease != 0 {
			t.Fatalf("%q has a lease: records live until the broker deletes them", kv.Key)
		}
	}
	if !strings.HasSuffix(string(resp.Kvs[0].Key), "/ku/d/prod/2/leaf-01/192.0.2.7/aaa-1") {
		t.Fatalf("key shape: %s", resp.Kvs[0].Key)
	}
}

// A key or value that doesn't parse is skipped and said by family, never by content.
func TestAKeyUseThatDoesNotParseIsSkippedAndNeverEchoed(t *testing.T) {
	t.Parallel()
	cli := etcdtest.Client(t)
	var mu sync.Mutex
	var said []string
	s := newStore(cli, cli, Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 },
		Logf: func(f string, a ...any) { mu.Lock(); said = append(said, fmt.Sprintf(f, a...)); mu.Unlock() }})
	ctx := context.Background()
	if err := s.PutKeyUses(ctx, []store.KeyUse{{Device: "good", KeyRef: "prod", Version: 2, Server: "s", Addr: netip.MustParseAddr("192.0.2.1"), At: t0}}); err != nil {
		t.Fatal(err)
	}
	d := s.k.family(famKeyUse) + "d/"
	for k, v := range map[string]string{
		d + "prod/two/dev/192.0.2.1/srv":    `{"at":"2026-01-01T00:00:00Z"}`, // the version is no number
		d + "prod/2/onlythree":              `{"at":"2026-01-01T00:00:00Z"}`, // a part short
		d + "prod/2/badvalue/192.0.2.1/srv": `SECRET-NOT-JSON`,
		d + "prod/2/badaddr/not-an-ip/srv":  `{"at":"2026-01-01T00:00:00Z"}`,
		s.k.family(famKeyUse) + "s/srv":     `SECRET-NOT-JSON`,
	} {
		if _, err := cli.Put(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	us, rs, err := s.KeyUses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(us) != 1 || us[0].Device != "good" || len(rs) != 0 {
		t.Fatalf("want only the good record: %+v %+v", us, rs)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(said) == 0 {
		t.Fatal("nothing was said of the records skipped")
	}
	for _, m := range said {
		if strings.Contains(m, "SECRET") || strings.Contains(m, "badvalue") || strings.Contains(m, "onlythree") {
			t.Fatalf("a log line holds content: %q", m)
		}
	}
}

// Not parallel: it sets afterKeyUseRead.
func TestPruneLeavesAUseWrittenSinceItRead(t *testing.T) {
	cli := etcdtest.Client(t)
	s := newStore(cli, cli, Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 }})
	ctx := context.Background()
	u := store.KeyUse{Device: "leaf-01", KeyRef: "prod", Version: 2, Server: "s", Addr: netip.MustParseAddr("192.0.2.1"),
		At: t0.Add(-100 * 24 * time.Hour)}
	if err := s.PutKeyUses(ctx, []store.KeyUse{u}); err != nil {
		t.Fatal(err)
	}
	afterKeyUseRead = func() {
		u.At = t0 // the device logged in meanwhile
		if err := s.PutKeyUses(ctx, []store.KeyUse{u}); err != nil {
			t.Error(err)
		}
	}
	defer func() { afterKeyUseRead = nil }()
	n, err := s.PruneKeyUses(ctx, t0.Add(-90*24*time.Hour), t0.Add(-7*24*time.Hour))
	if err != nil || n != 0 {
		t.Fatalf("want nothing deleted, got %d %v", n, err)
	}
	us, _, err := s.KeyUses(ctx)
	if err != nil || len(us) != 1 || !us[0].At.Equal(t0) {
		t.Fatalf("the newer use must stay: %+v %v", us, err)
	}
}

// The grant that an upgrade adds is the one command an old role lacks.
func TestKeyUseGrantIsTheCommandThatIsMissing(t *testing.T) {
	s := &Store{k: newKeys("/port49/")}
	want := "etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/ku/"
	if got := GrantLine(s.KeyUseGrant()); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// With the role an older port49 printed, which has no grant on ku/, the
// daemon's start check passes, its write probe passes and no listener is
// closed: only the report itself is refused, and the refusal is told to no
// one, so a missing grant for a report never stops a login (the plan's trap
// 1 to 3).
func TestAMissingKeyUseGrantNeverStopsADaemon(t *testing.T) {
	const prefix = "/port49/"
	for name, scope := range map[string]Scope{"shared": ScopeShared, "session": ScopeSession} {
		t.Run(name, func(t *testing.T) {
			srv := provisionedFor(t, prefix, scope)
			ctx := context.Background()
			d := openAs(t, srv, "port49-daemon", prefix)
			var c told
			d.OnWriteRefused(c.tell)
			use := store.KeyUse{Device: "leaf-01", KeyRef: "prod", Version: 2, Server: "s", Addr: netip.MustParseAddr("192.0.2.1"), At: t0}
			if err := d.PutKeyUses(ctx, []store.KeyUse{use}); err != nil {
				t.Fatalf("with the grant: %v", err)
			}
			revoke(t, srv, d.KeyUseGrant()) // the role an older port49 printed
			if err := d.CheckIdentityAt(ctx, false, scope); err != nil {
				t.Fatalf("the start check must pass without the key-use grant: %v", err)
			}
			if err := d.ProbeWrites(ctx, scope); err != nil {
				t.Fatalf("the write probe must pass without the key-use grant: %v", err)
			}
			if err := d.PutKeyUses(ctx, []store.KeyUse{use}); !errors.Is(err, ErrRefused) {
				t.Fatalf("PutKeyUses = %v, want ErrRefused", err)
			}
			if _, err := d.PutKeyReporter(ctx, store.KeyReporter{Server: "s", At: t0, Started: t0}); !errors.Is(err, ErrRefused) {
				t.Fatalf("PutKeyReporter = %v, want ErrRefused", err)
			}
			if got := c.take(); len(got) != 0 {
				t.Fatalf("OnWriteRefused heard %v: it would start probes and could close the listeners", got)
			}
			if got := GrantLine(d.KeyUseGrant()); !strings.HasPrefix(got, "etcdctl role grant-permission port49_daemon readwrite ") {
				t.Fatalf("the missing command: %q", got)
			}
		})
	}
}

// The broker reads and prunes what the daemon wrote, under its own role.
func TestTheBrokerReadsAndPrunesWhatTheDaemonReported(t *testing.T) {
	const prefix = "/port49/"
	srv := provisioned(t, prefix)
	ctx := context.Background()
	d, b := openAs(t, srv, "port49-daemon", prefix), openAs(t, srv, "port49-broker", prefix)
	old := t0.Add(-100 * 24 * time.Hour)
	if err := d.PutKeyUses(ctx, []store.KeyUse{
		{Device: "a", KeyRef: "prod", Version: 2, Server: "s", Addr: netip.MustParseAddr("192.0.2.1"), At: old},
		{Device: "b", KeyRef: "prod", Version: 2, Server: "s", Addr: netip.MustParseAddr("192.0.2.2"), At: t0},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PutKeyReporter(ctx, store.KeyReporter{Server: "s", At: t0, Started: t0}); err != nil {
		t.Fatal(err)
	}
	us, rs, err := b.KeyUses(ctx)
	if err != nil || len(us) != 2 || len(rs) != 1 {
		t.Fatalf("%+v %+v %v", us, rs, err)
	}
	if n, err := b.PruneKeyUses(ctx, t0.Add(-90*24*time.Hour), t0.Add(-7*24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("pruned %d %v", n, err)
	}
	// The daemon may not read the other families through this grant.
	if _, err := d.tok.Get(ctx, d.k.family(famIdem), clientv3.WithPrefix()); err == nil {
		t.Fatal("the daemon reads idempotency records")
	}
}

// The daemon is granted ku/ read-write in a shared and a session keyspace, and
// not in a directory one, which holds no per-device record.
func TestTheDaemonIsGrantedKeyUseOutsideTheDirectoryOnly(t *testing.T) {
	const prefix = "/port49/"
	ku := newKeys(prefix).family(famKeyUse)
	for name, scope := range allScopes {
		var got *Grant
		for _, g := range RolesFor(prefix, scope) {
			if g.Role == RoleDaemon && g.Key == ku {
				got = &g
			}
		}
		if want := scope != ScopeDirectory; (got != nil) != want {
			t.Errorf("%s: granted = %v, want %v", name, got != nil, want)
		}
		if got != nil && (!got.Write || got.RangeEnd != clientv3.GetPrefixRangeEnd(ku)) {
			t.Errorf("%s: %+v", name, *got)
		}
	}
}

// A record deleted between a put's read and its write (a prune, a version
// dropped) is not written over a stale read: the put reads again and lands.
// Not parallel: it sets afterKeyUsePutRead.
func TestAPutReadsAgainWhenARecordChangedUnderIt(t *testing.T) {
	cli := etcdtest.Client(t)
	s := newStore(cli, cli, Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 }})
	ctx := context.Background()
	u := store.KeyUse{Device: "leaf-01", KeyRef: "prod", Version: 2, Server: "s", Addr: netip.MustParseAddr("192.0.2.1"),
		At: t0, First: t0.Add(-time.Hour)}
	if err := s.PutKeyUses(ctx, []store.KeyUse{u}); err != nil {
		t.Fatal(err)
	}
	once := true
	afterKeyUsePutRead = func() {
		if once {
			once = false
			if err := s.DropKeyVersion(ctx, "prod", 2); err != nil {
				t.Error(err)
			}
		}
	}
	defer func() { afterKeyUsePutRead = nil }()
	u.At, u.First = t0.Add(time.Minute), t0.Add(time.Minute)
	if err := s.PutKeyUses(ctx, []store.KeyUse{u}); err != nil {
		t.Fatal(err)
	}
	us, _, err := s.KeyUses(ctx)
	// the version was dropped: its old first use is gone with it
	if err != nil || len(us) != 1 || !us[0].First.Equal(u.First) {
		t.Fatalf("%+v %v", us, err)
	}
}

// A record that changes at every try is an error, not a loop.
func TestAPutThatKeepsLosingTheRaceGivesUp(t *testing.T) {
	cli := etcdtest.Client(t)
	s := newStore(cli, cli, Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 }})
	ctx := context.Background()
	u := store.KeyUse{Device: "leaf-01", KeyRef: "prod", Version: 2, Server: "s", Addr: netip.MustParseAddr("192.0.2.1"), At: t0}
	if err := s.PutKeyUses(ctx, []store.KeyUse{u}); err != nil {
		t.Fatal(err)
	}
	afterKeyUsePutRead = func() {
		v := u
		v.At = v.At.Add(time.Second)
		_, _ = cli.Put(ctx, s.k.keyUse(v), `{"at":"2026-01-01T00:00:00Z"}`)
	}
	defer func() { afterKeyUsePutRead = nil }()
	if err := s.PutKeyUses(ctx, []store.KeyUse{u}); err == nil {
		t.Fatal("a put that never got a clean read said it worked")
	}
}

// Only a permission denied says a grant is missing: a rejected login or token
// is a failure to reach etcd, and port49d must not tell anyone to add a grant.
func TestOnlyAPermissionDeniedIsAMissingKeyUseGrant(t *testing.T) {
	for name, c := range map[string]struct {
		err     error
		refused bool
	}{
		"permission denied": {rpctypes.ErrPermissionDenied, true},
		"auth failed":       {rpctypes.ErrAuthFailed, false},
		"invalid token":     {rpctypes.ErrInvalidAuthToken, false},
		"no user":           {rpctypes.ErrUserEmpty, false},
		"no leader":         {rpctypes.ErrNoLeader, false},
	} {
		got := keyUseErr(c.err)
		if errors.Is(got, store.ErrRefused) != c.refused {
			t.Errorf("%s: refused is %v", name, !c.refused)
		}
		if !c.refused && !errors.Is(got, store.ErrUnavailable) {
			t.Errorf("%s: not unavailable: %v", name, got)
		}
	}
}

// The batch is as big as etcd's default limit allows, and a real etcd takes it.
func TestAPutOfMoreThanOneBatchIsAcceptedByEtcd(t *testing.T) {
	t.Parallel()
	cli := etcdtest.Client(t)
	s := newStore(cli, cli, Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 }})
	var us []store.KeyUse
	for i := range keyUseBatch + 40 {
		us = append(us, store.KeyUse{Device: fmt.Sprintf("leaf-%03d", i), KeyRef: "prod", Version: 2, Server: "aaa-1",
			Addr: netip.MustParseAddr("192.0.2.7"), At: t0.Add(time.Minute)})
	}
	if err := s.PutKeyUses(context.Background(), us); err != nil {
		t.Fatal(err)
	}
	got, _, err := s.KeyUses(context.Background())
	if err != nil || len(got) != len(us) {
		t.Fatalf("%d of %d stored: %v", len(got), len(us), err)
	}
}

func TestTheEtcdStoreHoldsEveryCertRecordProperty(t *testing.T) {
	t.Parallel()
	storetest.RunCertRecords(t, func(t *testing.T) store.CertRecords {
		return onShared(t, func() time.Time { return t0 })
	})
}

// A record under cc/ that is not what this version writes (a newer or an
// older form, a store writer's junk) is seen by its key and version alone:
// never an error for the listing, and the rest of the store goes on.
func TestAJunkCertRecordIsSeenAndNeverAnError(t *testing.T) {
	t.Parallel()
	cli := etcdtest.Client(t)
	s := newStore(cli, cli, Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 }})
	ctx := context.Background()
	if err := s.PutCertRecord(ctx, store.CertRecord{Key: "CN=ca|64", Sealed: []byte("x"), WrittenAt: t0}); err != nil {
		t.Fatal(err)
	}
	for i, v := range []string{"not json", `{"written_at":"yesterday"}`, `{"sealed":5}`, "", `{"a":{"b":[1,2,3]}}`} {
		if _, err := cli.Put(ctx, s.k.certRecord(fmt.Sprintf("CN=junk|%d", i)), v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cli.Put(ctx, s.k.family(famCertRecord)+"a key/of another form", "x"); err != nil { // not listed
		t.Fatal(err)
	}
	recs, err := s.ListCertRecords(ctx)
	if err != nil || len(recs) != 6 {
		t.Fatalf("%d records, %v; want the good one and the five junk ones", len(recs), err)
	}
	if _, err := s.ListRevocations(ctx); err != nil {
		t.Fatalf("a junk record under cc/ broke another family: %v", err)
	}
	if _, err := s.PurgeOnceRecords(ctx); err != nil {
		t.Fatalf("%v", err)
	}
	for _, r := range recs {
		if err := s.DeleteCertRecord(ctx, r.Key, r.Version); err != nil {
			t.Fatalf("deleting %q: %v", r.Key, err)
		}
	}
	if recs, _ = s.ListCertRecords(ctx); len(recs) != 0 {
		t.Fatalf("%d left", len(recs))
	}
}
