package authen

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
	"github.com/blanketfish/port49/internal/store/guard"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/store/placement"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/token"
)

// What a device hears for a password that is no token can decide whether a
// break-glass login works: some devices go on to their local accounts after
// ERROR and do not after FAIL. These tests hold the answer, and the
// number of reads it takes, in each state of the store (spec §5.7). The
// expected values are what port49d answered before the hash of a password
// left its log and its store keys: a change here is a change at the device.

// kinds are the ways a login presents something port49 can't redeem. An
// unknown token and a CHAP exchange are looked up by their hash, the others
// under a key with nothing typed in it; the answers are the same.
var kinds = map[string]func(f *fixture, ctx context.Context) wire.AuthenReply{
	"PAP password": func(f *fixture, ctx context.Context) wire.AuthenReply {
		return f.presentWithin(ctx, methodPAP, wire.AuthenServiceLogin, "breakglass", []byte("Hunter2!"))
	},
	"ASCII password": func(f *fixture, ctx context.Context) wire.AuthenReply {
		return f.presentWithin(ctx, methodASCII, wire.AuthenServiceLogin, "breakglass", []byte("Hunter2!"))
	},
	"ASCII empty": func(f *fixture, ctx context.Context) wire.AuthenReply {
		return f.presentWithin(ctx, methodASCII, wire.AuthenServiceLogin, "breakglass", nil)
	},
	"enable password": func(f *fixture, ctx context.Context) wire.AuthenReply {
		return f.presentWithin(ctx, methodASCII, wire.AuthenServiceEnable, "alice", []byte("Hunter2!"))
	},
	"unknown token": func(f *fixture, ctx context.Context) wire.AuthenReply {
		tok, err := token.New(rand.Reader, labTagKey, "leaf-01")
		if err != nil {
			panic(err)
		}
		return f.presentWithin(ctx, methodPAP, wire.AuthenServiceLogin, "breakglass", []byte(tok))
	},
	"CHAP": func(f *fixture, ctx context.Context) wire.AuthenReply {
		reply, _ := f.h.NewSession(f.peer).Start(ctx, wire.AuthenStart{Action: wire.AuthenActionLogin,
			AuthenType: wire.AuthenTypeCHAP, Service: wire.AuthenServiceLogin, User: []byte("breakglass"),
			Port: []byte("vty0"), Data: chapExchange("Hunter2!")})
		return reply
	},
}

const (
	receiptRead = "receipt"
	tokenRead   = "token"
	contextRead = "context"
)

// scripted answers a login's reads as on says: an error is the store's
// answer to that read. It counts the reads of the token pool.
type scripted struct {
	store.Store
	reads int
	on    func(ctx context.Context, read string) error
}

func (s *scripted) GetReceipt(ctx context.Context, k store.ReceiptKey) (store.Receipt, error) {
	s.reads++
	if err := s.on(ctx, receiptRead); err != nil {
		return store.Receipt{}, err
	}
	return s.Store.GetReceipt(ctx, k)
}

func (s *scripted) Candidates(ctx context.Context, k store.TokenKey) ([]store.Token, error) {
	s.reads++
	if err := s.on(ctx, tokenRead); err != nil {
		return nil, err
	}
	return s.Store.Candidates(ctx, k)
}

func (s *scripted) GetContext(ctx context.Context, k store.ContextKey) (store.Context, error) {
	if err := s.on(ctx, contextRead); err != nil {
		return store.Context{}, err
	}
	return s.Store.GetContext(ctx, k)
}

// A password needs no write, so one is a fault of the code, not of the store.
func (s *scripted) RedeemAndReceipt(context.Context, store.TokenKey, string, store.ReceiptWrite) error {
	panic("a write for something that is no token")
}

func fails(err error, reads ...string) func(context.Context, string) error {
	return func(_ context.Context, read string) error {
		for _, r := range reads {
			if r == read {
				return err
			}
		}
		return nil
	}
}

func guardOf(limit time.Duration, failures int) guard.Config {
	return guard.Config{Proc: "port49d", Component: "daemon", CallTimeout: limit, BulkTimeout: limit,
		Failures: failures, OpenFor: time.Hour}
}

// wantAnswer presents one kind and checks what the device hears and what the
// record says.
func (f *fixture) wantAnswer(t *testing.T, ctx context.Context, kind string, want uint8) {
	t.Helper()
	reply := kinds[kind](f, ctx)
	if reply.Status != want {
		t.Errorf("the device hears status %d, want %d (FAIL is %d, ERROR is %d)", reply.Status, want, wire.AuthenStatusFail, wire.AuthenStatusError)
	}
	reason := "token_not_found"
	if want == wire.AuthenStatusError {
		reason = "store_unavailable"
	}
	recs := f.records(t)
	if got := recs[len(recs)-1]["reason"]; got != reason {
		t.Errorf("reason %v, want %s", got, reason)
	}
}

func TestWhatADeviceHearsForAPassword(t *testing.T) {
	const fail, errs = wire.AuthenStatusFail, wire.AuthenStatusError
	down := fmt.Errorf("%w: no leader", store.ErrUnavailable)
	// long is a limit no test run reaches; short is one that a read which
	// never answers always reaches.
	const long, short = time.Hour, 50 * time.Millisecond
	cases := []struct {
		name  string
		on    func(ctx context.Context, read string) error
		limit time.Duration
		want  uint8
		reads int
	}{
		{"healthy", fails(nil), long, fail, 2},
		{"every read fails", fails(down, receiptRead, tokenRead, contextRead), long, errs, 1},
		{"the token pool fails, the context pool answers", fails(down, receiptRead, tokenRead), long, errs, 1},
		{"only the receipt read fails", fails(down, receiptRead), long, errs, 1},
		{"only the token read fails", fails(down, tokenRead), long, errs, 2},
		{"the etcd role may not read receipts", fails(store.ErrRefused, receiptRead), long, errs, 1},
		{"slow: no answer within call_timeout", func(ctx context.Context, read string) error {
			if read == contextRead {
				return nil
			}
			<-ctx.Done()
			return ctx.Err()
		}, short, errs, 1},
	}
	for _, c := range cases {
		for kind := range kinds {
			t.Run(c.name+"/"+kind, func(t *testing.T) {
				s := &scripted{on: c.on}
				f := setupStore(t, func(st *memory.Store) store.Store {
					s.Store = st
					return guard.Wrap(s, guardOf(c.limit, 5))
				})
				f.seedLogin(t, "token", 15)
				f.wantAnswer(t, context.Background(), kind, c.want)
				want := c.reads
				if kind == "enable password" && c.name == "every read fails" {
					want = 0 // the context is read first, and it decides
				}
				if s.reads != want {
					t.Errorf("%d reads of receipts and tokens, want %d", s.reads, want)
				}
			})
		}
	}
}

// Slow, each read within call_timeout, but the first is answered only once
// the packet's whole time for the store has passed (packet_deadline).
func TestAPasswordWhosePacketRanOutOfTimeGetsError(t *testing.T) {
	for kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			f := setupStore(t, func(st *memory.Store) store.Store {
				return guard.Wrap(&scripted{Store: st, on: func(_ context.Context, read string) error {
					if read == receiptRead {
						<-ctx.Done()
					}
					return nil
				}}, guardOf(time.Hour, 5))
			})
			f.seedLogin(t, "token", 15)
			f.wantAnswer(t, WithDelayContext(ctx, context.Background(), time.Now()), kind, wire.AuthenStatusError)
		})
	}
}

func TestAPasswordWithTheCircuitOpenGetsError(t *testing.T) {
	for kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			s := &scripted{on: fails(fmt.Errorf("%w: no leader", store.ErrUnavailable), tokenRead)}
			var g store.Store
			f := setupStore(t, func(st *memory.Store) store.Store {
				s.Store = st
				g = guard.Wrap(s, guardOf(time.Hour, 1))
				return g
			})
			f.seedLogin(t, "token", 15)
			if _, err := g.Candidates(context.Background(), store.TokenKey{NAS: "leaf-01", Username: "x"}); err == nil {
				t.Fatal("the read that opens the circuit was answered")
			}
			s.reads = 0
			f.wantAnswer(t, context.Background(), kind, wire.AuthenStatusError)
			if s.reads != 0 {
				t.Errorf("the circuit was not open: %d reads reached the store", s.reads)
			}
		})
	}
}

// Every call to the store waits for a slot. With none free for as long as a
// call may wait, the answer is ERROR.
func TestAPasswordWithTheStoresSlotsTakenGetsError(t *testing.T) {
	for kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			taken, release, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var g store.Store
			f := setupStore(t, func(st *memory.Store) store.Store {
				c := guardOf(50*time.Millisecond, 5)
				c.MaxInFlight = map[guard.Pool]int{guard.Token: 1}
				g = guard.Wrap(&scripted{Store: st, on: func(_ context.Context, read string) error {
					if read == tokenRead { // the holder's, the only one that gets in
						close(taken)
						<-release
					}
					return nil
				}}, c)
				return g
			})
			f.seedLogin(t, "token", 15)
			go func() {
				defer close(ended)
				_, _ = g.Candidates(context.Background(), store.TokenKey{NAS: "leaf-01", Username: "holder"})
			}()
			<-taken
			f.wantAnswer(t, context.Background(), kind, wire.AuthenStatusError)
			close(release)
			<-ended
		})
	}
}

// The memory store always answers, and a login asks the directory store
// nothing: with only the directory's etcd down a password is refused as ever.
func TestAPasswordWithOnlyTheDirectoryDownIsRefused(t *testing.T) {
	for kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			f := setupStore(t, func(st *memory.Store) store.Store {
				// A nil Directory panics on any call, so this also shows there is none.
				return placement.Wrap(placement.Config{Session: st, Reachable: func() bool { return false }})
			})
			f.seedLogin(t, "token", 15)
			f.wantAnswer(t, context.Background(), kind, wire.AuthenStatusFail)
		})
	}
}

// While port49d can't tell whether etcd was restored it judges no login, a
// password's included.
func TestAPasswordWhileTheRestoreIsUnjudgedGetsError(t *testing.T) {
	for kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			f := setup(t)
			f.seedLogin(t, "token", 15)
			f.h.WithRestoreFloor(fakeFloor{held: true})
			f.wantAnswer(t, context.Background(), kind, wire.AuthenStatusError)
		})
	}
}

// The same on a real etcd.
func TestWhatADeviceHearsForAPasswordOnEtcd(t *testing.T) {
	srv := etcdtest.Start(t, etcdtest.Options{})
	proxy := etcdtest.NewProxy(t, strings.TrimPrefix(srv.Endpoint, "http://"))
	open := func(t *testing.T, endpoints ...string) *etcd.Store {
		t.Helper()
		st, err := etcd.Open(etcd.Config{Endpoints: endpoints, Logf: t.Logf,
			Now: func() time.Time { return time.Unix(1_757_041_495, 0) }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		// alice's login context, which an enable needs.
		f := setup(t)
		f.seedLogin(t, "token", 15)
		key := store.ContextKey{NAS: "leaf-01", Username: "alice"}
		c, err := f.st.GetContext(context.Background(), key)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.PutContext(context.Background(), key, c, time.Hour); err != nil {
			t.Fatal(err)
		}
		return st
	}
	answers := func(t *testing.T, st *etcd.Store, limit time.Duration, want uint8) {
		for kind := range kinds {
			t.Run(kind, func(t *testing.T) {
				f := setupStore(t, func(*memory.Store) store.Store { return guard.Wrap(st, guardOf(limit, 5)) })
				f.wantAnswer(t, context.Background(), kind, want)
			})
		}
	}
	st := open(t, "http://"+proxy.Addr())
	t.Run("healthy", func(t *testing.T) { answers(t, st, time.Minute, wire.AuthenStatusFail) })

	cli := srv.Client(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	members, err := cli.MemberList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pb.NewMaintenanceClient(cli.ActiveConnection()).Alarm(ctx, &pb.AlarmRequest{
		Action: pb.AlarmRequest_ACTIVATE, MemberID: members.Members[0].ID, Alarm: pb.AlarmType_NOSPACE}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Put(ctx, "/full", "x"); err == nil {
		t.Fatal("etcd took a write: it is not out of space")
	}
	// A full etcd still answers reads, so a break-glass password is refused
	// while no token login can be completed either. That lasts until port49d's
	// write probe has seen it, about 10 s: the probe is refused for space, and
	// port49d then closes its listeners (spec §13, decision 35; issue #227).
	if err := st.ProbeWrites(ctx, etcd.ScopeShared); !errors.Is(err, etcd.ErrNoSpace) {
		t.Fatalf("the write probe on a full etcd: %v, want ErrNoSpace", err)
	}
	t.Run("out of space", func(t *testing.T) { answers(t, st, time.Minute, wire.AuthenStatusFail) })

	// The same under the CORRUPT alarm, which refuses every write too.
	if _, err := cli.AlarmDisarm(ctx, &clientv3.AlarmMember{}); err != nil {
		t.Fatal(err)
	}
	if _, err := pb.NewMaintenanceClient(cli.ActiveConnection()).Alarm(ctx, &pb.AlarmRequest{
		Action: pb.AlarmRequest_ACTIVATE, MemberID: members.Members[0].ID, Alarm: pb.AlarmType_CORRUPT}); err != nil {
		t.Fatal(err)
	}
	if err := st.ProbeWrites(ctx, etcd.ScopeShared); !errors.Is(err, etcd.ErrCorrupt) {
		t.Fatalf("the write probe under the CORRUPT alarm: %v, want ErrCorrupt", err)
	}
	t.Run("corrupt", func(t *testing.T) { answers(t, st, time.Minute, wire.AuthenStatusFail) })

	proxy.Hang(true)
	t.Run("hung", func(t *testing.T) { answers(t, st, 200*time.Millisecond, wire.AuthenStatusError) })

	t.Run("quorum lost", func(t *testing.T) {
		cl := etcdtest.StartCluster(t)
		st := open(t, cl.Endpoints...)
		cl.Stop(1)
		cl.Stop(2)
		answers(t, st, 200*time.Millisecond, wire.AuthenStatusError)
	})
}

// A role that may read and not write answers a password as a healthy store
// does: FAIL, with no write asked. Token logins fail at their write
// meanwhile, and port49d's write probe is what sees it: five refused
// scheduled probes close the listeners (spec §13, decision 35; issue #227).
func TestAPasswordUnderARoleThatMayNotWriteIsRefused(t *testing.T) {
	const prefix = "/port49/"
	srv := etcdtest.Start(t, etcdtest.Options{TLS: true})
	srv.EnableAuth(t, []etcdtest.Grant{{Role: "reads", Key: prefix, RangeEnd: clientv3.GetPrefixRangeEnd(prefix)}},
		map[string][]string{"reader": {"reads"}})
	open := func(cn string) *etcd.Store {
		st, err := etcd.Open(etcd.Config{Endpoints: []string{srv.Endpoint}, TLS: srv.TLS(t, cn), Prefix: prefix,
			Logf: t.Logf, Now: func() time.Time { return time.Unix(1_757_041_495, 0) }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}
	// alice's login context, which an enable needs, written as etcd's root.
	f := setup(t)
	f.seedLogin(t, "token", 15)
	key := store.ContextKey{NAS: "leaf-01", Username: "alice"}
	c, err := f.st.GetContext(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := open("root").PutContext(context.Background(), key, c, time.Hour); err != nil {
		t.Fatal(err)
	}
	st := open("reader")
	if err := st.ProbeWrites(context.Background(), etcd.ScopeShared); !errors.Is(err, etcd.ErrRefused) {
		t.Fatalf("the write probe under a role that may not write: %v, want ErrRefused", err)
	}
	for kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			f := setupStore(t, func(*memory.Store) store.Store { return guard.Wrap(st, guardOf(time.Minute, 5)) })
			f.wantAnswer(t, context.Background(), kind, wire.AuthenStatusFail)
		})
	}
}
