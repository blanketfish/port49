package authen

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
	"github.com/blanketfish/port49/internal/store/guard"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/store/placement"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// What a device hears for a password that is no token decides whether a
// break-glass login works: after ERROR it can go on to its local accounts,
// after FAIL it refuses the person. These tests hold the answer in each state
// of the store.

// scripted answers the login's reads as on says: on gets the number of the
// read, from 1, and an error is the store's answer.
type scripted struct {
	store.Store
	n      int
	on     func(ctx context.Context, n int) error
	writes int
}

func (s *scripted) GetReceipt(ctx context.Context, k store.ReceiptKey) (store.Receipt, error) {
	s.n++
	if err := s.on(ctx, s.n); err != nil {
		return store.Receipt{}, err
	}
	return s.Store.GetReceipt(ctx, k)
}

func (s *scripted) Candidates(ctx context.Context, k store.TokenKey) ([]store.Token, error) {
	s.n++
	if err := s.on(ctx, s.n); err != nil {
		return nil, err
	}
	return s.Store.Candidates(ctx, k)
}

func (s *scripted) RedeemAndReceipt(context.Context, store.TokenKey, string, store.ReceiptWrite) error {
	s.writes++
	return store.ErrUnavailable
}

// deadDirectory is a directory store that does not answer.
type deadDirectory struct{ placement.Directory }

func TestWhatADeviceHearsForAPassword(t *testing.T) {
	gone := fmt.Errorf("%w: no leader", store.ErrUnavailable)
	// long is a limit no test run reaches; short is one that a read which
	// never answers always reaches.
	const long, short = time.Hour, 50 * time.Millisecond
	cases := []struct {
		name  string
		on    func(ctx context.Context, n int) error
		limit time.Duration
		// before runs a login first: what it meets is the state the case is about.
		before bool
		want   uint8
	}{
		{"the store answers", func(context.Context, int) error { return nil }, long, false, wire.AuthenStatusFail},
		{"the store is down", func(context.Context, int) error { return gone }, long, false, wire.AuthenStatusError},
		{"the store does not answer in time", func(ctx context.Context, _ int) error { <-ctx.Done(); return ctx.Err() }, short, false, wire.AuthenStatusError},
		{"only the first read fails", func(_ context.Context, n int) error {
			if n == 1 {
				return gone
			}
			return nil
		}, long, false, wire.AuthenStatusError},
		{"only the second read fails", func(_ context.Context, n int) error {
			if n == 2 {
				return gone
			}
			return nil
		}, long, false, wire.AuthenStatusError},
		{"the circuit is open", func(_ context.Context, n int) error {
			if n == 1 {
				return gone
			}
			return nil
		}, long, true, wire.AuthenStatusError},
	}
	for _, c := range cases {
		for _, method := range []string{methodPAP, methodASCII} {
			t.Run(c.name+"/"+method, func(t *testing.T) {
				s := &scripted{on: c.on}
				f := setupStore(t, func(st *memory.Store) store.Store {
					s.Store = st
					return guard.Wrap(s, guard.Config{Proc: "port49d", Component: "daemon", CallTimeout: c.limit, BulkTimeout: c.limit,
						Failures: 1, OpenFor: time.Hour})
				})
				if c.before {
					f.present(method, wire.AuthenServiceLogin, "alice", []byte("Hunter2!"))
				}
				reads := s.n
				f.wantAnswer(t, method, c.want)
				if c.before && s.n != reads {
					t.Errorf("the circuit was not open: %d reads reached the store", s.n-reads)
				}
				if s.writes != 0 {
					t.Errorf("%d writes for a password", s.writes)
				}
			})
		}
	}
}

func (f *fixture) wantAnswer(t *testing.T, method string, want uint8) {
	t.Helper()
	f.wantAnswerWithin(t, context.Background(), method, want)
}

func (f *fixture) wantAnswerWithin(t *testing.T, ctx context.Context, method string, want uint8) {
	t.Helper()
	in := []byte("Hunter2!")
	reply := f.presentWithin(ctx, method, wire.AuthenServiceLogin, "alice", in)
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

// The first read is answered, but only once the packet's whole time for the
// store has passed: the second can't be asked, so the answer is ERROR.
func TestAPasswordWhosePacketRanOutOfTimeGetsError(t *testing.T) {
	for _, method := range []string{methodPAP, methodASCII} {
		t.Run(method, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			f := setupStore(t, func(st *memory.Store) store.Store {
				return guard.Wrap(&scripted{Store: st, on: func(_ context.Context, n int) error {
					if n == 1 {
						<-ctx.Done()
					}
					return nil
				}}, guard.Config{Proc: "port49d", Component: "daemon", CallTimeout: time.Hour, BulkTimeout: time.Hour, Failures: 5, OpenFor: time.Hour})
			})
			f.wantAnswerWithin(t, WithDelayContext(ctx, context.Background(), time.Now()), method, wire.AuthenStatusError)
		})
	}
}

// Every call to the store waits for a slot. With none free for as long as a
// call may wait, the answer is ERROR.
func TestAPasswordWithTheStoresSlotsTakenGetsError(t *testing.T) {
	for _, method := range []string{methodPAP, methodASCII} {
		t.Run(method, func(t *testing.T) {
			taken, release, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var g store.Store
			f := setupStore(t, func(st *memory.Store) store.Store {
				g = guard.Wrap(&scripted{Store: st, on: func(_ context.Context, n int) error {
					if n == 1 {
						close(taken)
						<-release
					}
					return nil
				}}, guard.Config{Proc: "port49d", Component: "daemon", CallTimeout: 50 * time.Millisecond, BulkTimeout: time.Hour,
					Failures: 5, OpenFor: time.Hour, MaxInFlight: map[guard.Pool]int{guard.Token: 1}})
				return g
			})
			go func() {
				defer close(ended)
				_, _ = g.Candidates(context.Background(), store.TokenKey{NAS: "leaf-01", Username: "holder"})
			}()
			<-taken
			f.wantAnswer(t, method, wire.AuthenStatusError)
			close(release)
			<-ended
		})
	}
}

// The memory store always answers, and a login asks the directory store
// nothing: with only the directory's etcd down a password is refused as ever.
func TestAPasswordWithOnlyTheDirectoryDownIsRefused(t *testing.T) {
	for _, method := range []string{methodPAP, methodASCII} {
		t.Run(method, func(t *testing.T) {
			f := setupStore(t, func(st *memory.Store) store.Store {
				return placement.Wrap(placement.Config{Session: st, Directory: deadDirectory{}, Reachable: func() bool { return false }})
			})
			f.wantAnswer(t, method, wire.AuthenStatusFail)
		})
	}
}

// While port49d can't tell whether etcd was restored it judges no login, a
// password's included.
func TestAPasswordWhileTheRestoreIsUnjudgedGetsError(t *testing.T) {
	for _, method := range []string{methodPAP, methodASCII} {
		t.Run(method, func(t *testing.T) {
			f := setup(t)
			f.h.WithRestoreFloor(fakeFloor{held: true})
			f.wantAnswer(t, method, wire.AuthenStatusError)
		})
	}
}

// The same on a real etcd: healthy, out of space (it still answers reads, and
// a password needs no write), and hung.
func TestWhatADeviceHearsForAPasswordOnEtcd(t *testing.T) {
	srv := etcdtest.Start(t, etcdtest.Options{})
	proxy := etcdtest.NewProxy(t, strings.TrimPrefix(srv.Endpoint, "http://"))
	st, err := etcd.Open(etcd.Config{Endpoints: []string{"http://" + proxy.Addr()}, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	answers := func(t *testing.T, limit time.Duration, want uint8) {
		for _, method := range []string{methodPAP, methodASCII} {
			t.Run(method, func(t *testing.T) {
				f := setupStore(t, func(*memory.Store) store.Store {
					return guard.Wrap(st, guard.Config{Proc: "port49d", Component: "daemon", CallTimeout: limit, BulkTimeout: limit,
						Failures: 5, OpenFor: time.Hour})
				})
				f.wantAnswer(t, method, want)
			})
		}
	}
	t.Run("healthy", func(t *testing.T) { answers(t, time.Minute, wire.AuthenStatusFail) })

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
	t.Run("out of space", func(t *testing.T) { answers(t, time.Minute, wire.AuthenStatusFail) })

	proxy.Hang(true)
	t.Run("hung", func(t *testing.T) { answers(t, 200*time.Millisecond, wire.AuthenStatusError) })
}
