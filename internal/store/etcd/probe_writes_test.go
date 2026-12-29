package etcd

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// smallQuota is a member that is full after a few hundred small records.
const smallQuota = 2 << 20

// provisionedSmall is provisioned on a member with a space quota of smallQuota.
func provisionedSmall(t *testing.T, prefix string) *etcdtest.Server {
	t.Helper()
	srv := etcdtest.Start(t, etcdtest.Options{TLS: true, QuotaBytes: smallQuota})
	var grants []etcdtest.Grant
	for _, g := range Roles(prefix) {
		grants = append(grants, etcdtest.Grant{Role: g.Role, Key: g.Key, RangeEnd: g.RangeEnd, Write: g.Write})
	}
	srv.EnableAuth(t, grants, map[string][]string{"port49-daemon": {RoleDaemon}, "port49-broker": {RoleBroker}})
	return srv
}

// fillToQuota writes records outside port49's keyspace until etcd refuses even
// an empty one for space, which raises its NOSPACE alarm. etcd judges each
// write by its size: after refusing only a 4 KiB one, it may still have room
// for the probe.
func fillToQuota(t *testing.T, srv *etcdtest.Server) {
	t.Helper()
	fillUntilRefused(t, srv, "/fill/", strings.Repeat("x", 4096))
	disarm(t, srv)
	fillUntilRefused(t, srv, "/fill/s", "")
}

func fillUntilRefused(t *testing.T, srv *etcdtest.Server, prefix, val string) {
	t.Helper()
	root := srv.Client(t, "root")
	for i := 0; i < 5000; i++ {
		_, err := root.Put(context.Background(), fmt.Sprintf("%s%d", prefix, i), val)
		if err == nil {
			continue
		}
		if !errors.Is(unavailable(err), ErrNoSpace) {
			t.Fatalf("filling etcd: %v", err)
		}
		return
	}
	t.Fatalf("etcd took 5000 records of %d bytes under a 2 MiB quota", len(val))
}

// makeRoom deletes what fillToQuota wrote, compacts and defragments: what an
// operator does before the alarm is disarmed.
func makeRoom(t *testing.T, srv *etcdtest.Server) {
	t.Helper()
	root, ctx := srv.Client(t, "root"), context.Background()
	// etcd refuses a put while the alarm is raised and takes a delete.
	resp, err := root.Delete(ctx, "/fill/", clientv3.WithPrefix())
	if err != nil {
		t.Fatalf("deleting the fill: %v", err)
	}
	if _, err := root.Compact(ctx, resp.Header.Revision, clientv3.WithCompactPhysical()); err != nil {
		t.Fatalf("compacting: %v", err)
	}
	if _, err := root.Defragment(ctx, srv.Endpoint); err != nil {
		t.Fatalf("defragmenting: %v", err)
	}
}

func disarm(t *testing.T, srv *etcdtest.Server) {
	t.Helper()
	if _, err := srv.Client(t, "root").AlarmDisarm(context.Background(), &clientv3.AlarmMember{}); err != nil {
		t.Fatalf("disarming: %v", err)
	}
}

// A probe etcd accepts writes nothing: no revision and no key.
func TestAnAcceptedWriteProbeWritesNothing(t *testing.T) {
	const prefix = "/port49/"
	srv := provisioned(t, prefix)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	root := srv.Client(t, "root")
	before, err := root.Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithKeysOnly())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if err := d.ProbeWrites(ctx, ScopeShared); err != nil {
			t.Fatalf("probe %d on a healthy store: %v", i, err)
		}
	}
	after, err := root.Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithKeysOnly())
	if err != nil {
		t.Fatal(err)
	}
	if after.Header.Revision != before.Header.Revision || after.Count != before.Count {
		t.Fatalf("20 probes moved the store from revision %d with %d keys to revision %d with %d keys",
			before.Header.Revision, before.Count, after.Header.Revision, after.Count)
	}
}

// A full etcd answers reads and refuses the probe as out of space. Disarming
// the alarm without making room does not mend it; making room does.
func TestTheWriteProbeSeesAFullEtcd(t *testing.T) {
	const prefix = "/port49/"
	srv := provisionedSmall(t, prefix)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	if err := d.ProbeWrites(ctx, ScopeShared); err != nil {
		t.Fatalf("before etcd is full: %v", err)
	}
	fillToQuota(t, srv)
	if err := d.PingToken(ctx); err != nil {
		t.Fatalf("a full etcd did not answer a read: %v", err)
	}
	err := d.ProbeWrites(ctx, ScopeShared)
	if !errors.Is(err, ErrNoSpace) || !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("the probe on a full etcd: %v, want ErrNoSpace with store.ErrUnavailable", err)
	}
	disarm(t, srv)
	if err := d.ProbeWrites(ctx, ScopeShared); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("the probe after a disarm that made no room: %v, want ErrNoSpace", err)
	}
	makeRoom(t, srv)
	disarm(t, srv)
	if err := d.ProbeWrites(ctx, ScopeShared); err != nil {
		t.Fatalf("the probe after room was made and the alarm disarmed: %v", err)
	}
}

// etcd's CORRUPT alarm refuses every write, and the probe names it apart
// from an outage and from a full store.
func TestTheWriteProbeSeesCorruption(t *testing.T) {
	const prefix = "/port49/"
	srv := provisioned(t, prefix)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	root := srv.Client(t, "root")
	st, err := root.Status(ctx, srv.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pb.NewMaintenanceClient(root.ActiveConnection()).Alarm(ctx, &pb.AlarmRequest{
		Action: pb.AlarmRequest_ACTIVATE, MemberID: st.Header.MemberId, Alarm: pb.AlarmType_CORRUPT}); err != nil {
		t.Fatalf("raising the CORRUPT alarm: %v", err)
	}
	err = d.ProbeWrites(ctx, ScopeShared)
	if !errors.Is(err, ErrCorrupt) || !errors.Is(err, store.ErrUnavailable) || errors.Is(err, ErrNoSpace) {
		t.Fatalf("the probe under the CORRUPT alarm: %v, want ErrCorrupt with store.ErrUnavailable", err)
	}
}

// The probe covers every family port49d writes: write taken from any one of
// them is a refusal, though the other eight still take writes.
func TestTheWriteProbeSeesOneFamilyWithoutWrite(t *testing.T) {
	const prefix = "/port49/"
	srv := provisioned(t, prefix)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	n := 0
	for _, g := range Roles(prefix) {
		if g.Role != RoleDaemon || !g.Write || g.Key == newKeys(prefix).family(famKeyUse) {
			continue // ku/ is no part of the probe: TestAMissingKeyUseGrantNeverStopsADaemon
		}
		n++
		revoke(t, srv, g)
		regrant(t, srv, g, false)
		err := d.ProbeWrites(ctx, ScopeShared)
		revoke(t, srv, g)
		regrant(t, srv, g, true)
		if !errors.Is(err, ErrRefused) {
			t.Errorf("read only on %s: the probe answered %v, want ErrRefused", g.Key, err)
		}
	}
	if n != 9 {
		t.Fatalf("the daemon's role writes %d families, and the spec says the probe covers nine", n)
	}
	if err := d.ProbeWrites(ctx, ScopeShared); err != nil {
		t.Fatalf("after every grant was restored: %v", err)
	}
}

// told collects what a store's OnWriteRefused was called with.
type told struct {
	mu   sync.Mutex
	errs []error
}

func (c *told) tell(err error) { c.mu.Lock(); c.errs = append(c.errs, err); c.mu.Unlock() }
func (c *told) take() []error {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.errs
	c.errs = nil
	return out
}

// A login's write that etcd refuses for space is told to the store's
// listener; a read, a request too large and the probe itself are not.
func TestARefusedWriteOfALoginIsTold(t *testing.T) {
	const prefix = "/port49/"
	srv := provisionedSmall(t, prefix)
	d, b := openAs(t, srv, "port49-daemon", prefix), openAs(t, srv, "port49-broker", prefix)
	ctx := context.Background()
	var c told
	d.OnWriteRefused(c.tell)
	k := store.TokenKey{NAS: "leaf-01", Username: "alice"}
	if _, err := b.PutToken(ctx, k, store.Token{ID: "t", Secret: []byte("s"), Kind: store.KindLogin,
		ExpiresAt: t0.Add(time.Minute), IndexPrincipal: "user:alice", IndexTTL: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if err := d.ProbeWrites(ctx, ScopeShared); err != nil {
		t.Fatal(err)
	}
	if _, err := d.tok.Put(ctx, d.k.family(famToken)+"big", strings.Repeat("z", 3<<20)); !errors.Is(unavailable(err), ErrTooLarge) {
		t.Fatalf("a 3 MiB put: %v, want ErrTooLarge", unavailable(err))
	}
	if got := c.take(); len(got) != 0 {
		t.Fatalf("told %v with nothing refused for space, corruption or by the roles", got)
	}
	fillToQuota(t, srv)
	if _, err := d.Candidates(ctx, k); err != nil {
		t.Fatalf("reading the token on a full etcd: %v", err)
	}
	if err := d.ProbeWrites(ctx, ScopeShared); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("the probe: %v", err)
	}
	if got := c.take(); len(got) != 0 {
		t.Fatalf("told %v for a read and a probe", got)
	}
	w := store.ReceiptWrite{Key: store.ReceiptKey{NAS: "leaf-01", Username: "alice", Kind: store.KindLogin},
		Receipt: store.Receipt{RetainUntil: t0.Add(time.Hour)}, Principal: "user:alice", IndexTTL: time.Hour}
	if err := d.RedeemAndReceipt(ctx, k, "t", w); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("redeeming on a full etcd: %v, want ErrNoSpace", err)
	}
	got := c.take()
	if len(got) == 0 || !errors.Is(got[0], ErrNoSpace) {
		t.Fatalf("told %v after a redemption was refused for space, want ErrNoSpace", got)
	}
}

// A write the roles refuse is told as a refusal.
func TestAWriteRefusedByTheRolesIsTold(t *testing.T) {
	const prefix = "/port49/"
	srv := provisioned(t, prefix)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	var c told
	d.OnWriteRefused(c.tell)
	for _, g := range Roles(prefix) {
		if g.Role == RoleDaemon && g.Key == d.k.family(famContext) {
			revoke(t, srv, g)
			regrant(t, srv, g, false)
		}
	}
	login := store.Context{CtxID: "c", Principal: "user:alice", Username: "alice", AuthTime: t0, RefreshedAt: t0}
	_, err := store.JoinContext(ctx, d, store.ContextKey{NAS: "leaf-01", Username: "alice"}, login, t0, t0,
		time.Hour, store.LoginIndex{Principal: "user:alice", TTL: time.Hour})
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("a login's context write without the grant: %v, want ErrRefused", err)
	}
	got := c.take()
	if len(got) == 0 || !errors.Is(got[0], ErrRefused) {
		t.Fatalf("told %v, want ErrRefused", got)
	}
}

// stallFirst holds the first copy of each transaction until its context
// ends, as a member hung with its connection up does, and lets later copies
// through.
type stallFirst struct {
	mu    sync.Mutex
	sends int
}

func (f *stallFirst) intercept(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn,
	invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	if method != "/etcdserverpb.KV/Txn" {
		return invoker(ctx, method, req, reply, cc, opts...)
	}
	f.mu.Lock()
	f.sends++
	n := f.sends
	f.mu.Unlock()
	if n == 1 {
		<-ctx.Done()
		return status.FromContextError(ctx.Err()).Err()
	}
	return invoker(ctx, method, req, reply, cc, opts...)
}

// The probe is re-sent as a login's write is: when its first copy lands on a
// member that is hung with its connection up, a second copy answers within
// the deadline. Without the re-send one hung member of three would fail every
// third probe for its whole timeout. The first copy here never answers, so
// the test does not depend on how fast the machine is.
func TestTheWriteProbeIsSentAgainWhenItsFirstCopyHangs(t *testing.T) {
	srv := etcdtest.Start(t, etcdtest.Options{})
	f := &stallFirst{}
	cli, err := clientv3.New(clientv3.Config{Endpoints: []string{srv.Endpoint}, DialTimeout: 5 * time.Second,
		DialOptions: []grpc.DialOption{grpc.WithChainUnaryInterceptor(hedgeReads, f.intercept)}})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	d := newStore(cli, cli, Config{Prefix: "/port49/"})
	if _, err := cli.Get(context.Background(), "/up"); err != nil { // the connection is up before the clock starts
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	if err := d.ProbeWrites(ctx, ScopeShared); err != nil {
		t.Fatalf("the probe whose first copy hangs: %v after %v and %d copies, want a second copy's answer", err,
			time.Since(start).Round(time.Millisecond), f.sends)
	}
	if f.sends < 2 {
		t.Fatalf("%d copy sent", f.sends)
	}
}
