package etcd

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// covering is the daemon's grant that holds key.
func covering(t *testing.T, prefix string, scope Scope, key string) Grant {
	t.Helper()
	for _, g := range RolesFor(prefix, scope) {
		if g.Role != RoleDaemon {
			continue
		}
		if g.RangeEnd == "" && g.Key == key || g.RangeEnd != "" && key >= g.Key && key < g.RangeEnd {
			return g
		}
	}
	t.Fatalf("no daemon grant holds %s", key)
	return Grant{}
}

// writeOnly leaves the daemon's role able to write g's range and not read it,
// as a role narrowed by hand is.
func writeOnly(t *testing.T, srv *etcdtest.Server, g Grant) {
	t.Helper()
	revoke(t, srv, g)
	if _, err := srv.Client(t, "root").RoleGrantPermission(context.Background(), g.Role, g.Key, g.RangeEnd,
		clientv3.PermissionType(clientv3.PermWrite)); err != nil {
		t.Fatal(err)
	}
}

// restore puts g back as 'port49d store-roles' prints it.
func restore(t *testing.T, srv *etcdtest.Server, g Grant) {
	t.Helper()
	revoke(t, srv, g)
	regrant(t, srv, g, g.Write)
}

// A role that lost the read of any key a login reads, with writes intact, is
// refused by the write probe while the health reads pass.
func TestTheWriteProbeSeesAKeyALoginMayNotRead(t *testing.T) {
	const prefix = "/port49/"
	srv := provisionedFor(t, prefix, ScopeShared)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	k := newKeys(prefix)
	reads := k.probeReads(ScopeShared)
	if len(reads) != 6 {
		t.Fatalf("the shared probe reads %d keys, want 6 (t/ r/ c/ x/ rv/ meta/witness): %q", len(reads), reads)
	}
	for _, key := range reads {
		g := covering(t, prefix, ScopeShared, key)
		if g.Write {
			writeOnly(t, srv, g)
		} else {
			revoke(t, srv, g)
		}
		err, ping, pingTok := d.ProbeWrites(ctx, ScopeShared), d.Ping(ctx), d.PingToken(ctx)
		restore(t, srv, g)
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s unreadable: the probe answered %v, want ErrRefused", key, err)
		}
		if ping != nil || pingTok != nil {
			t.Errorf("%s unreadable: Ping %v, PingToken %v: the health checks were meant to pass", key, ping, pingTok)
		}
		if err := d.ProbeWrites(ctx, ScopeShared); err != nil {
			t.Errorf("%s restored: %v", key, err)
		}
	}
}

// Every key either probe reads lies inside a read grant the start check has
// proved, so an upgrade cannot close a fleet at runtime for a grant that no
// start asked for.
func TestTheProbesReadOnlyWhatTheStartProves(t *testing.T) {
	const prefix = "/port49/"
	k := newKeys(prefix)
	for name, scope := range map[string]Scope{"shared": ScopeShared, "session": ScopeSession} {
		for _, key := range slices.Concat(k.probeReads(scope), k.namedReads()) {
			covering(t, prefix, scope, key)
		}
		if !slices.Contains(k.probeReads(ScopeShared), k.family(famMark)+"_probe") ||
			slices.Contains(k.probeReads(ScopeSession), k.family(famMark)+"_probe") {
			t.Errorf("%s: rv/ must be read in a shared keyspace and never in a session keyspace", name)
		}
	}
}

// A split session store holds no rv/ for the daemon: probing it would close
// every port49d of the fleet.
func TestASessionKeyspacesProbeIsAccepted(t *testing.T) {
	const prefix = "/port49/"
	srv := provisionedFor(t, prefix, ScopeSession)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	if err := d.ProbeWrites(ctx, ScopeSession); err != nil {
		t.Fatalf("the probe on a session keyspace under its own roles: %v", err)
	}
	if got, err := d.NamedGrants(ctx); err != nil || len(got) != 0 {
		t.Fatalf("the named check on a session keyspace under its own roles: %v, %v", got, err)
	}
}

// No check reads a prefix: a range walks every key under it, and the cost
// would grow with the store.
func TestTheProbesReadNoRange(t *testing.T) {
	k := newKeys("/port49/")
	check := func(what string, ops []clientv3.Op, gets int) {
		n := 0
		for _, op := range ops {
			if op.IsGet() {
				n++
				if len(op.RangeBytes()) != 0 {
					t.Errorf("%s reads a range of %q", what, op.KeyBytes())
				}
			}
		}
		if n != gets {
			t.Errorf("%s has %d reads, want %d", what, n, gets)
		}
	}
	check("the shared probe", k.probeOps(ScopeShared), 6)
	check("the session probe", k.probeOps(ScopeSession), 5)
	check("the named check", k.namedOps(), 4)
	puts := 0
	for _, op := range k.probeOps(ScopeShared) {
		if op.IsPut() {
			puts++
		}
	}
	if puts != 9 {
		t.Errorf("the probe puts in %d families, want nine", puts)
	}
}

// A refused probe names the grant it was refused, as the etcdctl line that
// adds it.
func TestARefusedProbeNamesItsGrant(t *testing.T) {
	const prefix = "/port49/"
	srv := provisionedFor(t, prefix, ScopeShared)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	k := newKeys(prefix)
	if _, ok, err := d.RefusedProbeGrant(ctx, ScopeShared); ok || err != nil {
		t.Fatalf("under full roles: ok=%v err=%v", ok, err)
	}
	cases := []struct {
		name    string
		g       Grant
		toWrite bool // the grant is made read-only: the put is refused
		hide    bool // the grant goes: neither
		key     string
		writing bool
		line    string
	}{
		{"receipts unreadable", covering(t, prefix, ScopeShared, k.family(famReceipt)), false, false,
			k.family(famReceipt), false,
			"etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/r/"},
		{"witness gone", covering(t, prefix, ScopeShared, k.meta("witness")), false, true, k.meta("witness"), false,
			"etcdctl role grant-permission port49_daemon read /port49/v1/meta/witness"},
		{"contexts read-only", covering(t, prefix, ScopeShared, k.family(famContext)), true, false,
			k.family(famContext), true,
			"etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/c/"},
	}
	for _, c := range cases {
		switch {
		case c.hide:
			revoke(t, srv, c.g)
		case c.toWrite:
			revoke(t, srv, c.g)
			regrant(t, srv, c.g, false)
		default:
			writeOnly(t, srv, c.g)
		}
		if err := d.ProbeWrites(ctx, ScopeShared); !errors.Is(err, ErrRefused) {
			t.Fatalf("%s: the probe answered %v", c.name, err)
		}
		got, ok, err := d.RefusedProbeGrant(ctx, ScopeShared)
		restore(t, srv, c.g)
		if err != nil || !ok {
			t.Fatalf("%s: ok=%v err=%v", c.name, ok, err)
		}
		if got.Grant.Key != c.g.Key || got.Writing != c.writing {
			t.Errorf("%s: named %s (writing %v), want %s (writing %v)", c.name, got.Grant.Key, got.Writing, c.g.Key, c.writing)
		}
		if line := GrantLine(got.Grant); line != c.line {
			t.Errorf("%s: the line is\n  %s\nwant\n  %s", c.name, line, c.line)
		}
	}
}

// A read outside the closing set, refused, does not refuse the probe and is
// not named as its grant. A call that gets no answer is an outage, not a
// refusal.
func TestARefusalOutsideTheClosingSetOrNoAnswerIsNoRefusal(t *testing.T) {
	const prefix = "/port49/"
	srv := provisionedFor(t, prefix, ScopeShared)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	k := newKeys(prefix)
	for _, key := range k.namedReads() {
		g := covering(t, prefix, ScopeShared, key)
		writeOnly(t, srv, g)
		err := d.ProbeWrites(ctx, ScopeShared)
		got, ok, rerr := d.RefusedProbeGrant(ctx, ScopeShared)
		restore(t, srv, g)
		if err != nil {
			t.Errorf("%s unreadable: the probe answered %v, want nil", key, err)
		}
		if ok || rerr != nil {
			t.Errorf("%s unreadable: named %v ok=%v err=%v, want nothing", key, got, ok, rerr)
		}
	}
	// No time left: every call ends as an outage and none names a grant.
	dead, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if err := d.ProbeWrites(dead, ScopeShared); err == nil || errors.Is(err, ErrRefused) || !errors.Is(err, store.ErrUnavailable) {
		t.Errorf("the probe with no time left: %v, want an outage that is not a refusal", err)
	}
	if _, ok, err := d.RefusedProbeGrant(dead, ScopeShared); ok || err == nil || errors.Is(err, ErrRefused) || errors.Is(err, ErrNoRole) {
		t.Errorf("naming with no time left: ok=%v err=%v, want an error and no grant", ok, err)
	}
	if got, err := d.NamedGrants(dead); len(got) != 0 || err == nil || errors.Is(err, ErrRefused) {
		t.Errorf("the named check with no time left: %v, %v, want an error and no grant", got, err)
	}
}

// Each of ip/, is/, ic/ and b/ that the role may not read is found, alone,
// while the write probe still passes.
func TestTheNamedCheckFindsEachMissingRead(t *testing.T) {
	const prefix = "/port49/"
	srv := provisionedFor(t, prefix, ScopeShared)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	k := newKeys(prefix)
	if got, err := d.NamedGrants(ctx); err != nil || len(got) != 0 {
		t.Fatalf("under full roles: %v, %v", got, err)
	}
	for _, fam := range []string{famByPrincipal, famBySid, famByCert, famBlob} {
		g := covering(t, prefix, ScopeShared, k.family(fam))
		writeOnly(t, srv, g)
		got, err := d.NamedGrants(ctx)
		perr := d.ProbeWrites(ctx, ScopeShared)
		restore(t, srv, g)
		if err != nil || len(got) != 1 || got[0] != g {
			t.Errorf("%s unreadable: %v, %v, want exactly %v", fam, got, err, g)
		}
		if perr != nil {
			t.Errorf("%s unreadable: the probe answered %v, want nil", fam, perr)
		}
	}
	// Two at once: both are named.
	a, b := covering(t, prefix, ScopeShared, k.family(famByCert)), covering(t, prefix, ScopeShared, k.family(famBlob))
	writeOnly(t, srv, a)
	writeOnly(t, srv, b)
	got, err := d.NamedGrants(ctx)
	restore(t, srv, a)
	restore(t, srv, b)
	if err != nil || len(got) != 2 {
		t.Errorf("two unreadable: %v, %v", got, err)
	}
	if got, err := d.NamedGrants(ctx); err != nil || len(got) != 0 {
		t.Errorf("restored: %v, %v", got, err)
	}
}

// The named check is a read-only transaction: etcd logs nothing for it. The
// write probe still logs one entry.
func TestTheNamedCheckAddsNoRaftEntry(t *testing.T) {
	const prefix = "/port49/"
	srv := provisionedFor(t, prefix, ScopeShared)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	root := srv.Client(t, "root")
	index := func() uint64 {
		st, err := root.Status(ctx, root.Endpoints()[0])
		if err != nil {
			t.Fatal(err)
		}
		return st.RaftIndex
	}
	a := index()
	for range 100 {
		if _, err := d.NamedGrants(ctx); err != nil {
			t.Fatal(err)
		}
	}
	b := index()
	for range 10 {
		if err := d.ProbeWrites(ctx, ScopeShared); err != nil {
			t.Fatal(err)
		}
	}
	c := index()
	if b != a {
		t.Errorf("100 named checks moved the raft index by %d", b-a)
	}
	if c-b != 10 {
		t.Errorf("10 write probes moved the raft index by %d, want 10", c-b)
	}
}

// The named check is re-sent as the probe is, so one hung member of three
// does not fail every third check.
func TestTheNamedCheckIsSentAgainWhenItsFirstCopyHangs(t *testing.T) {
	srv := etcdtest.Start(t, etcdtest.Options{})
	f := &stallFirst{}
	cli, err := clientv3.New(clientv3.Config{Endpoints: []string{srv.Endpoint}, DialTimeout: 5 * time.Second,
		DialOptions: []grpc.DialOption{grpc.WithChainUnaryInterceptor(hedgeReads, f.intercept)}})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	d := newStore(cli, cli, Config{Prefix: "/port49/"})
	if _, err := cli.Get(context.Background(), "/up"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if got, err := d.NamedGrants(ctx); err != nil || len(got) != 0 {
		t.Fatalf("the named check whose first copy hangs: %v, %v after %v and %d copies", got, err,
			time.Since(start).Round(time.Millisecond), f.sends)
	}
	if f.sends < 2 {
		t.Fatalf("%d copy sent", f.sends)
	}
}

// The probe, hung on its first copy, is answered by a second with the reads in
// it as it was without them.
func TestTheProbeWithReadsIsSentAgainWhenItsFirstCopyHangs(t *testing.T) {
	srv := etcdtest.Start(t, etcdtest.Options{})
	f := &stallFirst{}
	cli, err := clientv3.New(clientv3.Config{Endpoints: []string{srv.Endpoint}, DialTimeout: 5 * time.Second,
		DialOptions: []grpc.DialOption{grpc.WithChainUnaryInterceptor(hedgeReads, f.intercept)}})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	d := newStore(cli, cli, Config{Prefix: "/port49/"})
	if _, err := cli.Get(context.Background(), "/up"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d.ProbeWrites(ctx, ScopeShared); err != nil || f.sends < 2 {
		t.Fatalf("the probe whose first copy hangs: %v with %d copies", err, f.sends)
	}
}

// An etcd user that lost its whole role is refused every key, the one the
// compare reads included. No grant is the one to name: the role holds them
// all already, so the command would succeed and change nothing.
func TestARefusedProbeNamesNoGrantWhenTheUserLostItsRole(t *testing.T) {
	const prefix = "/port49/"
	srv := provisionedFor(t, prefix, ScopeShared)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	root := srv.Client(t, "root")
	k := newKeys(prefix)

	if _, err := root.UserRevokeRole(ctx, "port49-daemon", RoleDaemon); err != nil {
		t.Fatal(err)
	}
	if err := d.ProbeWrites(ctx, ScopeShared); !errors.Is(err, ErrRefused) {
		t.Fatalf("the probe without the role: %v", err)
	}
	got, ok, err := d.RefusedProbeGrant(ctx, ScopeShared)
	if ok || !errors.Is(err, ErrNoRole) {
		t.Errorf("a user without its role: named %v ok=%v err=%v, want no grant and ErrNoRole", got, ok, err)
	}
	if _, err := root.UserGrantRole(ctx, "port49-daemon", RoleDaemon); err != nil {
		t.Fatal(err)
	}

	// meta/ping gone and another grant too: the compare would be refused first.
	ping, receipts := covering(t, prefix, ScopeShared, k.meta("ping")), covering(t, prefix, ScopeShared, k.family(famReceipt))
	revoke(t, srv, ping)
	writeOnly(t, srv, receipts)
	got, ok, err = d.RefusedProbeGrant(ctx, ScopeShared)
	restore(t, srv, ping)
	restore(t, srv, receipts)
	if ok || !errors.Is(err, ErrNoRole) {
		t.Errorf("meta/ping and r/ gone: named %v ok=%v err=%v, want no grant and ErrNoRole", got, ok, err)
	}
	if _, ok, err := d.RefusedProbeGrant(ctx, ScopeShared); ok || err != nil {
		t.Errorf("everything restored: ok=%v err=%v", ok, err)
	}
}

// The named check's refusal is expected: it is not told as a refused login
// write, which would start another probe each time it runs.
func TestTheNamedChecksRefusalIsNotToldAsARefusedWrite(t *testing.T) {
	const prefix = "/port49/"
	srv := provisionedFor(t, prefix, ScopeShared)
	d, ctx := openAs(t, srv, "port49-daemon", prefix), context.Background()
	var c told
	d.OnWriteRefused(c.tell)
	g := covering(t, prefix, ScopeShared, newKeys(prefix).family(famByCert))
	writeOnly(t, srv, g)
	got, err := d.NamedGrants(ctx)
	restore(t, srv, g)
	if err != nil || len(got) != 1 {
		t.Fatalf("the named check: %v, %v", got, err)
	}
	if told := c.take(); len(told) != 0 {
		t.Fatalf("a refused named check was told as %v", told)
	}
}

// failingReads answers the named check's transaction as the roles refuse it and one
// key's read as an outage.
func failingReads(key string) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker,
		opts ...grpc.CallOption) error {
		switch {
		case method == "/etcdserverpb.KV/Txn":
			return rpctypes.ErrGRPCPermissionDenied
		case method == "/etcdserverpb.KV/Range" && strings.HasSuffix(string(req.(*pb.RangeRequest).Key), key):
			return status.Error(codes.Internal, "no member answers")
		}
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

// One key that gets no answer while the check is being narrowed down is an
// outage: no grant is named for it, and none after it.
func TestAnOutageOnOneKeyOfTheNamedCheckNamesNothing(t *testing.T) {
	srv := etcdtest.Start(t, etcdtest.Options{})
	cli, err := clientv3.New(clientv3.Config{Endpoints: []string{srv.Endpoint}, DialTimeout: 5 * time.Second,
		DialOptions: []grpc.DialOption{grpc.WithChainUnaryInterceptor(failingReads("/ic/_probe"))}})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	d := newStore(cli, cli, Config{Prefix: "/port49/"})
	got, err := d.NamedGrants(context.Background())
	if len(got) != 0 || err == nil || errors.Is(err, ErrRefused) || !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("the check with one key unanswered: %v, %v, want an outage and no grant", got, err)
	}
}
