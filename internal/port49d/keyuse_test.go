package port49d

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/keyring"
	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/keyuse"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

var kuAddr = netip.MustParseAddr("192.0.2.1")

// slowKeyUses is a store.KeyUses whose puts hang until released, then fail.
type slowKeyUses struct {
	mu      sync.Mutex
	hold    chan struct{}
	drops   []string
	entered chan struct{}
}

func (s *slowKeyUses) wait(ctx context.Context) error {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	select {
	case <-s.hold:
		return errors.New("store gone")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *slowKeyUses) DropKeyUses(context.Context) error { return nil }
func (s *slowKeyUses) KeyUses(context.Context) ([]store.KeyUse, []store.KeyReporter, error) {
	return nil, nil, nil
}
func (s *slowKeyUses) PruneKeyUses(context.Context, time.Time, time.Time) (int, error) { return 0, nil }

func (s *slowKeyUses) PutKeyUses(ctx context.Context, _ []store.KeyUse) error { return s.wait(ctx) }
func (s *slowKeyUses) PutKeyReporter(ctx context.Context, _ store.KeyReporter) (*store.KeyReporter, error) {
	return nil, s.wait(ctx)
}
func (s *slowKeyUses) DropKeyVersion(_ context.Context, ref string, v int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drops = append(s.drops, fmt.Sprintf("%s/%d", ref, v))
	return nil
}

// A login marks the key through KeySeen, and no store is ever in its way: with
// every put hanging, ten thousand marks still finish at once.
func TestKeySeenNeverWaitsForTheStore(t *testing.T) {
	tr := keyuse.New("aaa-1", time.Now)
	slow := &slowKeyUses{hold: make(chan struct{}), entered: make(chan struct{}, 1)}
	t.Cleanup(func() { close(slow.hold) })
	mark := markKeyUse(&keyring.Seen{}, tr)
	tr.Mark("leaf-01", "prod", 2, kuAddr)
	go tr.Save(context.Background(), slow) // hangs inside the store
	select {
	case <-slow.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the pass never reached the store")
	}
	done := make(chan struct{})
	go func() {
		for i := range 10000 {
			mark(fmt.Sprintf("dev-%d", i%40), "prod", 2, kuAddr)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a mark waited for a store that hangs")
	}
}

func TestKeySeenMarksTheMetricsCountToo(t *testing.T) {
	var seen keyring.Seen
	markKeyUse(&seen, keyuse.New("aaa-1", time.Now))("leaf-01", "prod", 2, kuAddr)
	if seen.Count("prod", 2) != 1 {
		t.Fatal("the count that port49_key_version_devices reads was not marked")
	}
	markKeyUse(&seen, nil)("leaf-02", "prod", 2, kuAddr) // no tracker: the count alone
	if seen.Count("prod", 2) != 2 {
		t.Fatal("a nil tracker stopped the count")
	}
}

func set(current int, accept ...int) keyset.Set {
	s := keyset.Set{Current: keyset.Version{Version: current}}
	for _, a := range accept {
		s.Accept = append(s.Accept, keyset.Version{Version: a})
	}
	return s
}

// A version that moves to accept or retired stays; only a version the new
// policy no longer names is withdrawn.
func TestAReloadWithdrawsOnlyVersionsThatAreGone(t *testing.T) {
	old := map[string]keyset.Set{
		"prod": {Current: keyset.Version{Version: 3}, Accept: []keyset.Version{{Version: 2}}, Retired: []keyset.Version{{Version: 1}}},
		"lab":  set(1),
		"gone": set(5),
	}
	next := map[string]keyset.Set{
		// 3 moved to accept, 2 to retired, 1 is gone, 4 is new
		"prod": {Current: keyset.Version{Version: 4}, Accept: []keyset.Version{{Version: 3}}, Retired: []keyset.Version{{Version: 2}}},
		"lab":  set(1),
	}
	tr := keyuse.New("aaa-1", time.Now)
	slow := &slowKeyUses{hold: make(chan struct{}), entered: make(chan struct{}, 1)}
	withdrawGone(tr, old, next)
	_ = tr.Save(context.Background(), &dropsOnly{slowKeyUses: slow})
	slow.mu.Lock()
	got := slices.Clone(slow.drops)
	slow.mu.Unlock()
	slices.Sort(got)
	if want := []string{"gone/5", "prod/1"}; !slices.Equal(got, want) {
		t.Fatalf("withdrawn %v, want %v", got, want)
	}
}

// dropsOnly is a store that takes every call and keeps the drops.
type dropsOnly struct{ *slowKeyUses }

func (d *dropsOnly) PutKeyUses(context.Context, []store.KeyUse) error { return nil }
func (d *dropsOnly) PutKeyReporter(context.Context, store.KeyReporter) (*store.KeyReporter, error) {
	return nil, nil
}

func TestACleanStopMarksTheReportStoppedAndKeepsTheUses(t *testing.T) {
	mem := memory.New(time.Now)
	tr := keyuse.New("aaa-1", time.Now)
	var out syncBuffer
	run := startKeyUse(context.Background(), tr, mem, time.Second, "port49d", &out, nil)
	_, rs, _ := mem.KeyUses(context.Background())
	if len(rs) != 1 || rs[0].Server != "aaa-1" {
		t.Fatalf("the start must report before the listeners open: %+v", rs)
	}
	tr.Mark("leaf-01", "prod", 2, kuAddr)
	run.stop()
	us, rs, _ := mem.KeyUses(context.Background())
	if len(rs) != 1 || !rs[0].Stopped || len(us) != 1 {
		t.Fatalf("a clean stop writes every use and marks its own record stopped: %+v %+v", us, rs)
	}
}

// With etcd down a stop goes on without the save: it ends in about two seconds.
func TestAStopDuringAnEtcdOutageEndsInTime(t *testing.T) {
	tr := keyuse.New("aaa-1", time.Now)
	slow := &slowKeyUses{hold: make(chan struct{}), entered: make(chan struct{}, 1)}
	t.Cleanup(func() { close(slow.hold) })
	var out syncBuffer
	run := startKeyUse(context.Background(), tr, slow, 50*time.Millisecond, "port49d", &out, nil)
	tr.Mark("leaf-01", "prod", 2, kuAddr)
	begun := time.Now()
	run.stop()
	if d := time.Since(begun); d > 4*time.Second {
		t.Fatalf("the stop took %v", d)
	}
	// One line says how many uses were left, and that the record is not marked stopped.
	text := out.String()
	if i := strings.Index(text, "stopped before 1 record of which TACACS+ keys the devices use was written"); i < 0 ||
		!strings.Contains(text, "not marked stopped") {
		t.Fatalf("the stop must say what it left: %q", text)
	}
}

func TestTheKeyUseTextsSayWhatToDo(t *testing.T) {
	var out syncBuffer
	grant := func() string {
		return "etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/ku/"
	}
	say := keyUseSayer("port49d", &out, grant)
	say(fmt.Errorf("%w: permission denied", store.ErrRefused))
	say(errors.New("store: unavailable: deadline"))
	say(nil)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := []string{
		"port49d: etcd refuses to save " + keyUsePhrase + ". Logins work. `port49 keys status` can't answer until you run, as etcd's root: " + grant(),
		"port49d: " + keyUsePhrase + " can't be saved right now (store: unavailable: deadline). Logins aren't affected. port49d tries again every 30 seconds.",
		"port49d: " + keyUsePhrase + " can be stored again.",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// An install whose etcd role is the one an older port49 printed starts, serves
// logins and says the one command that is missing (decision 83 ruling 6). With
// the grant, the use of a key reaches etcd.
func TestAnOldEtcdRoleStartsServesAndSaysTheGrant(t *testing.T) {
	old := keyUseEvery
	t.Cleanup(func() { keyUseEvery = old })
	keyUseEvery = 200 * time.Millisecond
	var out, log syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, &log
	f := splitFleet(t)
	const ku = "/port49/v1/ku/"
	root := f.srv.Client(t, "root")
	if _, err := root.RoleRevokePermission(context.Background(), "port49_daemon", ku, clientv3.GetPrefixRangeEnd(ku)); err != nil {
		t.Fatal(err)
	}
	api, _ := startBroker(t, f.broker, &out, 1)
	waitFor(t, &out, "runner: recorded bundle ")
	tacacs, _ := runSplitDaemon(t, f.daemon, &out, 1)
	dev := tacacsClient{t: t, addr: tacacs, key: []byte("run-test-secret")}
	grantLine := "etcdctl role grant-permission port49_daemon readwrite --prefix=true " + ku
	waitWithin(t, &out, "port49d: etcd refuses to save "+keyUsePhrase+". Logins work.", 10*time.Second)
	waitWithin(t, &out, grantLine, 5*time.Second)
	if st := dev.login("alice", mintOn(t, api, f.pki, "leaf1")); st != wire.AuthenStatusPass {
		t.Fatalf("a login with the old role: %s", authenName(st))
	}
	time.Sleep(time.Second)
	if n := strings.Count(out.String(), grantLine); n != 1 {
		t.Fatalf("the grant line was said %d times in a spell of failures:\n%s", n, out.String())
	}
	if strings.Contains(out.String(), "closing every listener") {
		t.Fatalf("a missing key-use grant closed the listeners:\n%s", out.String())
	}

	// The command is run: the next pass stores the use, and says so.
	if _, err := root.RoleGrantPermission(context.Background(), "port49_daemon", ku, clientv3.GetPrefixRangeEnd(ku),
		clientv3.PermissionType(clientv3.PermReadWrite)); err != nil {
		t.Fatal(err)
	}
	waitWithin(t, &out, "port49d: "+keyUsePhrase+" can be stored again.", 10*time.Second)
	if st := dev.login("alice", mintOn(t, api, f.pki, "leaf1")); st != wire.AuthenStatusPass {
		t.Fatalf("a login after the grant: %s", authenName(st))
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := root.Get(context.Background(), ku+"d/", clientv3.WithPrefix(), clientv3.WithKeysOnly())
		if err == nil && len(resp.Kvs) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no use of a key reached etcd")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestTwoPort49dWithOneNameAreSaidOnceInTheLog(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	clk := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	tick := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	mem := memory.New(clk)
	ctx := context.Background()
	one := keyuse.New("aaa-1", clk)
	tick(time.Minute)
	two := keyuse.New("aaa-1", clk)
	var out syncBuffer
	tick(time.Second)
	_ = one.Save(ctx, mem)
	tick(time.Second)
	run := startKeyUse(ctx, two, mem, time.Second, "port49d", &out, nil)
	defer run.join()
	for range 4 {
		tick(30 * time.Second)
		_ = one.Save(ctx, mem)
		tick(time.Second)
		_ = two.Save(ctx, mem)
	}
	want := "port49d: Two port49d servers use the name aaa-1, so `port49 keys status` can't tell them apart. Give each its own hostname, then restart them after checking that the store is reachable, because a start waits for it.\n"
	if got := out.String(); strings.Count(got, want) != 1 {
		t.Fatalf("log = %q, want the line once", got)
	}
}
