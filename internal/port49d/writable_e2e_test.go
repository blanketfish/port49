package port49d

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// smallEtcd is a split daemon's config on a member that is full after a few
// hundred small records.
func smallEtcd(t *testing.T) (daemonCfg string, srv *etcdtest.Server) {
	t.Helper()
	daemonCfg, _, srv = etcdSplitServerOpts(t, minimalPolicy, nil, etcdtest.Options{TLS: true, QuotaBytes: 2 << 20})
	return daemonCfg, srv
}

// fillEtcd writes outside port49's keyspace until etcd refuses for space.
func fillEtcd(t *testing.T, srv *etcdtest.Server) {
	t.Helper()
	root, val := srv.Client(t, "root"), strings.Repeat("x", 4096)
	for i := 0; i < 5000; i++ {
		if _, err := root.Put(context.Background(), fmt.Sprintf("/fill/%d", i), val); err != nil {
			if !strings.Contains(err.Error(), "database space exceeded") {
				t.Fatalf("filling etcd: %v", err)
			}
			return
		}
	}
	t.Fatal("etcd took 5000 records of 4 KiB under a 2 MiB quota")
}

// makeRoomInEtcd deletes the fill, compacts and defragments.
func makeRoomInEtcd(t *testing.T, srv *etcdtest.Server) {
	t.Helper()
	root, ctx := srv.Client(t, "root"), context.Background()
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

func disarmEtcd(t *testing.T, srv *etcdtest.Server) {
	t.Helper()
	if _, err := srv.Client(t, "root").AlarmDisarm(context.Background(), &clientv3.AlarmMember{}); err != nil {
		t.Fatalf("disarming: %v", err)
	}
}

// openOn is a cold openStores on cfg, with what it said, its /readyz and the
// state it left.
func openOn(t *testing.T, cfg config.Config) (err error, said string, rd *readiness, ws *writeState, m *metrics.Metrics) {
	t.Helper()
	keys, kerr := cfg.EncryptionKeys()
	if kerr != nil {
		t.Fatal(kerr)
	}
	var out syncBuffer
	rd, ws, m = newReadiness(), &writeState{}, metrics.New(prometheus.NewRegistry())
	ws.bind(m)
	sts, err := openStores(context.Background(), cfg, keys, m, &out, rd, false, func(error) {}, crypt.NewLedger(),
		newKeyAlarm(), store.NewMarks(), testDirectoryCache(), ws)
	if err == nil {
		sts.close()
	}
	return err, out.String(), rd, ws, m
}

// A start on a full etcd says that etcd is full, not that it does not answer,
// and ends at start_timeout with the same sentence, under enforced and
// unenforced roles alike. Before the write probe an unenforced start opened
// its listeners on a full etcd.
func TestAStartOnAFullEtcdSaysItIsFull(t *testing.T) {
	for _, roles := range []string{config.RolesEnforced, config.RolesUnenforced} {
		t.Run(roles, func(t *testing.T) {
			daemonCfg, srv := smallEtcd(t)
			fillEtcd(t, srv)
			cfg, err := config.Load(daemonCfg)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Stores.Session.Etcd.Roles = roles
			cfg.Stores.Session.Etcd.StartTimeout = 10 * time.Second
			err, said, rd, ws, m := openOn(t, cfg)
			if err == nil {
				t.Fatalf("the start opened its stores on a full etcd; it said:\n%s", said)
			}
			for _, want := range []string{"is full: it answers reads and refuses writes", "is not starting",
				"start_timeout (10s)", "Compact and defragment etcd, then run 'etcdctl alarm disarm'"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the start ended with %q, without %q", err, want)
				}
			}
			for _, not := range []string{"did not answer", "not answering", "Check that etcd is running", "store-roles"} {
				if strings.Contains(err.Error(), not) || strings.Contains(said, not) {
					t.Errorf("a full etcd was said as %q:\n%v\n%s", not, err, said)
				}
			}
			if !strings.Contains(said, "is full") || !strings.Contains(said, "keeps its listeners closed") {
				t.Errorf("the wait said:\n%s", said)
			}
			if !ws.isClosed() || testutil.ToFloat64(m.StoreWritable) != 0 || !strings.Contains(*rd.why.Load(), "is full") {
				t.Errorf("after the start: closed for writes %v, port49_store_writable %v, /readyz %q", ws.isClosed(),
					testutil.ToFloat64(m.StoreWritable), *rd.why.Load())
			}
		})
	}
}

// A start whose role may not write one family: enforced roles keep the
// refusal that names the grant, and unenforced roles, whose check is
// skipped, no longer open on it.
func TestAStartUnderARoleThatMayNotWriteIsRefused(t *testing.T) {
	for _, roles := range []string{config.RolesEnforced, config.RolesUnenforced} {
		t.Run(roles, func(t *testing.T) {
			daemonCfg, _, srv := etcdSplitServer(t)
			c, ctx := "/port49/v1/c/", context.Background()
			root := srv.Client(t, "root")
			if _, err := root.RoleRevokePermission(ctx, etcdstore.RoleDaemon, c, clientv3.GetPrefixRangeEnd(c)); err != nil {
				t.Fatal(err)
			}
			if _, err := root.RoleGrantPermission(ctx, etcdstore.RoleDaemon, c, clientv3.GetPrefixRangeEnd(c),
				clientv3.PermissionType(clientv3.PermRead)); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(daemonCfg)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Stores.Session.Etcd.Roles = roles
			err, said, _, _, _ := openOn(t, cfg)
			var fault *storeFault
			if !errors.As(err, &fault) {
				t.Fatalf("the start: %v, want a store fault; it said:\n%s", err, said)
			}
			want := "etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/c/ "
			if roles == config.RolesUnenforced {
				want = "role in etcd may not read or write a key that every token login needs, so token logins fail. Give its role the grants 'port49d store-roles' prints."
			}
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("the start ended with %q, without %q", err, want)
			}
		})
	}
}

// The whole process on a full etcd. An idle port49d closes its listeners at
// the next write probe, resets held connections, and says why on stderr, on
// /readyz and on port49_store_writable. A disarm that made no room does not
// open it. Room made and the alarm disarmed, it opens by itself after five
// accepted probes.
func TestAFullEtcdClosesAnIdleDaemonUntilRoomIsMade(t *testing.T) {
	every := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = every })
	writeProbeEvery = 200 * time.Millisecond
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	daemonCfg, srv := smallEtcd(t)
	tacacs := startSplitDaemon(t, daemonCfg, &out, 1)
	held, err := net.DialTimeout("tcp", tacacs, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	scrape := func(path string) (int, string) {
		t.Helper()
		ms := regexp.MustCompile(`port49d: metrics on (127\.0\.0\.1:\d+)`).FindAllStringSubmatch(out.String(), -1)
		resp, err := http.Get("http://" + ms[len(ms)-1][1] + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if _, body := scrape("/metrics"); !strings.Contains(body, "port49_store_writable 1") {
		t.Fatal("port49_store_writable is not 1 on a healthy store")
	}

	fillEtcd(t, srv)
	waitWithin(t, &out, "closing every listener so that devices use their local method", 15*time.Second)
	if !strings.Contains(out.String(), "port49d: store: etcd, the session store, is full: it answers reads and refuses "+
		"writes, so no token login can work. Compact and defragment etcd, then run 'etcdctl alarm disarm'. port49d "+
		"opens again by itself; closing every listener") {
		t.Fatalf("the close does not say that etcd is full:\n%s", out.String())
	}
	if strings.Contains(out.String(), "consecutive store health checks failed") {
		t.Fatalf("the health checks closed it: they only read, and a full etcd answers reads:\n%s", out.String())
	}
	held.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := held.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("a held connection when the listeners closed for writes: %v, want a reset", err)
	}
	waitCountWithin(t, &out, "port49d: metrics on ", 2, 20*time.Second)
	waitWithin(t, &out, "keeps its listeners closed", 20*time.Second)
	if code, body := scrape("/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, "is full") ||
		!strings.Contains(body, "etcdctl alarm disarm") {
		t.Fatalf("/readyz while closed for a full etcd: %d %q", code, body)
	}
	if _, body := scrape("/metrics"); !strings.Contains(body, "port49_store_writable 0") {
		t.Fatal("port49_store_writable is not 0 in the run after the close")
	}

	disarmEtcd(t, srv) // no room made: etcd raises the alarm again at the next write
	time.Sleep(3 * time.Second)
	if c, err := net.DialTimeout("tcp", tacacs, time.Second); err == nil {
		c.Close()
		t.Fatalf("TACACS+ listens after a disarm that made no room:\n%s", out.String())
	}
	if strings.Contains(out.String(), "write probes were accepted") {
		t.Fatalf("the listeners opened after a disarm that made no room:\n%s", out.String())
	}

	makeRoomInEtcd(t, srv)
	disarmEtcd(t, srv)
	waitWithin(t, &out, "the listeners open after 5 consecutive write probes are accepted", 30*time.Second)
	waitWithin(t, &out, "port49d: store: 5 consecutive write probes were accepted", 30*time.Second)
	waitCountWithin(t, &out, "port49d: listening on ", 2, 30*time.Second)
	if code, body := scrape("/readyz"); code != http.StatusOK {
		t.Fatalf("/readyz after the listeners opened: %d %q", code, body)
	}
	if _, body := scrape("/metrics"); !strings.Contains(body, "port49_store_writable 1") {
		t.Fatal("port49_store_writable is not 1 after the listeners opened")
	}
}
