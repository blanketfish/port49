package port49d

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// A broker with a directory store of its own names the one that is full.
func TestTheBrokerNamesTheDirectoryStoreWhenThatIsFull(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	p := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = p })
	writeProbeEvery = time.Second
	f := splitFleet(t)
	dsrv, _ := rolesMemberScopedOpts(t, etcd.ScopeDirectory, etcdtest.Options{TLS: true, QuotaBytes: 2 << 20})
	f.twoStoresOn(t, dsrv)
	f.judged(t)
	fillEtcd(t, f.dsrv) // the broker's start writes its key window there
	_, stop := startBrokerNoWait(t, f.broker, &out, 1)
	defer stop()
	waitWithin(t, &out, "port49-broker: directory store: etcd, the directory store, is full: it answers reads and refuses writes, "+
		"so a person's first sign-in fails, and revocations and logouts cannot be recorded. Make room, then disarm: ", 20*time.Second)
	if strings.Contains(out.String(), "the session store, is full") {
		t.Fatalf("the session store was named:\n%s", out.String())
	}
}

// The stores a broker opens say it when a write to its directory store is
// refused as a full etcd. The write is made directly on the opened handle:
// nothing the broker writes there by itself runs at a set time. What does
// write there is a revocation, a logout from the identity provider, a
// forget, and the pin or refusal of a principal the directory resolves.
func TestARunningBrokerSaysItsDirectoryStoreIsFull(t *testing.T) {
	var out syncBuffer
	p := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = p })
	writeProbeEvery = time.Second
	f := splitFleet(t)
	dsrv, _ := rolesMemberScopedOpts(t, etcd.ScopeDirectory, etcdtest.Options{TLS: true, QuotaBytes: 2 << 20})
	f.twoStoresOn(t, dsrv)
	f.judged(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	bs, _ := openBrokerFor(t, ctx, f.broker, metrics.New(prometheus.NewRegistry()), &out)
	fillEtcd(t, f.dsrv)
	err := bs.dir.get().PutRevocation(ctx, store.Revocation{Kind: store.RevocationPrincipal, Key: "user:bob@example.com", At: time.Now()})
	if !errors.Is(err, etcd.ErrNoSpace) {
		t.Fatalf("the directory write was %v, want a full etcd", err)
	}
	waitWithin(t, &out, "port49-broker: store: etcd, the directory store, is full: it answers reads and refuses writes, "+
		"so a person's first sign-in fails, and revocations and logouts cannot be recorded. Make room, then disarm: ", 5*time.Second)
	if strings.Contains(out.String(), "the session store, is full") {
		t.Fatalf("the session store was named:\n%s", out.String())
	}
	makeRoomInEtcd(t, f.dsrv)
	disarmEtcd(t, f.dsrv)
	waitUntil(t, "the recovery", func() bool {
		return strings.Contains(out.String(), "port49-broker: store: etcd, the directory store, takes the broker's writes again.")
	})
}

// A broker that started while its directory store was down serves from the
// snapshot and opens the directory later (openDirectoryLater). That store
// says its refused writes too.
func TestADirectoryStoreOpenedLateSaysItIsFull(t *testing.T) {
	var out syncBuffer
	p := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = p })
	writeProbeEvery = time.Second
	f := splitFleet(t)
	dsrv, _ := rolesMemberScopedOpts(t, etcd.ScopeDirectory, etcdtest.Options{TLS: true, QuotaBytes: 2 << 20})
	f.twoStoresOn(t, dsrv)
	f.judged(t)
	cfg, _ := loadBroker(t, f.broker)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dir := &dirHandle{}
	if err := openDirectoryLater(ctx, cfg, metrics.New(prometheus.NewRegistry()), &out, dir, "port49-broker", nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dir.close)
	fillEtcd(t, f.dsrv)
	err := dir.get().PutRevocation(ctx, store.Revocation{Kind: store.RevocationPrincipal, Key: "user:bob@example.com", At: time.Now()})
	if !errors.Is(err, etcd.ErrNoSpace) {
		t.Fatalf("the directory write was %v, want a full etcd", err)
	}
	waitWithin(t, &out, "port49-broker: store: etcd, the directory store, is full", 5*time.Second)
}

// episodeGoroutines is how many brokerWrites episodes are probing now.
func episodeGoroutines() int {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]
	return strings.Count(string(buf), "port49d.(*brokerWrites).episode")
}

// A directory store that opens late, fails its check and is closed, again and
// again through a long outage, says nothing of a full etcd and leaves no
// episode behind. Only the store that is kept says it, once, at its first
// refused write.
func TestRetriesOfTheLateDirectoryLeaveOneLineAndOneEpisode(t *testing.T) {
	var out syncBuffer
	p := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = p })
	writeProbeEvery = time.Minute // no probe in the test: the count does not wait on time
	f := splitFleet(t)
	dsrv, _ := rolesMemberScopedOpts(t, etcd.ScopeDirectory, etcdtest.Options{TLS: true, QuotaBytes: 2 << 20})
	f.twoStoresOn(t, dsrv)
	f.judged(t)
	cfg, _ := loadBroker(t, f.broker)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	before := episodeGoroutines()
	fails := 0
	dir := &dirHandle{}
	check := func(s *etcd.Store) error {
		if fails == 3 {
			return nil
		}
		fails++
		// Full after the open, as the check's own write finds it; made room again so that the next open can pass.
		fillEtcd(t, f.dsrv)
		_ = s.PutRevocation(ctx, store.Revocation{Kind: store.RevocationPrincipal, Key: "user:bob@example.com", At: time.Now()})
		makeRoomInEtcd(t, f.dsrv)
		disarmEtcd(t, f.dsrv)
		return fmt.Errorf("%w: the check met an outage", store.ErrUnavailable)
	}
	if err := openDirectoryLater(ctx, cfg, metrics.New(prometheus.NewRegistry()), &out, dir, "port49-broker", check); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dir.close)
	if n := count(out.String(), "port49-broker: store: etcd, the directory store, is full"); n != 0 {
		t.Fatalf("%d lines from stores that were closed:\n%s", n, out.String())
	}
	fillEtcd(t, f.dsrv)
	_ = dir.get().PutRevocation(ctx, store.Revocation{Kind: store.RevocationPrincipal, Key: "user:bob@example.com", At: time.Now()})
	_ = dir.get().PutRevocation(ctx, store.Revocation{Kind: store.RevocationPrincipal, Key: "user:carol@example.com", At: time.Now()})
	if n := count(out.String(), "port49-broker: store: etcd, the directory store, is full"); n != 1 {
		t.Fatalf("%d lines, want 1:\n%s", n, out.String())
	}
	if got := episodeGoroutines() - before; got != 1 {
		t.Fatalf("%d episodes running after the retries, want 1", got)
	}
}
