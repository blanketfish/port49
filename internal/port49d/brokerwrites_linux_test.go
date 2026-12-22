package port49d

import (
	"context"
	"errors"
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
