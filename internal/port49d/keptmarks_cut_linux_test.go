package port49d

import (
	"errors"
	"os"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// A session store that has its saved copies put back as they were before a
// revocation does not undo it at a port49d that restarts while the directory
// store does not answer: the marks port49d keeps on its own disk are added.
func TestKeptMarksASavedCopyPutBackUndoesNothingAtARestartInACut(t *testing.T) {
	var out, log syncBuffer
	e, o, every := stderr, stdout, snapshotEvery
	t.Cleanup(func() { stderr, stdout, snapshotEvery = e, o, every })
	stderr, stdout, snapshotEvery = &out, &log, time.Second
	keptMarksEvery = 200 * time.Millisecond
	t.Cleanup(func() { keptMarksEvery = time.Second })
	f := splitFleet(t)
	f.twoStores(t)
	f.judged(t)
	api1, stopB := startBroker(t, f.broker, &out, 1)
	addr1, stopD := runSplitDaemon(t, f.daemon, &out, 1)
	loginSession(t, tacacsClient{t: t, addr: addr1, key: []byte("run-test-secret")}, mintOn(t, api1, f.pki, "leaf1"), &log)
	unused := mintOn(t, api1, f.pki, "leaf1")
	waitSnapshots(t, f.srv, 2)
	root := f.srv.Client(t, "root")
	var saved []*mvccpb.KeyValue
	for _, fam := range []string{"c/", "lw/", "t/", "tp/", "tc/", "ds/"} {
		r, err := root.Get(t.Context(), "/port49/v1/"+fam, clientv3.WithPrefix())
		if err != nil {
			t.Fatal(err)
		}
		saved = append(saved, r.Kvs...)
	}
	cfg, err := config.Load(f.daemon)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := askRevoke(f.broker, revokeReq{Principal: "user:alice@example.com"}); err != nil || r.Error != "" {
		t.Fatalf("the revocation failed: %v %q", err, r.Error)
	}
	for deadline := time.Now().Add(20 * time.Second); keptMarkCount(t, cfg) != 1; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the mark was not kept on port49d's disk")
		}
	}
	time.Sleep(2 * time.Second) // every saved copy holds the mark
	f.dproxy.Hang(true)
	f.ddproxy.Hang(true)
	if err := stopD(); errors.Is(err, errDidNotStop) {
		t.Fatal(err)
	}
	if err := stopB(); errors.Is(err, errDidNotStop) {
		t.Fatal(err)
	}
	for _, kv := range saved {
		if _, err := root.Put(t.Context(), string(kv.Key), string(kv.Value)); err != nil {
			t.Fatal(err)
		}
	}
	addr, _ := runSplitDaemon(t, f.daemon, &out, 2)
	dev := tacacsClient{t: t, addr: addr, key: []byte("run-test-secret")}
	const inForce = `port49_revocations_in_force{by="principal"}`
	if n := metricAt(t, daemonMetrics(t, &out), inForce); n != 1 {
		t.Fatalf("%v marks in force after the put-back, want 1", n)
	}
	if dev.permits("alice", "show", "version") {
		t.Fatal("the open session is permitted after the put-back")
	}
	if st := dev.login("alice", unused); st == wire.AuthenStatusPass {
		t.Fatal("a token minted before the revocation logs in after the put-back")
	}
}

// With no file, a start in a cut serves from the saved copies alone.
func TestKeptMarksAStartWithNoFileServesFromTheCopies(t *testing.T) {
	var out, log syncBuffer
	e, o, every := stderr, stdout, snapshotEvery
	t.Cleanup(func() { stderr, stdout, snapshotEvery = e, o, every })
	stderr, stdout, snapshotEvery = &out, &log, time.Second
	keptMarksEvery = 200 * time.Millisecond
	t.Cleanup(func() { keptMarksEvery = time.Second })
	f := splitFleet(t)
	f.twoStores(t)
	f.judged(t)
	api, stopB := startBroker(t, f.broker, &out, 1)
	_, stopD := runSplitDaemon(t, f.daemon, &out, 1)
	waitSnapshots(t, f.srv, 2)
	cfg, err := config.Load(f.daemon)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(keptMarksPath(cfg.Accounting.SpoolPath)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no file was written")
		}
	}
	time.Sleep(2 * time.Second)
	token := mintOn(t, api, f.pki, "leaf1")
	f.ddproxy.Hang(true)
	if err := stopD(); errors.Is(err, errDidNotStop) {
		t.Fatal(err)
	}
	if err := os.Remove(keptMarksPath(cfg.Accounting.SpoolPath)); err != nil {
		t.Fatal(err)
	}
	dev := tacacsClient{t: t, addr: startSplitDaemon(t, f.daemon, &out, 2), key: []byte("run-test-secret")}
	loginSession(t, dev, token, &log)
	if !dev.permits("alice", "show", "version") {
		t.Fatal("a start in a cut with no file did not serve")
	}
	if err := stopB(); errors.Is(err, errDidNotStop) {
		t.Fatal(err)
	}
}

// keptMarkCount is how many marks port49d's file holds, 0 when there is none.
func keptMarkCount(t *testing.T, cfg config.Config) int {
	t.Helper()
	var k keptMarks
	k.path = keptMarksPath(cfg.Accounting.SpoolPath)
	v := snapshotView{}
	k.prefix, k.out = cfg.Stores.Directory.Etcd.Prefix, &syncBuffer{}
	k.add(&v, time.Hour)
	return len(v.marks)
}
