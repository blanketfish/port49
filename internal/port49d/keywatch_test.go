package port49d

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/store/crypt"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// keyProc is one process's half of the key check: its start (or, for a
// broker, its takeover) and its running read, on a real store.
type keyProc struct {
	name   string
	broker bool
	w      *keyWatch
	out    *bytes.Buffer
}

// window is keys "cur" or "cur,prev".
func window(ids string) crypt.Keys {
	cur, prev, two := strings.Cut(ids, ",")
	k := crypt.Keys{Current: crypt.Key{ID: cur}}
	if two {
		k.Previous = &crypt.Key{ID: prev}
	}
	return k
}

// startKeyProc is a process starting with the keys ids names: port49d checks
// the record, and a broker takes over and writes its own.
func startKeyProc(t *testing.T, s *etcdstore.Store, name string, broker bool, ids string) *keyProc {
	t.Helper()
	p := &keyProc{name: name, broker: broker, out: &bytes.Buffer{}}
	p.w = &keyWatch{proc: "port49d", keys: window(ids), m: metrics.New(prometheus.NewRegistry()), out: p.out,
		alarm: newKeyAlarm()}
	if broker {
		p.w.proc = "port49-broker"
	}
	if err := checkSealKeysAs(context.Background(), p.w.proc, s, p.w.keys, p.w.m, p.out, 5*time.Second, p.w.alarm,
		broker); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *keyProc) gauge() float64 { return testutil.ToFloat64(p.w.m.CryptStoreKeyUnknown) }

// A two-step rotation never pages and never says a word, in any order of
// restarts, and with the work going back to a broker not yet restarted. Every
// process reads the record after every restart.
func TestATwoStepRotationNeverPages(t *testing.T) {
	_, s := sealKeysStore(t)
	procs := map[string]*keyProc{}
	restart := func(name, ids string) {
		t.Helper()
		procs[name] = startKeyProc(t, s, name, strings.HasPrefix(name, "broker"), ids)
		for _, p := range procs {
			p.w.read(context.Background(), s)
			if p.gauge() != 0 || p.out.Len() != 0 {
				t.Fatalf("after %s restarted with %s, %s pages: %q", name, ids, p.name, p.out.String())
			}
		}
	}
	for _, name := range []string{"broker-a", "broker-b", "port49d-a", "port49d-b"} {
		restart(name, "e1")
	}
	// Step 1: the new key as previous.
	for _, name := range []string{"port49d-a", "broker-a", "broker-b", "port49d-b"} {
		restart(name, "e1,e2")
	}
	// Step 2: the swap. broker-a swaps, then broker-b, still on the old
	// order, takes the work back.
	restart("broker-a", "e2,e1")
	restart("broker-b", "e1,e2")
	restart("port49d-a", "e2,e1")
	restart("broker-b", "e2,e1")
	restart("port49d-b", "e2,e1")
	// Step 3: the old key goes.
	for _, name := range []string{"port49d-b", "broker-a", "port49d-a", "broker-b"} {
		restart(name, "e2")
	}
}

// Step 2 before step 1 is done everywhere pages on the process step 1 missed,
// and on no other.
func TestARotationOutOfOrderPagesWhereTheKeyIsMissing(t *testing.T) {
	_, s := sealKeysStore(t)
	startKeyProc(t, s, "broker", true, "e1,e2")
	ready := startKeyProc(t, s, "ready", false, "e1,e2")
	missed := startKeyProc(t, s, "missed", false, "e1")
	startKeyProc(t, s, "broker", true, "e2,e1")
	for range 3 {
		ready.w.read(context.Background(), s)
		missed.w.read(context.Background(), s)
	}
	if ready.gauge() != 0 || ready.out.Len() != 0 {
		t.Fatalf("a process holding both pages: %q", ready.out.String())
	}
	if missed.gauge() != 1 || strings.Count(missed.out.String(), "\n") != 1 ||
		!strings.Contains(missed.out.String(), `is now "e2"`) {
		t.Fatalf("gauge %v, said %q", missed.gauge(), missed.out.String())
	}
}

// Through a store that stops answering the gauge keeps its value, 0 and 1
// alike, and a change made meanwhile is seen once the store answers.
func TestTheKeyGaugeKeepsItsValueWhileTheStoreIsAway(t *testing.T) {
	srv := etcdtest.Start(t, etcdtest.Options{})
	direct, err := etcdstore.Open(etcdstore.Config{Endpoints: []string{srv.Endpoint}})
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	proxy := etcdtest.NewProxy(t, strings.TrimPrefix(srv.Endpoint, "http://"))
	s, err := etcdstore.Open(etcdstore.Config{Endpoints: []string{"http://" + proxy.Addr()}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	put := func(id string) {
		t.Helper()
		if err := direct.PutSealKeys(context.Background(), etcdstore.SealKeys{Current: id}); err != nil {
			t.Fatal(err)
		}
	}
	m := metrics.New(prometheus.NewRegistry())
	var out, floorOut syncBuffer
	w := &keyWatch{proc: "port49d", keys: window("e1"), m: m, out: &out, alarm: newKeyAlarm()}
	gauge := func() float64 { return testutil.ToFloat64(m.CryptStoreKeyUnknown) }
	f := newRestoreFloor(&floorOut, time.Now)
	f.attach(filepath.Join(safeDir(t), "x.restore.json"), "/port49/")
	f.begin(m)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); f.keep(ctx, s, 500*time.Millisecond, w.saw) }()
	defer func() { cancel(); <-done }()
	// away hangs the store, waits for reads to fail, and checks the gauge.
	away := func(want float64, meanwhile string) {
		t.Helper()
		proxy.Hang(true)
		defer proxy.Hang(false)
		time.Sleep(1500 * time.Millisecond) // a read on its way when the hang began is over
		before, said := gauge(), out.String()
		put(meanwhile)
		for range 30 {
			time.Sleep(100 * time.Millisecond)
			if gauge() != want || before != want || out.String() != said {
				t.Fatalf("with the store away the gauge reads %v, want %v; said %q", gauge(), want, out.String())
			}
		}
	}
	put("e1")
	away(0, "e2")
	waitFor(t, &out, `is now "e2"`)
	waitUntil(t, "the page", func() bool { return gauge() == 1 })
	away(1, "e1")
	waitFor(t, &out, `is now "e1", which this port49d holds`)
	waitUntil(t, "the page to clear", func() bool { return gauge() == 0 })
	if n := strings.Count(out.String(), "\n"); n != 2 {
		t.Fatalf("said %d lines, want 2:\n%s", n, out.String())
	}
}

// A record that is gone, does not decode or names no key changes nothing in a
// running process, whichever value the gauge has.
func TestAnUnreadableKeyRecordChangesNothing(t *testing.T) {
	srv, s := sealKeysStore(t)
	root, ctx := srv.Client(t, "root"), context.Background()
	const key = "/port49/v1/meta/seal_keys"
	for _, first := range []struct {
		id   string
		want float64
	}{{"e1", 0}, {"e2", 1}} {
		if _, err := root.Put(ctx, key, `{"current":"e1"}`); err != nil {
			t.Fatal(err)
		}
		p := startKeyProc(t, s, "port49d", false, "e1")
		if err := s.PutSealKeys(ctx, etcdstore.SealKeys{Current: first.id}); err != nil {
			t.Fatal(err)
		}
		p.w.read(ctx, s)
		said := p.out.String()
		for _, body := range []string{"not json", "{}", ""} {
			var err error
			if body == "" {
				_, err = root.Delete(ctx, key)
			} else {
				_, err = root.Put(ctx, key, body)
			}
			if err != nil {
				t.Fatal(err)
			}
			p.w.read(ctx, s)
			if p.gauge() != first.want || p.out.String() != said {
				t.Fatalf("record %q after %q: gauge %v, want %v; said %q", body, first.id, p.gauge(), first.want,
					p.out.String())
			}
		}
	}
}

// The process that reports a key it lacks may be the one with the wrong key. Adding the store's key as its previous
// one would then silence the page and leave its own sessions refused everywhere else, so every line about a missing
// key has the operator compare the keys before changing one.
func TestEveryMissingKeyLineSaysToCompareTheKeysFirst(t *testing.T) {
	_, s := sealKeysStore(t)
	startKeyProc(t, s, "broker", true, "e1")
	start := startKeyProc(t, s, "port49d", false, "wrong").out.String()
	running := startKeyProc(t, s, "port49d", false, "e1")
	startKeyProc(t, s, "broker", true, "e2")
	running.w.read(context.Background(), s)
	var record bytes.Buffer
	unopenableSayer("port49d", window("wrong"), &record, time.Now)("context", "e1", crypt.ErrUnknownKey)
	for what, line := range map[string]string{"start": start, "running": running.out.String(), "record": record.String()} {
		if !strings.Contains(line, "Compare encryption.current on every port49 process. If one process has a wrong key, "+
			"correct it there") || !strings.Contains(line, "give every process both keys") || strings.Count(line, "\n") != 1 {
			t.Errorf("%s: %q", what, line)
		}
	}
}

// A broker that took over without the store's key keeps paging after its own
// key is in the record: the sessions under the missing one are still refused,
// and nothing in the store shows it. port49d, which overwrote nothing, clears.
func TestATakeoverWithoutTheKeyPagesUntilARestart(t *testing.T) {
	_, s := sealKeysStore(t)
	ctx := context.Background()
	startKeyProc(t, s, "broker", true, "e1")
	d := startKeyProc(t, s, "port49d", false, "e2")
	if d.gauge() != 1 {
		t.Fatal("a start without the key does not page")
	}
	b := startKeyProc(t, s, "broker", true, "e2")
	for range 2 {
		b.w.read(ctx, s)
		d.w.read(ctx, s)
	}
	if b.gauge() != 1 || strings.Count(b.out.String(), "\n") != 1 {
		t.Fatalf("the broker that wrote over the key: gauge %v, said %q", b.gauge(), b.out.String())
	}
	if d.gauge() != 0 {
		t.Fatalf("port49d with the store's key held: gauge %v", d.gauge())
	}
	// After a broker set a wrong key, the one that pages is the next to take
	// over, not the one corrected: here a healthy one took over meanwhile.
	startKeyProc(t, s, "broker", true, "wrong")
	healthy := startKeyProc(t, s, "broker", true, "e2")
	fixed := startKeyProc(t, s, "broker", true, "e2")
	for _, p := range []*keyProc{healthy, fixed} {
		p.w.read(ctx, s)
	}
	if healthy.gauge() != 1 || fixed.gauge() != 0 {
		t.Fatalf("the healthy broker: gauge %v, the corrected one: %v", healthy.gauge(), fixed.gauge())
	}
	if again := startKeyProc(t, s, "broker", true, "e2"); again.gauge() != 0 {
		t.Fatalf("the broker restarted: gauge %v", again.gauge())
	}
}

const keyGauge = "port49_crypt_store_key_unknown"

// withKeyID rewrites the port49-broker.yaml at cfg so its current key is id.
func withKeyID(t *testing.T, cfg, from, id string) {
	t.Helper()
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	was, now := "current: {id: "+from+",", "current: {id: "+id+","
	if strings.Count(string(body), was) != 1 {
		t.Fatalf("%s does not name %q once", cfg, was)
	}
	if err := os.WriteFile(cfg, []byte(strings.Replace(string(body), was, now, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// waitGauge waits for the key gauge at addr to read want.
func waitGauge(t *testing.T, addr string, want float64, d time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(d); scrapeGauge(t, addr, keyGauge) != want; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s at %s is still %v after %v", keyGauge, addr, 1-want, d)
		}
	}
}

// A port49-broker that starts with a key a running port49d does not hold pages
// on that port49d, which says so once, and the page clears with no restart once
// a broker records a key it holds (#121).
func TestABrokersNewKeyPagesOnARunningDaemon(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	f := splitFleet(t)
	_, stop := startBroker(t, f.broker, &out, 1)
	waitFor(t, &out, "runner: took keyspace /port49/")
	startSplitDaemon(t, f.daemon, &out, 1)
	addr := regexp.MustCompile(`port49d: metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())[1]
	if v := scrapeGauge(t, addr, keyGauge); v != 0 {
		t.Fatalf("%s = %v with one key everywhere", keyGauge, v)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	withKeyID(t, f.broker, "v1", "v9")
	_, stop = startBroker(t, f.broker, &out, 2)
	waitGauge(t, addr, 1, 20*time.Second)
	const missing = `port49d: crypt: the store's current encryption key is now "v9"`
	time.Sleep(3 * time.Second) // several reads: the line is said once
	if n := strings.Count(out.String(), missing); n != 1 {
		t.Fatalf("said %d times:\n%s", n, out.String())
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	withKeyID(t, f.broker, "v9", "v1")
	startBroker(t, f.broker, &out, 3)
	waitGauge(t, addr, 0, 20*time.Second)
	if n := strings.Count(out.String(), `port49d: crypt: the store's current encryption key is now "v1", which this port49d holds`); n != 1 {
		t.Fatalf("the clear was said %d times:\n%s", n, out.String())
	}
}

// A running port49-broker checks the record too, the replica that does the
// store's background work and one standing by alike (#121).
func TestANewKeyPagesOnARunningBroker(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	f := splitFleet(t)
	startBroker(t, f.broker, &out, 1)
	waitFor(t, &out, "runner: took keyspace /port49/")
	addr := metricsLine.FindStringSubmatch(out.String())[1]
	root := f.srv.Client(t, "root")
	put := func(id string) {
		t.Helper()
		if _, err := root.Put(context.Background(), "/port49/v1/meta/seal_keys",
			`{"current":"`+id+`","written_at":"2026-12-18T03:00:00Z"}`); err != nil {
			t.Fatal(err)
		}
	}
	put("v9")
	waitGauge(t, addr, 1, 15*time.Second)
	if !strings.Contains(out.String(), `port49-broker: crypt: the store's current encryption key is now "v9"`) {
		t.Fatalf("no line:\n%s", out.String())
	}
	put("v1")
	waitGauge(t, addr, 0, 15*time.Second)
}
