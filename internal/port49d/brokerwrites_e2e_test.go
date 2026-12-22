package port49d

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

const (
	brokerFullLine = "port49-broker: store: etcd, the session store, is full: it answers reads and refuses writes, " +
		"so nobody can get a token. Make room, then disarm: " + storesPage + "#etcd-make-room. port49-broker needs no restart."
	brokerAgainLine = "port49-broker: store: etcd, the session store, takes the broker's writes again."
)

// count is how many times want is in s.
func count(s, want string) int { return strings.Count(s, want) }

// Issue #262: a broker whose etcd is full says so on stderr, once, however
// many requests fail at once, says when etcd takes writes again, and says it
// again in the next episode. Its /readyz stays 200.
func TestTheBrokerSaysOnceThatEtcdIsFullAndWhenItIsNot(t *testing.T) {
	var out, log syncBuffer
	f, _, api := fullFleet(t, time.Second, "", &out, &log)
	mintOn(t, api, f.pki, "leaf1")
	if strings.Contains(out.String(), "port49-broker: store: etcd, the session store") {
		t.Fatalf("the broker said something about etcd before it was full:\n%s", out.String())
	}
	for round := 1; round <= 2; round++ {
		fillEtcd(t, f.srv)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); mintStatus(t, api, f.pki, "leaf1") }()
		}
		wg.Wait()
		waitWithin(t, &out, brokerFullLine, 2*time.Second)
		time.Sleep(2500 * time.Millisecond) // two scheduled probes, both refused: nothing more is said
		mintStatus(t, api, f.pki, "leaf1")
		if n := count(out.String(), brokerFullLine); n != round {
			t.Fatalf("round %d: the full line was said %d times in all, want %d:\n%s", round, n, round, out.String())
		}
		if strings.Contains(out.String(), brokerAgainLine) && count(out.String(), brokerAgainLine) != round-1 {
			t.Fatalf("round %d: etcd was said to take writes while it was full:\n%s", round, out.String())
		}
		makeRoomInEtcd(t, f.srv)
		disarmEtcd(t, f.srv)
		waitUntil(t, "the line for etcd taking writes again", func() bool { return count(out.String(), brokerAgainLine) == round })
	}
	if code, body := mintStatus(t, api, f.pki, "leaf1"); code != 200 || strings.Contains(body, "store_unavailable") {
		t.Fatalf("after the recovery a mint was %d %s", code, body)
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(l, "port49-broker: store: etcd, the") && (strings.Contains(l, "token=") || strings.Contains(l, "credential")) {
			t.Fatalf("the line carries a secret: %s", l)
		}
	}
}

// A broker started on a full etcd says so too: the write of its start is
// refused, and the line is the first thing said about the cause.
func TestTheBrokerSaysEtcdIsFullWhenItStartsOnAFullEtcd(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	p := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = p })
	writeProbeEvery = time.Second
	f := splitFleetOpts(t, minimalPolicy, nil, etcdtest.Options{TLS: true, QuotaBytes: 2 << 20})
	f.judged(t)
	fillEtcd(t, f.srv)
	_, stop := startBrokerNoWait(t, f.broker, &out, 1)
	defer stop()
	waitWithin(t, &out, "port49-broker: store: etcd, the session store, is full: it answers reads and refuses writes, "+
		"so nobody can get a token. Make room, then disarm: "+storesPage+"#etcd-make-room. Trying again for up to", 20*time.Second)
	if strings.Contains(out.String(), "not answering") {
		t.Fatalf("a full etcd was said as not answering:\n%s", out.String())
	}
}

// brokerWrites on a probe of its own: each cause in its own words, a cause
// that changes said again, the recovery said once, and nothing once the run
// has ended.
func TestBrokerWritesSaysEachCauseInItsOwnWords(t *testing.T) {
	p := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = p })
	writeProbeEvery = 10 * time.Millisecond
	for _, tc := range []struct {
		err  error
		want string
	}{
		{etcd.ErrCorrupt, "port49-broker: store: etcd, the session store, reports corruption: it refuses every write, " +
			"so nobody can get a token. Compacting does not help: see " + storesPage + "#etcd-corrupt\n"},
		{etcd.ErrRefused, "port49-broker: store: etcd, the session store, refuses port49-broker's identity or its role, " +
			"so nobody can get a token. Give its role the grants 'port49d store-roles' prints. " +
			"port49-broker needs no restart. No line follows when it is fixed.\n"},
	} {
		var out syncBuffer
		var mu sync.Mutex
		probeErr := error(etcd.ErrNoSpace)
		w := &brokerWrites{ctx: t.Context(), out: &out, store: "etcd, the session store", effect: "nobody can get a token",
			timeout: time.Second, every: 10 * time.Millisecond, probe: func(context.Context) error { mu.Lock(); defer mu.Unlock(); return probeErr }}
		w.refused(tc.err)
		w.refused(tc.err)
		waitUntil(t, "the cause: "+tc.want, func() bool { return strings.Contains(out.String(), tc.want) })
		mu.Lock()
		probeErr = nil
		mu.Unlock()
		want := 2
		if tc.err == etcd.ErrRefused {
			want = 1 // a role's episode never says it is over: see TestARoleRefusalIsSaidOnceAndNeverRecovers
			time.Sleep(100 * time.Millisecond)
		} else {
			waitUntil(t, "the recovery", func() bool { return count(out.String(), brokerAgainLine) == 1 })
			time.Sleep(50 * time.Millisecond)
		}
		if n := count(out.String(), "port49-broker: store:"); n != want {
			t.Fatalf("%v: %d lines, want the cause and the recovery:\n%s", tc.err, n, out.String())
		}
	}
	// A probe refused for another cause says that cause.
	var out syncBuffer
	var mu sync.Mutex
	probeErr := error(etcd.ErrCorrupt)
	w := &brokerWrites{ctx: t.Context(), out: &out, store: "etcd, the session store", effect: "nobody can get a token",
		timeout: time.Second, every: 10 * time.Millisecond, probe: func(context.Context) error { mu.Lock(); defer mu.Unlock(); return probeErr }}
	w.refused(etcd.ErrNoSpace)
	waitUntil(t, "both causes", func() bool {
		return strings.Contains(out.String(), "is full") && strings.Contains(out.String(), "reports corruption")
	})
	// The run ending ends the episode without a word.
	var quiet syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	q := &brokerWrites{ctx: ctx, out: &quiet, store: "etcd, the session store", effect: "x", timeout: time.Second, every: 10 * time.Millisecond,
		probe: func(context.Context) error { cancel(); return nil }} // the run ends during the probe
	q.refused(etcd.ErrNoSpace)
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(quiet.String(), "takes the broker's writes again") {
		t.Fatalf("a run that ended said the recovery:\n%s", quiet.String())
	}
}

// orderedOut records each line when its write ends, and holds the write of a
// line that contains hold until release is closed.
type orderedOut struct {
	mu      sync.Mutex
	lines   []string
	hold    string
	held    chan struct{} // closed when the held line's write begins
	release chan struct{}
	once    sync.Once
}

func (o *orderedOut) Write(b []byte) (int, error) {
	if o.hold != "" && strings.Contains(string(b), o.hold) {
		o.once.Do(func() { close(o.held) })
		<-o.release
	}
	o.mu.Lock()
	o.lines = append(o.lines, strings.TrimSpace(string(b)))
	o.mu.Unlock()
	return len(b), nil
}

func (o *orderedOut) got() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.lines...)
}

// A write refused while the recovery line is being said must be the last
// thing said: etcd is full again, and the line before it must not be the one
// that says all is well.
func TestARefusalRacingTheRecoveryIsTheLastLine(t *testing.T) {
	p := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = p })
	writeProbeEvery = 10 * time.Millisecond
	o := &orderedOut{hold: "takes the broker's writes again", held: make(chan struct{}), release: make(chan struct{})}
	w := &brokerWrites{ctx: t.Context(), out: o, store: sessionStoreName, effect: sessionStoreEffect, timeout: time.Second, every: 10 * time.Millisecond,
		probe: func(context.Context) error { return nil }}
	w.refused(etcd.ErrNoSpace)
	<-o.held // the recovery line is being written
	go w.refused(etcd.ErrNoSpace)
	time.Sleep(100 * time.Millisecond) // the refusal has had every chance to be said first
	close(o.release)
	waitUntil(t, "three lines", func() bool { return len(o.got()) >= 3 })
	got := o.got()
	if !strings.Contains(got[0], "is full") || !strings.Contains(got[1], "takes the broker's writes again") ||
		!strings.Contains(got[2], "is full") {
		t.Fatalf("the lines were:\n%s", strings.Join(got, "\n"))
	}
}

// A role refusal is said once. The probe covers port49d's families, not
// the broker's own, so its success proves nothing about the broker: the
// episode says no recovery and never repeats the line.
func TestARoleRefusalIsSaidOnceAndNeverRecovers(t *testing.T) {
	p := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = p })
	writeProbeEvery = 10 * time.Millisecond
	var out syncBuffer
	w := &brokerWrites{ctx: t.Context(), out: &out, store: sessionStoreName, effect: sessionStoreEffect, timeout: time.Second, every: 10 * time.Millisecond,
		probe: func(context.Context) error { return nil }}
	for i := 0; i < 3; i++ {
		w.refused(etcd.ErrRefused)
		time.Sleep(60 * time.Millisecond)
	}
	if n := count(out.String(), "port49-broker: store:"); n != 1 || strings.Contains(out.String(), "again") ||
		!strings.Contains(out.String(), "refuses port49-broker's identity or its role") {
		t.Fatalf("a role refusal said:\n%s", out.String())
	}
}
