package broker

import (
	"context"
	"crypto/tls"
	"fmt"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/certstatus"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	"github.com/blanketfish/port49/internal/testpki/ocsptest"
)

// These tests measure, and print a table under -v (go test -v -run Measure).
// Each also asserts the bound the design gives.

// From the revocation at the responder to the end of the session, with the
// pass and without (today's behavior: only a return of the owner ends it).
func TestMeasureRevocationToTheEndOfTheSession(t *testing.T) {
	for _, withPass := range []bool{false, true} {
		e := newE2EPass(t, "memory", "refuse", withPass)
		if w := e.mint(t); w.Code != 200 {
			t.Fatal(answer(w))
		}
		e.session(t)
		time.Sleep(3 * recheckEvery)
		at := time.Now()
		e.resp.Revoke(e.f.alice.Leaf.SerialNumber, at.Add(-time.Second), false)
		deadline := at.Add(3 * time.Second)
		for !e.ended() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if withPass {
			if !e.ended() {
				t.Fatalf("with the pass, not ended after 3s (pass every %s)", recheckEvery)
			}
			took := time.Since(at)
			t.Logf("MEASURED with the pass every %s: revocation to the end of the session %s", recheckEvery, took.Round(time.Millisecond))
			if took > 2*recheckEvery+500*time.Millisecond {
				t.Errorf("took %s, want within about one interval (%s)", took, recheckEvery)
			}
		} else {
			if e.ended() {
				t.Fatal("without the pass, the session ended by itself")
			}
			t.Logf("MEASURED without the pass (0.1.1): the session is not ended 3s (%d intervals) after the revocation; it ends when its owner next asks for a token: %s",
				int(3*time.Second/recheckEvery), func() string {
					at := time.Now()
					w := e.mint(t)
					return fmt.Sprintf("a mint then answers %d (the kept good answer serves it, up to an hour), and the session is ended: %v (%s)", w.Code, e.ended(), time.Since(at).Round(time.Millisecond))
				}())
		}
	}
}

// The design's timings in the pass's own (virtual) clock: the responder goes
// down, the CA revokes during the outage, the responder comes back; and the
// runner changes hands.
func TestMeasureTheOutageAndTheRunnerChanging(t *testing.T) {
	const interval = 10 * time.Minute
	type sim struct {
		f  *fixture
		fo *fakeOCSP
	}
	setup := func() sim {
		f := newFixture(t, 8)
		fo := withOCSP(t, f, "refuse", nil)
		f.liveContextAt(t, "leaf1", "alice", alicePrincipal, certKey(f.alice), f.now, f.now.Add(8*time.Hour))
		keep(t, f, f.alice)
		return sim{f, fo}
	}
	revoked := certstatus.Result{Verdict: certstatus.Revoked, Source: "ocsp", Name: "http://ocsp.test", RevokedAt: revokedAt}
	// runFor runs passes every interval from now until the session ends or limit passes.
	runFor := func(s sim, b *Broker, limit time.Duration) (ended time.Duration, ok bool) {
		start := s.f.now
		for s.f.now.Sub(start) < limit {
			began := s.f.now
			b.RecheckPass(context.Background(), interval)
			time.Sleep(20 * time.Millisecond) // the queue serves the revocation
			if contextRevoked(s.f, "leaf1", "alice") {
				return s.f.now.Sub(start), true
			}
			if w := interval - s.f.now.Sub(began); w > 0 {
				s.f.advance(w)
			}
		}
		return 0, false
	}
	for _, outage := range []time.Duration{0, 10 * time.Minute, 30 * time.Minute, time.Hour} {
		s := setup()
		// The revocation is made at the CA at the start of the outage, and the responder answers again after it.
		s.fo.set(s.f.alice, failedAnswer)
		revokedAtCA := s.f.now
		var cameBack time.Time
		if outage == 0 {
			s.fo.set(s.f.alice, revoked)
			cameBack = revokedAtCA
		} else {
			// A pass during the outage: the responder is down, then answers at outage.
			var took time.Duration
			end := revokedAtCA.Add(outage)
			for s.f.now.Before(end) {
				s.f.b.RecheckPass(context.Background(), interval)
				if contextRevoked(s.f, "leaf1", "alice") {
					t.Fatal("ended during the outage")
				}
				next := min(interval, end.Sub(s.f.now))
				s.f.advance(next)
				took += next
			}
			s.fo.set(s.f.alice, revoked)
			cameBack = s.f.now
		}
		d, ok := runFor(s, s.f.b, 40*time.Minute)
		if !ok {
			t.Fatalf("outage %s: the session did not end within 40 minutes of the responder coming back", outage)
		}
		t.Logf("MEASURED responder down for %s, then back: the session ends %s after the responder answers, %s after the CA revoked",
			outage, d.Round(time.Second), (cameBack.Add(d)).Sub(revokedAtCA).Round(time.Second))
		if d > 15*time.Minute+time.Minute {
			t.Errorf("outage %s: %s after it answered, want within 5 to 15 minutes", outage, d)
		}
	}
	// The runner changes: broker A runs a pass and stops 5 minutes later; the CA revokes a minute after; B takes over 15s after A stopped
	// (hold_ttl) and starts its passes at once.
	s := setup()
	s.f.b.RecheckPass(context.Background(), interval)
	s.f.advance(5 * time.Minute) // A stops
	_ = s.f.now
	s.fo.set(s.f.alice, revoked)
	s.f.advance(15 * time.Second) // the hold lapses; B takes over
	b := &Broker{Policy: s.f.b.Policy, Minter: s.f.b.Minter, Store: s.f.st, Log: s.f.b.Log, Metrics: metrics.New(prometheus.NewRegistry()), Now: s.f.b.Now,
		Sessions: s.f.b.Sessions, CertRecs: s.f.b.CertRecs, recheckSleep: s.f.b.recheckSleep, CertStatus: s.f.b.CertStatus,
		MaxSessionAge: s.f.b.MaxSessionAge, BatchMax: s.f.b.BatchMax, ContextIdleTTL: s.f.b.ContextIdleTTL}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.RunRevocationQueue(ctx)
	d, ok := runFor(s, b, 40*time.Minute)
	if !ok {
		t.Fatal("after the runner changed, the session did not end")
	}
	t.Logf("MEASURED the runner changes 5 minutes after its last pass; the CA revokes at once: the session ends %s after the revocation (B's first pass is at takeover, 15s later)",
		(15*time.Second + d).Round(time.Second))
}

// The worst case of a change of runner: the CA revokes just after the new
// runner's first pass, so the next pass, an interval later, finds it.
func TestMeasureTheRunnerChangingJustBeforeARevocation(t *testing.T) {
	const interval = 10 * time.Minute
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	f.liveContextAt(t, "leaf1", "alice", alicePrincipal, certKey(f.alice), f.now, f.now.Add(8*time.Hour))
	keep(t, f, f.alice)
	f.b.RecheckPass(context.Background(), interval) // runner A's last pass
	f.advance(5*time.Minute + 15*time.Second)       // A stops; B takes over at once
	f.b.RecheckPass(context.Background(), interval) // B's first pass, at takeover
	revokedAtCA := f.now.Add(time.Second)
	f.advance(time.Second)
	fo.set(f.alice, certstatus.Result{Verdict: certstatus.Revoked, Source: "ocsp", Name: "http://ocsp.test", RevokedAt: revokedAt})
	f.advance(interval) // B's next pass
	f.b.RecheckPass(context.Background(), interval)
	eventually(t, "the session ends", func() bool { return contextRevoked(f, "leaf1", "alice") })
	t.Logf("MEASURED the runner changes, and the CA revokes just after the new runner's first pass: the session ends %s after the revocation",
		f.now.Sub(revokedAtCA).Round(time.Second))
}

// The load, as the design's table gives it: a real checker asking a real
// responder in this process, about N certificates in use, in a pass.
func TestMeasureThePassAgainstARealResponder(t *testing.T) {
	for _, n := range []int{50, 500, 5000} {
		f := newFixture(t, 8)
		resp := ocsptest.New(t, f.ca, 0)
		chk := certstatus.New(certstatus.Config{OCSP: &certstatus.OCSPConfig{Responder: resp.URL, Timeout: 2 * time.Second},
			RefreshInterval: 10 * time.Minute}, time.Now, f.b.Metrics, nil)
		f.b.CertStatus = chk
		f.b.CertRecs = crypt.SealCertRecords(f.st, crypt.Keys{Current: crypt.NewKey("k", [32]byte{7})}, nil)
		var gaps []time.Duration
		f.b.recheckSleep = func(ctx context.Context, d time.Duration) error {
			gaps = append(gaps, d)
			f.advance(d)
			return ctx.Err()
		}
		certs := make([]tls.Certificate, n)
		for i := range certs {
			certs[i] = f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(24*time.Hour))
			keep(t, f, certs[i])
			if err := f.st.IndexContext(context.Background(), "user:p", "", certKey(certs[i]),
				store.ContextRef{NAS: "leaf1", Username: fmt.Sprintf("u%d", i)}, time.Hour); err != nil {
				t.Fatal(err)
			}
		}
		calls0 := resp.Calls()
		start := f.now
		realStart := time.Now()
		rep, err := f.b.RecheckPass(context.Background(), 10*time.Minute)
		if err != nil || rep.Good != n || !rep.Complete || resp.Calls()-calls0 != n {
			t.Fatalf("n=%d: %+v %v, responder calls %d", n, rep, err, resp.Calls()-calls0)
		}
		minGap := time.Hour
		for _, g := range gaps[:n] {
			minGap = min(minGap, g)
		}
		took := f.now.Sub(start)
		t.Logf("MEASURED %d certificates: the pass takes %s, asks %d questions (%.1f a second), at most %d open at the responder (limit %d), pause between questions %s (real time %s)",
			n, took.Round(time.Second), rep.Asked, float64(n)/took.Seconds(), resp.MaxOpen(), recheckMaxOpen, minGap, time.Since(realStart).Round(time.Millisecond))
		if resp.MaxOpen() > recheckMaxOpen {
			t.Errorf("%d open at once", resp.MaxOpen())
		}
		if float64(n)/took.Seconds() > recheckMaxRate+0.5 {
			t.Errorf("%.1f questions a second", float64(n)/took.Seconds())
		}
	}
}

var _ = metrics.New

// Review finding 1: k certificates whose question always fails, before one
// that is revoked, at one responder; passes every 10 minutes.
func TestMeasureFailingCertificatesAndARevokedOne(t *testing.T) {
	for _, k := range []int{1, 4, 5, 10, 20, 40} {
		f := newFixture(t, 8)
		fo := withOCSP(t, f, "refuse", nil)
		var cs []tls.Certificate
		for i := 0; i <= k; i++ {
			c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(2000*time.Hour))
			keep(t, f, c)
			indexCert(t, f, c, i)
			cs = append(cs, c)
		}
		// The failing ones sort first by key, as in the review.
		for i := range cs {
			for j := i + 1; j < len(cs); j++ {
				if certKey(cs[j]) < certKey(cs[i]) {
					cs[i], cs[j] = cs[j], cs[i]
				}
			}
		}
		for _, c := range cs[:k] {
			fo.set(c, failedAnswer)
		}
		last := cs[k]
		fo.set(last, certstatus.Result{Verdict: certstatus.Revoked, Source: "ocsp", Name: "x", RevokedAt: revokedAt})
		start := f.b.Now()
		found, passes := time.Duration(-1), 0
		for f.b.Now().Sub(start) < 13*time.Hour {
			began := f.b.Now()
			f.b.RecheckPass(context.Background(), every)
			passes++
			if fo.asksAbout(last) > 0 {
				found = f.b.Now().Sub(start)
				break
			}
			if w := every - f.b.Now().Sub(began); w > 0 {
				f.advance(w)
			}
		}
		t.Logf("MEASURED %d failing certificates first: the revoked one asked about after %s (%d passes; -1ns = never in 13 h)", k, found, passes)
		if found < 0 {
			t.Errorf("%d failing: never asked about", k)
		}
	}
}

// Review finding 4: 2,000 certificates at a slow responder and 10 at a fast
// one that sorts after them. The slow question takes 1.9 s and 9 s of the
// review's time, here 3.8 ms and 18 ms (x500).
func TestMeasureASlowResponderAndAFastOne(t *testing.T) {
	for _, slow := range []time.Duration{3800 * time.Microsecond, 18 * time.Millisecond} {
		f := newFixture(t, 8)
		fo := withOCSP(t, f, "refuse", nil)
		fo.holdBy["http://slow"] = slow
		n := 0
		for i := 0; i < 2010; i++ {
			c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(24*time.Hour))
			keep(t, f, c)
			indexCert(t, f, c, i)
			if i < 2000 {
				fo.responder[c.Leaf.SerialNumber.Text(16)] = "http://slow"
			}
			n++
		}
		rep, _ := f.b.RecheckPass(context.Background(), 40*time.Minute)
		fo.mu2.Lock()
		lastFast, slowBefore := 0, 0
		for i, r := range fo.order {
			if r != "http://slow" {
				lastFast = i
			}
		}
		for _, r := range fo.order[:lastFast] {
			if r == "http://slow" {
				slowBefore++
			}
		}
		fo.mu2.Unlock()
		t.Logf("MEASURED slow question %s (review: %s): the last of 10 fast certificates was asked as number %d, behind %d slow questions; pass %s, %d asked, complete %v",
			slow, slow*500, lastFast+1, slowBefore, rep.Took, rep.Asked, rep.Complete)
		if lastFast > 40 {
			t.Errorf("the fast responder waited for %d questions", lastFast)
		}
	}
}

// Over 6,000 certificates a pass ends at the interval and the next goes on:
// how long until every certificate has been asked about, and how old the
// gauge gets.
func TestMeasureARoundOver20000Certificates(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	const n = 20000
	for i := 0; i < n; i++ {
		c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(2000*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
	}
	start := f.b.Now()
	var worst time.Duration
	passes := 0
	for fo.distinct() < n && passes < 20 {
		began := f.b.Now()
		f.b.RecheckPass(context.Background(), every)
		passes++
		worst = max(worst, gaugeAge(f))
		if w := every - f.b.Now().Sub(began); w > 0 {
			f.advance(w)
		}
	}
	t.Logf("MEASURED %d certificates: every one asked about after %d passes (%s); the gauge was at most %s old; %d questions",
		n, passes, f.b.Now().Sub(start), worst, fo.asks())
	if fo.distinct() < n {
		t.Errorf("only %d of %d asked", fo.distinct(), n)
	}
}
