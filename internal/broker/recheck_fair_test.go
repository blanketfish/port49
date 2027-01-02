package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/certstatus"
	"github.com/blanketfish/port49/internal/issuer"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/internal/testpki/ocsptest"
)

func indexCert(t *testing.T, f *fixture, c tls.Certificate, i int) {
	t.Helper()
	if err := f.st.IndexContext(context.Background(), "user:p", "", certKey(c), store.ContextRef{NAS: "leaf1", Username: fmt.Sprintf("u%d", i)}, 1000*time.Hour); err != nil {
		t.Fatal(err)
	}
}

// Some certificates whose question always fails do not stop the check of the
// others at the same responder (review finding 1).
func TestCertificatesThatAlwaysFailDoNotTakeTheTurnOfOthers(t *testing.T) {
	for _, k := range []int{5, 20, 40} {
		for _, newRunner := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d failing, new runner %v", k, newRunner), func(t *testing.T) {
				f := newFixture(t, 8)
				fo := withOCSP(t, f, "refuse", nil)
				var cs []tls.Certificate
				for i := 0; i <= k; i++ {
					c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(2000*time.Hour))
					keep(t, f, c)
					indexCert(t, f, c, i)
					cs = append(cs, c)
				}
				sort.Slice(cs, func(a, b int) bool { return certKey(cs[a]) < certKey(cs[b]) })
				for _, c := range cs[:k] {
					fo.set(c, failedAnswer)
				}
				last := cs[k]
				fo.set(last, certstatus.Result{Verdict: certstatus.Revoked, Source: "ocsp", Name: "x", RevokedAt: revokedAt})
				start := f.b.Now()
				for n := 0; f.b.Now().Sub(start) < 3*time.Hour && fo.asksAbout(last) == 0; n++ {
					if newRunner && n == 1 {
						f.b.recheck.mu.Lock()
						f.b.recheck.responders, f.b.recheck.tried = nil, nil
						f.b.recheck.mu.Unlock()
					}
					began := f.b.Now()
					f.b.RecheckPass(context.Background(), every)
					if w := every - f.b.Now().Sub(began); w > 0 {
						f.advance(w)
					}
				}
				if fo.asksAbout(last) == 0 {
					t.Fatalf("the certificate behind %d that fail was not asked about in 3 h (%d questions)", k, fo.asks())
				}
			})
		}
	}
}

// A slow responder with many certificates leaves places to a fast one's
// (review finding 4).
func TestASlowResponderLeavesPlacesToAFastOne(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	fo.holdBy["http://slow"] = 15 * time.Millisecond
	var fast []tls.Certificate
	for i := 0; i < 40; i++ {
		c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(24*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
		if i%10 == 9 {
			fast = append(fast, c)
		} else {
			fo.responder[c.Leaf.SerialNumber.Text(16)] = "http://slow"
		}
	}
	f.b.RecheckPass(context.Background(), every)
	fo.mu2.Lock()
	defer fo.mu2.Unlock()
	lastFast := 0
	for i, r := range fo.order {
		if r == "http://ocsp.test" {
			lastFast = i
		}
	}
	if lastFast > 20 {
		t.Errorf("the last of %d certificates at the fast responder was asked as number %d of %d", len(fast), lastFast, len(fo.order))
	}
}

// A certificate a list covers is answered before the responder's state is
// touched (review finding 7).
func TestCertificatesACRLCoversDoNotDisturbTheBackOff(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	for i := 0; i < 200; i++ {
		c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(24*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
		if i%2 == 0 {
			fo.crl[c.Leaf.SerialNumber.Text(16)] = certstatus.Result{Verdict: certstatus.Good, Source: "crl"}
		} else {
			fo.set(c, failedAnswer)
		}
	}
	rep, _ := f.b.RecheckPass(context.Background(), every)
	if n := fo.asks(); n > 15 {
		t.Errorf("%d questions went to the dead responder in one pass, want about 10", n)
	}
	if rep.Good != 100 {
		t.Errorf("the list answered %d, want 100", rep.Good)
	}
}

// A certificate no responder covers is neither kept nor asked about (finding 6).
func TestACertificateNoResponderCoversIsNotKeptOrAsked(t *testing.T) {
	f := newFixture(t, 8)
	var logs lockedBuffer
	fo := withOCSP(t, f, "refuse", &logs)
	fo.responder[f.alice.Leaf.SerialNumber.Text(16)] = ""
	keep(t, f, f.alice)
	if n := len(records(t, f)); n != 0 {
		t.Fatalf("%d records for a certificate no responder covers", n)
	}
	// A record from before still is not asked about.
	fo.responder[f.alice.Leaf.SerialNumber.Text(16)] = "http://ocsp.test"
	keep(t, f, f.alice)
	indexCert(t, f, f.alice, 1)
	fo.responder[f.alice.Leaf.SerialNumber.Text(16)] = ""
	rep, _ := f.b.RecheckPass(context.Background(), every)
	if fo.asks() != 0 || !rep.Complete || strings.Contains(logs.String(), "did not give") {
		t.Errorf("asked %d, %+v, log %q", fo.asks(), rep, logs.String())
	}
}

func TestUnknownIsOneLinePerResponderWithACount(t *testing.T) {
	f := newFixture(t, 8)
	var logs lockedBuffer
	fo := withOCSP(t, f, "refuse", &logs)
	for i := 0; i < 5; i++ {
		c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(24*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
		fo.set(c, unknownAnswer)
	}
	f.b.RecheckPass(context.Background(), every)
	if n := strings.Count(logs.String(), "did not give a status"); n != 1 || !strings.Contains(logs.String(), "5 certificates") {
		t.Errorf("want one line with a count of 5: %q", logs.String())
	}
}

// The log says why a responder's answer was not used, and only as much as is
// printed elsewhere (finding 5).
func TestAFailedAnswerIsLoggedWithItsReason(t *testing.T) {
	f := newFixture(t, 8)
	var logs lockedBuffer
	fo := withOCSP(t, f, "refuse", &logs)
	c := f.client(t, "p@example.com", f.now.Add(24*time.Hour))
	keep(t, f, c)
	indexCert(t, f, c, 1)
	fo.set(c, certstatus.Result{Verdict: certstatus.Unknown, Source: "none", Failed: true,
		Detail: "OCSP http://ocsp.test: the answer's signature is not the CA's"})
	f.b.RecheckPass(context.Background(), every)
	out := logs.String()
	if !strings.Contains(out, "signature is not the CA's") || strings.Contains(out, "did not answer") {
		t.Errorf("the log: %q", out)
	}
}

// A runner that stops mid-pass says nothing false and charges no failure
// (finding 5).
func TestAPassThatEndsMidwayBlamesNobody(t *testing.T) {
	f := newFixture(t, 8)
	var logs lockedBuffer
	fo := withOCSP(t, f, "refuse", &logs)
	ctx, cancel := context.WithCancel(context.Background())
	fo.onAsk = func(n int) {
		if n == 1 {
			cancel()
		}
	}
	for i := 0; i < 30; i++ {
		c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(24*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
	}
	fo.byDefault = failedAnswer
	f.b.RecheckPass(ctx, every)
	if out := logs.String(); strings.Contains(out, "did not answer") || strings.Contains(out, "no usable answer") {
		t.Errorf("the log: %q", out)
	}
	f.b.recheck.mu.Lock()
	defer f.b.recheck.mu.Unlock()
	for name, r := range f.b.recheck.responders {
		if r.fails > 0 {
			t.Errorf("%s has %d failures from a pass that was cut off", name, r.fails)
		}
	}
}

// Certificates port49 issued are not in the count of certificates without a record (finding 5).
func TestTheUpgradeLineLeavesOutCertificatesPort49Issued(t *testing.T) {
	f := newFixture(t, 8)
	var logs lockedBuffer
	withOCSP(t, f, "refuse", &logs)
	f.b.Issuer = &issuer.CA{Cert: f.ca.Cert, Trusted: []*x509.Certificate{f.ca.Cert}}
	ctx := context.Background()
	f.b.ScanContexts = func(_ context.Context, fn func(store.ContextKey, store.Context)) error {
		fn(store.ContextKey{NAS: "a", Username: "u1"}, store.Context{Credential: store.Credential{Method: certMethod, Issuer: f.ca.Cert.Subject.String(), Serial: "5"}})
		fn(store.ContextKey{NAS: "a", Username: "u2"}, store.Context{Credential: store.Credential{Method: certMethod, Issuer: "CN=another ca", Serial: "6"}})
		return nil
	}
	f.b.RecheckPass(ctx, every)
	if !strings.Contains(logs.String(), "1 certificates in use have no record yet") {
		t.Errorf("the line: %q", logs.String())
	}
}

// The answer a refused request waits for comes before the revocation is
// queued, with the real checker (review finding 3).
func TestTheRealCheckerQueuesTheRevocationAfterTheAnswer(t *testing.T) {
	f := newFixture(t, 8)
	resp := ocsptest.New(t, f.ca, 0)
	chk := certstatus.New(certstatus.Config{OCSP: &certstatus.OCSPConfig{Responder: resp.URL}}, f.b.Now, f.b.Metrics, nil)
	chk.OnOCSPRevoked(f.b.OnOCSPRevoked)
	f.b.CertStatus = chk
	runQueue(t, f)
	f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
	resp.Revoke(f.alice.Leaf.SerialNumber, time.Now().Add(-time.Minute), false)
	ref := f.b.BindStatus(*f.state(f.alice), alicePrincipal, store.Credential{Method: certMethod,
		Issuer: f.alice.Leaf.Issuer.String(), Serial: f.alice.Leaf.SerialNumber.Text(16)})
	if ref == nil {
		t.Fatal("not refused")
	}
	time.Sleep(100 * time.Millisecond)
	if _, marked := markOn(t, f, f.alice); marked {
		t.Error("the revocation was queued before the answer was given")
	}
}

// The alert judges the age of the last complete pass against the interval
// the runner asks at, so the runner exports it (review finding 2).
func TestTheRunnerExportsItsInterval(t *testing.T) {
	f := newFixture(t, 8)
	withOCSP(t, f, "refuse", nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.b.RunRecheck(ctx, 2*time.Hour)
	if got := metricValue(f.b.Metrics.CertStatusRecheckInterval); got != 7200 {
		t.Errorf("the interval gauge is %v, want 7200", got)
	}
}

func gaugeAge(f *fixture) time.Duration {
	return f.b.Now().Sub(time.Unix(int64(metricValue(f.b.Metrics.CertStatusRecheckOldestAsked)), 0))
}

// One responder down for hours, with 30 certificates: the re-check is
// running, and the gauge says so. Another alert covers the responder.
func TestTheGaugeStaysFreshWhileOneResponderIsDown(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	for i := 0; i < 40; i++ {
		c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(2000*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
		if i < 30 {
			fo.responder[c.Leaf.SerialNumber.Text(16)] = "http://down"
			fo.set(c, failedAnswer)
		}
	}
	for n := 0; n < 30; n++ { // 5 hours of passes every 10 minutes
		began := f.b.Now()
		f.b.RecheckPass(context.Background(), every)
		if age := gaugeAge(f); age > 2*every {
			t.Fatalf("pass %d: the gauge is %s old with a responder down, want under %s", n, age, 2*every)
		}
		if w := every - f.b.Now().Sub(began); w > 0 {
			f.advance(w)
		}
	}
	// With no pass at all the gauge ages.
	f.advance(3 * time.Hour)
	if age := gaugeAge(f); age < 3*time.Hour {
		t.Errorf("no pass ran for 3 h and the gauge is %s old", age)
	}
}

// One certificate that fails for good does not age the gauge, and a pass that
// takes longer than the interval does not either.
func TestTheGaugeIgnoresOneFailureAndALongPass(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	const n = 2000
	for i := 0; i < n; i++ {
		c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(2000*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
		if i == 0 {
			fo.set(c, failedAnswer)
		}
	}
	minute := time.Minute // 2,000 at 10 a second take 200 s: over the interval
	for p := 0; p < 60; p++ {
		began := f.b.Now()
		f.b.RecheckPass(context.Background(), minute)
		if age := gaugeAge(f); age > 70*time.Minute {
			t.Fatalf("pass %d: the gauge is %s old", p, age)
		}
		if w := minute - f.b.Now().Sub(began); w > 0 {
			f.advance(w)
		}
	}
}

// A CA renewed under the same name with a new key: the old key's
// certificates fail for good, and the new key's are asked at once (A).
func TestACAReissuedUnderTheSameNameIsAGroupOfItsOwn(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	newCA, err := testpki.NewCA("port49 test ca", f.now.Add(-time.Hour), f.now.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		c := f.client(t, fmt.Sprintf("old%d@example.com", i), f.now.Add(2000*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
		fo.set(c, failedAnswer)
	}
	fresh, err := newCA.Issue(testpki.Leaf{CommonName: "new@example.com", Emails: []string{"new@example.com"}, Client: true,
		NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(2000 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	st := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{fresh.Leaf, newCA.Cert}}}
	if err := f.b.keepCert(context.Background(), st, store.Credential{Method: certMethod,
		Issuer: fresh.Leaf.Issuer.String(), Serial: fresh.Leaf.SerialNumber.Text(16)}); err != nil {
		t.Fatal(err)
	}
	indexCert(t, f, fresh, 99)
	f.b.RecheckPass(context.Background(), every)
	if fo.asksAbout(fresh) == 0 {
		t.Errorf("the certificate of the new key was not asked about in the first pass (%d questions)", fo.asks())
	}
}

// With 40 of 45 always failing, each good certificate is asked in every pass
// once the first round is over (A, second part).
func TestTheGoodOnesAreAskedEveryPassBesideFailingOnes(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	var good []tls.Certificate
	for i := 0; i < 45; i++ {
		c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(2000*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
		if i < 40 {
			fo.set(c, failedAnswer)
		} else {
			good = append(good, c)
		}
	}
	pass := func() {
		began := f.b.Now()
		f.b.RecheckPass(context.Background(), every)
		if w := every - f.b.Now().Sub(began); w > 0 {
			f.advance(w)
		}
	}
	for i := 0; i < 20; i++ { // the first rounds learn who fails
		pass()
	}
	before := make([]int, len(good))
	for i, c := range good {
		before[i] = fo.asksAbout(c)
	}
	for i := 0; i < 5; i++ {
		pass()
	}
	for i, c := range good {
		if n := fo.asksAbout(c) - before[i]; n < 5 {
			t.Errorf("a good certificate was asked %d times in 5 passes", n)
		}
	}
}

// A responder in back-off is not a responder that waits, for the limit of
// four: a healthy slow one may use its places (A, third part).
func TestAResponderInBackOffDoesNotHoldAnotherToFourOpen(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	fo.holdBy["http://slow"] = 5 * time.Millisecond
	for i := 0; i < 160; i++ {
		c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(24*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
		switch {
		case i < 20:
			fo.responder[c.Leaf.SerialNumber.Text(16)] = "http://dead"
			fo.set(c, failedAnswer)
		default:
			fo.responder[c.Leaf.SerialNumber.Text(16)] = "http://slow"
		}
	}
	f.b.RecheckPass(context.Background(), every)
	if fo.maxBy["http://slow"] < 8 {
		t.Errorf("at most %d open at the healthy responder while the other was in back-off, want 8", fo.maxBy["http://slow"])
	}
}

// What is no longer in use is forgotten (C).
func TestTheTimesOfCertificatesNoLongerInUseAreForgotten(t *testing.T) {
	f := newFixture(t, 8)
	withOCSP(t, f, "refuse", nil)
	for i := 0; i < 50; i++ {
		c := f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(24*time.Hour))
		keep(t, f, c)
		indexCert(t, f, c, i)
	}
	f.b.RecheckPass(context.Background(), every)
	f.b.recheck.mu.Lock()
	n := len(f.b.recheck.tried)
	f.b.recheck.mu.Unlock()
	if n != 50 {
		t.Fatalf("%d remembered, want 50", n)
	}
	for k, r := range records(t, f) { // they are gone
		f.b.CertRecs.DeleteCertRecord(context.Background(), k, r.Version)
	}
	f.b.RecheckPass(context.Background(), every)
	f.b.recheck.mu.Lock()
	defer f.b.recheck.mu.Unlock()
	if len(f.b.recheck.tried)+len(f.b.recheck.failed)+len(f.b.recheck.seen) != 0 {
		t.Errorf("remembered after the records went: tried %d, failed %d, seen %d",
			len(f.b.recheck.tried), len(f.b.recheck.failed), len(f.b.recheck.seen))
	}
}

// A later good answer clears the reason of an old failure (E).
func TestAGoodAnswerClearsTheLastReason(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
	keep(t, f, f.alice)
	fo.set(f.alice, failedAnswer)
	f.b.RecheckPass(context.Background(), every)
	if f.b.recheck.reason("http://ocsp.test") == "" {
		t.Fatal("no reason after a failure")
	}
	fo.set(f.alice, certstatus.Result{Verdict: certstatus.Good, Source: "ocsp"})
	f.advance(20 * time.Minute)
	f.b.RecheckPass(context.Background(), every)
	if r := f.b.recheck.reason("http://ocsp.test"); r != "" {
		t.Errorf("the reason after a good answer: %q", r)
	}
}
