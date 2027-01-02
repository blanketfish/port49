package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/certstatus"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
)

// fakeOCSP is a status checker that also answers the pass's questions: a
// set Result per leaf serial (good by default), counted, with the most
// questions open at once and each question's instant on the broker's clock.
type fakeOCSP struct {
	fakeStatus
	mu2       sync.Mutex
	now       func() time.Time
	answer    map[string]certstatus.Result
	byDefault certstatus.Result
	responder map[string]string // by serial; "http://ocsp.test" otherwise
	at        []time.Time
	bySerial2 map[string]int
	open, max int
	hold      time.Duration // how long a question takes, real time
	askedBy   map[string][]time.Time
	crl       map[string]certstatus.Result // by serial: what a list in force says
	holdBy    map[string]time.Duration     // by responder: how long its questions take, real time
	openBy    map[string]int
	maxBy     map[string]int
	order     []string // the responder of each question, in order
	onAsk     func(n int)
}

func newFakeOCSP(now func() time.Time) *fakeOCSP {
	return &fakeOCSP{now: now, answer: map[string]certstatus.Result{}, responder: map[string]string{},
		bySerial2: map[string]int{}, askedBy: map[string][]time.Time{},
		crl: map[string]certstatus.Result{}, holdBy: map[string]time.Duration{}, openBy: map[string]int{}, maxBy: map[string]int{},
		byDefault: certstatus.Result{Verdict: certstatus.Good, Source: "ocsp", Name: "http://ocsp.test"}}
}

var (
	failedAnswer = certstatus.Result{Verdict: certstatus.Unknown, Source: "none", Failed: true,
		Detail: "OCSP http://ocsp.test: did not answer"}
	unknownAnswer = certstatus.Result{Verdict: certstatus.Unknown, Source: "none",
		Detail: "OCSP http://ocsp.test: answered unknown: it does not know this certificate"}
	holdAnswer = certstatus.Result{Verdict: certstatus.Revoked, Hold: true, Source: "ocsp", Name: "http://ocsp.test", RevokedAt: revokedAt}
)

func (s *fakeOCSP) Recheck(_ context.Context, leaf, _ *x509.Certificate) certstatus.Result {
	ser := leaf.SerialNumber.Text(16)
	s.mu2.Lock()
	s.open++
	s.max = max(s.max, s.open)
	now := s.now()
	s.at = append(s.at, now)
	s.bySerial2[ser]++
	resp := s.responderLocked(ser)
	s.askedBy[resp] = append(s.askedBy[resp], now)
	s.order = append(s.order, resp)
	onAsk, nth := s.onAsk, len(s.order)
	r, ok := s.answer[ser]
	if !ok {
		r, ok = s.answer["*"+resp]
	}
	if !ok {
		r = s.byDefault
	}
	hold := s.hold
	if h, ok := s.holdBy[resp]; ok {
		hold = h
	}
	s.openBy[resp]++
	s.maxBy[resp] = max(s.maxBy[resp], s.openBy[resp])
	s.mu2.Unlock()
	if onAsk != nil {
		onAsk(nth)
	}
	if hold > 0 {
		time.Sleep(hold)
	}
	s.mu2.Lock()
	s.open--
	s.openBy[resp]--
	s.mu2.Unlock()
	return r
}

func (s *fakeOCSP) CoveredByCRL(leaf, _ *x509.Certificate) (certstatus.Result, bool) {
	s.mu2.Lock()
	defer s.mu2.Unlock()
	r, ok := s.crl[leaf.SerialNumber.Text(16)]
	return r, ok
}

func (s *fakeOCSP) responderLocked(ser string) string {
	if r, ok := s.responder[ser]; ok {
		return r
	}
	return "http://ocsp.test"
}

func (s *fakeOCSP) ResponderOf(leaf *x509.Certificate) string {
	s.mu2.Lock()
	defer s.mu2.Unlock()
	return s.responderLocked(leaf.SerialNumber.Text(16))
}

func (s *fakeOCSP) set(c tls.Certificate, r certstatus.Result) {
	s.mu2.Lock()
	s.answer[c.Leaf.SerialNumber.Text(16)] = r
	s.mu2.Unlock()
}

func (s *fakeOCSP) asks() int {
	s.mu2.Lock()
	defer s.mu2.Unlock()
	return len(s.at)
}

func (s *fakeOCSP) distinct() int {
	s.mu2.Lock()
	defer s.mu2.Unlock()
	return len(s.bySerial2)
}

func (s *fakeOCSP) asksAbout(c tls.Certificate) int {
	s.mu2.Lock()
	defer s.mu2.Unlock()
	return s.bySerial2[c.Leaf.SerialNumber.Text(16)]
}

// withOCSP is f with sealed certificate records, a checker that answers the
// pass, its revocation queue running, and a pass clock that a sleep moves.
func withOCSP(t *testing.T, f *fixture, onUnavailable string, logs *lockedBuffer) *fakeOCSP {
	t.Helper()
	fo := newFakeOCSP(f.b.Now)
	f.b.CertStatus, f.b.OnUnavailable = fo, onUnavailable
	f.b.CertRecs = crypt.SealCertRecords(f.st, crypt.Keys{Current: crypt.NewKey("k1", [32]byte{7})}, nil)
	f.b.recheckSleep = func(ctx context.Context, d time.Duration) error { f.advance(d); return ctx.Err() }
	if logs != nil {
		withLogs(t, logs)
	}
	runQueue(t, f)
	return fo
}

func withLogs(t *testing.T, logs *lockedBuffer) {
	t.Helper()
	prev := log.Writer()
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(prev) })
}

func metricValue(g *prometheus.GaugeVec) float64 { return testutil.ToFloat64(g.WithLabelValues()) }

func keep(t *testing.T, f *fixture, c tls.Certificate) {
	t.Helper()
	if err := f.b.keepCert(context.Background(), f.state(c), store.Credential{Method: certMethod,
		Issuer: c.Leaf.Issuer.String(), Serial: c.Leaf.SerialNumber.Text(16)}); err != nil {
		t.Fatal(err)
	}
}

func records(t *testing.T, f *fixture) map[string]store.CertRecord {
	t.Helper()
	recs, err := f.b.CertRecs.ListCertRecords(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]store.CertRecord{}
	for _, r := range recs {
		out[r.Key] = r
	}
	return out
}

func contextRevoked(f *fixture, device, username string) bool {
	c, err := f.st.GetContext(context.Background(), store.ContextKey{NAS: device, Username: username})
	return err == nil && !c.RevokedAt.IsZero()
}

const every = 10 * time.Minute

func TestAMintKeepsTheCertificateAndLeavesItAloneForHalfAnHour(t *testing.T) {
	f := newFixture(t, 8)
	withOCSP(t, f, "refuse", nil)
	if w := f.post(context.Background(), f.state(f.alice), mintBody, "k1"); w.Code != 200 {
		t.Fatal(answer(w))
	}
	rec := records(t, f)[certKey(f.alice)]
	if rec.Unopened != nil || string(rec.Leaf) != string(f.alice.Leaf.Raw) || string(rec.Issuer) != string(f.ca.Cert.Raw) ||
		!rec.WrittenAt.Equal(f.now) {
		t.Fatalf("the record: %+v", rec)
	}
	first := rec.Version
	f.advance(20 * time.Minute)
	f.post(context.Background(), f.state(f.alice), mintBody, "k2")
	if v := records(t, f)[certKey(f.alice)].Version; v != first {
		t.Errorf("a second mint within half an hour wrote the record again (version %d, was %d)", v, first)
	}
	f.advance(11 * time.Minute)
	f.post(context.Background(), f.state(f.alice), mintBody, "k3")
	got := records(t, f)[certKey(f.alice)]
	if got.Version == first || !got.WrittenAt.Equal(f.now) {
		t.Errorf("a mint past half an hour left the record as it was: %+v", got)
	}
}

// A mint whose record cannot be written mints nothing: a token must never
// exist whose certificate the runner cannot ask about.
type certPutFails struct{ store.CertRecords }

func (certPutFails) PutCertRecord(context.Context, store.CertRecord) error {
	return fmt.Errorf("%w: test", store.ErrUnavailable)
}

func TestAMintIsRefusedWhenItsCertificateCannotBeKept(t *testing.T) {
	f := newFixture(t, 8)
	withOCSP(t, f, "refuse", nil)
	f.b.CertRecs = certPutFails{f.b.CertRecs}
	w := f.post(context.Background(), f.state(f.alice), mintBody, "k1")
	if w.Code != 503 {
		t.Fatalf("status %d %s, want 503", w.Code, w.Body)
	}
	rec := lastRecord(t, f, decision.EventMint)
	if rec["reason"] != string(decision.StoreUnavailable) || rec["store_call"] != "record_certificate" {
		t.Errorf("the record: %v", rec)
	}
	if f.live(t, "leaf1") != 0 {
		t.Error("a token was minted")
	}
}

func TestNothingIsKeptWhereNoPassRuns(t *testing.T) {
	f := newFixture(t, 8)
	withStatus(t, f, "refuse", nil) // a checker with no Recheck, and no records
	if w := f.post(context.Background(), f.state(f.alice), mintBody, "k1"); w.Code != 200 {
		t.Fatal(answer(w))
	}
	withOCSP(t, f, "refuse", nil)
	f.b.CertRecs = nil
	if w := f.post(context.Background(), f.state(f.alice), mintBody, "k2"); w.Code != 200 {
		t.Fatal(answer(w))
	}
}

// The heart of it: the CA revokes, nobody comes back, and the session ends
// by itself within one pass.
func TestARevokedCertificateEndsItsSessionWithNobodyComingBack(t *testing.T) {
	for _, onUnavailable := range []string{"refuse", "allow"} {
		t.Run(onUnavailable, func(t *testing.T) {
			f := newFixture(t, 8)
			fo := withOCSP(t, f, onUnavailable, nil)
			f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
			keep(t, f, f.alice)
			rep, err := f.b.RecheckPass(context.Background(), every)
			if err != nil || rep.Good != 1 || rep.Revoked != 0 || !rep.Complete {
				t.Fatalf("the first pass: %+v %v", rep, err)
			}
			fo.set(f.alice, certstatus.Result{Verdict: certstatus.Revoked, Source: "ocsp", Name: "http://ocsp.test", RevokedAt: revokedAt})
			rep, err = f.b.RecheckPass(context.Background(), every)
			if err != nil || rep.Revoked != 1 {
				t.Fatalf("the second pass: %+v %v", rep, err)
			}
			waitMark(t, f, f.alice, "ocsp http://ocsp.test")
			eventually(t, "the session ends", func() bool { return contextRevoked(f, "leaf1", "alice") })
		})
	}
}

// Only a verified revoked ends a session, whatever the responder does and
// whatever on_unavailable says.
func TestNoFailureOfTheResponderEndsASession(t *testing.T) {
	for _, onUnavailable := range []string{"refuse", "allow"} {
		for name, r := range map[string]certstatus.Result{"failed": failedAnswer, "unknown": unknownAnswer, "a hold": holdAnswer} {
			t.Run(onUnavailable+"/"+name, func(t *testing.T) {
				f := newFixture(t, 8)
				fo := withOCSP(t, f, onUnavailable, nil)
				f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
				keep(t, f, f.alice)
				fo.set(f.alice, r)
				rep, err := f.b.RecheckPass(context.Background(), every)
				if err != nil {
					t.Fatal(err)
				}
				if rep.Revoked != 0 || rep.Complete != (name != "failed") {
					t.Errorf("%+v: a failure is no revocation, and leaves the pass incomplete", rep)
				}
				time.Sleep(50 * time.Millisecond) // a queued revocation would be served by now
				if _, ok := markOn(t, f, f.alice); ok || contextRevoked(f, "leaf1", "alice") {
					t.Fatal("the session was ended")
				}
				if _, ok := records(t, f)[certKey(f.alice)]; !ok {
					t.Fatal("the record went")
				}
			})
		}
	}
}

// A hold that becomes a revocation ends the session at the next pass; a hold
// that is lifted leaves it.
func TestAHoldThatBecomesARevocationEndsTheSession(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
	keep(t, f, f.alice)
	fo.set(f.alice, holdAnswer)
	f.b.RecheckPass(context.Background(), every)
	f.b.RecheckPass(context.Background(), every)
	fo.set(f.alice, certstatus.Result{Verdict: certstatus.Good, Source: "ocsp", Name: "http://ocsp.test"})
	f.b.RecheckPass(context.Background(), every)
	time.Sleep(50 * time.Millisecond)
	if _, ok := markOn(t, f, f.alice); ok || contextRevoked(f, "leaf1", "alice") {
		t.Fatal("a hold ended the session")
	}
	fo.set(f.alice, certstatus.Result{Verdict: certstatus.Revoked, Source: "ocsp", Name: "http://ocsp.test", RevokedAt: revokedAt})
	f.b.RecheckPass(context.Background(), every)
	waitMark(t, f, f.alice, "ocsp http://ocsp.test")
}

// A record is deleted only when nothing holds the certificate, it is over an
// hour old, and it has not been written since it was read.
func TestARecordIsDeletedOnlyWhenNothingHoldsItAndItIsOld(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	keep(t, f, f.alice) // nothing holds it: no context, no token
	if rep, _ := f.b.RecheckPass(context.Background(), every); rep.Deleted != 0 {
		t.Fatalf("a new record was deleted: %+v", rep)
	}
	f.advance(59 * time.Minute)
	if rep, _ := f.b.RecheckPass(context.Background(), every); rep.Deleted != 0 {
		t.Fatalf("a record under an hour old was deleted: %+v", rep)
	}
	f.advance(2 * time.Minute)
	f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
	if rep, _ := f.b.RecheckPass(context.Background(), every); rep.Deleted != 0 || fo.asks() != 1 {
		t.Fatalf("a record something holds was deleted, or not asked: %+v, asks %d", rep, fo.asks())
	}
	f.advance(61 * time.Minute) // the session's record and its index entry expire
	asks := fo.asks()
	if rep, _ := f.b.RecheckPass(context.Background(), every); rep.Deleted != 1 || fo.asks() != asks {
		t.Fatalf("an old record nothing holds: %+v, asks %d, want it deleted and nothing asked", rep, fo.asks())
	}
	if len(records(t, f)) != 0 {
		t.Fatal("the record is still there")
	}
}

// A mint writes its record between the pass's read of the record and its
// delete: the record stays.
type mintsBeforeDelete struct {
	store.CertRecords
	before func()
}

func (m mintsBeforeDelete) DeleteCertRecord(ctx context.Context, key string, version int64) error {
	m.before()
	return m.CertRecords.DeleteCertRecord(ctx, key, version)
}

func TestARecordIsNotDeletedWhileATokenIsBeingIssuedForIt(t *testing.T) {
	f := newFixture(t, 8)
	withOCSP(t, f, "refuse", nil)
	keep(t, f, f.alice)
	f.advance(2 * time.Hour) // old, and nothing holds it
	f.b.mu.Lock()
	f.b.certKept = nil // as in another process, whose own memo does not hold it
	f.b.mu.Unlock()
	minted := false
	f.b.CertRecs = mintsBeforeDelete{f.b.CertRecs, func() {
		if minted {
			return
		}
		minted = true
		if w := f.post(context.Background(), f.state(f.alice), mintBody, "k1"); w.Code != 200 {
			t.Error(answer(w))
		}
	}}
	rep, err := f.b.RecheckPass(context.Background(), every)
	if err != nil {
		t.Fatal(err)
	}
	if !minted {
		t.Fatal("the test's mint did not run between the read and the delete")
	}
	if rep.Deleted != 0 {
		t.Errorf("the pass deleted a record a mint had just written: %+v", rep)
	}
	if _, ok := records(t, f)[certKey(f.alice)]; !ok {
		t.Fatal("the record is gone")
	}
}

// A record moved to another certificate's key, or one that does not open, is
// not used, and is said.
func TestARecordThatIsNotTheCertificateItNamesIsNotUsed(t *testing.T) {
	f := newFixture(t, 8)
	var logs lockedBuffer
	fo := withOCSP(t, f, "refuse", &logs)
	bob := f.client(t, "bob@example.com", f.now.Add(24*time.Hour))
	keep(t, f, f.alice)
	// alice's sealed record, copied to bob's key.
	raw, _ := f.st.ListCertRecords(context.Background())
	_ = f.st.PutCertRecord(context.Background(), store.CertRecord{Key: certKey(bob), Sealed: raw[0].Sealed, WrittenAt: f.now})
	f.liveContext(t, "leaf1", "bob", "user:bob@example.com", certKey(bob))
	rep, _ := f.b.RecheckPass(context.Background(), every)
	if rep.Unreadable != 1 || rep.Complete || fo.asksAbout(bob) != 0 {
		t.Fatalf("%+v, asks about bob %d", rep, fo.asksAbout(bob))
	}
	if !strings.Contains(logs.String(), "port49 revoke --cert") {
		t.Errorf("not said: %q", logs.String())
	}
}

// Sessions from before the upgrade have no record: they go on, are counted
// once, and get a record at their next token.
func TestASessionWithoutARecordIsCountedAndGetsOneAtItsNextToken(t *testing.T) {
	f := newFixture(t, 8)
	var logs lockedBuffer
	fo := withOCSP(t, f, "refuse", &logs)
	ctx := context.Background()
	f.b.ScanContexts = func(ctx context.Context, fn func(store.ContextKey, store.Context)) error {
		k := store.ContextKey{NAS: "leaf1", Username: "alice"}
		c, err := f.st.GetContext(ctx, k)
		if err == nil {
			fn(k, c)
		}
		return err
	}
	if err := f.st.PutContext(ctx, store.ContextKey{NAS: "leaf1", Username: "alice"}, store.Context{CtxID: "c", Principal: alicePrincipal,
		Username: "alice", PrivLvl: 1, AuthTime: f.now, RefreshedAt: f.now,
		Credential: store.Credential{Method: certMethod, Issuer: f.alice.Leaf.Issuer.String(), Serial: f.alice.Leaf.SerialNumber.Text(16)}}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := f.st.IndexContext(ctx, alicePrincipal, "", certKey(f.alice), store.ContextRef{NAS: "leaf1", Username: "alice"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	rep, _ := f.b.RecheckPass(ctx, every)
	if rep.Records != 0 || fo.asks() != 0 || !rep.Complete {
		t.Fatalf("%+v", rep)
	}
	f.b.RecheckPass(ctx, every)
	if n := strings.Count(logs.String(), "have no record yet"); n != 1 {
		t.Errorf("the gap was said %d times, want once: %q", n, logs.String())
	}
	if !strings.Contains(logs.String(), "1 certificates in use have no record yet") {
		t.Errorf("the count: %q", logs.String())
	}
	f.post(ctx, f.state(f.alice), mintBody, "k1")
	if rep, _ := f.b.RecheckPass(ctx, every); rep.Asked != 1 {
		t.Errorf("after its next token: %+v, want it asked about", rep)
	}
}

// The load, as the design's table gives it, with 5,000 certificates: never
// over 10 questions a second, never over 8 open, each asked once.
func TestAPassOver5000CertificatesKeepsToItsLimits(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	fo.hold = time.Millisecond
	const n = 5000
	certs := make([]tls.Certificate, n)
	for i := range certs {
		certs[i] = f.client(t, fmt.Sprintf("p%d@example.com", i), f.now.Add(24*time.Hour))
		keep(t, f, certs[i])
		if err := f.st.IndexContext(context.Background(), "user:p", "", certKey(certs[i]),
			store.ContextRef{NAS: "leaf1", Username: fmt.Sprintf("u%d", i)}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	start := f.now
	var gaps []time.Duration
	f.b.recheckSleep = func(ctx context.Context, d time.Duration) error {
		gaps = append(gaps, d)
		f.advance(d)
		return ctx.Err()
	}
	rep, err := f.b.RecheckPass(context.Background(), every)
	if err != nil || rep.Asked != n || rep.Good != n || !rep.Complete {
		t.Fatalf("%+v %v", rep, err)
	}
	if rep.Took < 8*time.Minute || rep.Took > 9*time.Minute {
		t.Errorf("the report says the pass took %s", rep.Took)
	}
	if fo.max > recheckMaxOpen {
		t.Errorf("%d questions open at once, want at most %d", fo.max, recheckMaxOpen)
	}
	// One question goes out for each pause, so the pause is the rate: never
	// faster than 10 a second.
	if len(gaps) < n {
		t.Fatalf("%d pauses for %d questions", len(gaps), n)
	}
	for _, g := range gaps[:n] {
		if g < 100*time.Millisecond {
			t.Fatalf("a pause of %s between two questions is over 10 a second", g)
		}
	}
	if took := f.now.Sub(start); took > 9*time.Minute || took < 8*time.Minute {
		t.Errorf("the pass took %s, want about 8.3 minutes (5000 at 10/s = 500s)", took)
	}
}

// A dead responder is asked five questions, then one at a time at 30s, 1,
// 2, 4 and then every 5 minutes; a second responder is not held up.
func TestADeadResponderIsAskedFiveTimesThenOneAtATime(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	var dead, live []tls.Certificate
	for i := 0; i < 20; i++ {
		c := f.client(t, fmt.Sprintf("d%d@example.com", i), f.now.Add(24*time.Hour))
		keep(t, f, c)
		f.st.IndexContext(context.Background(), "user:p", "", certKey(c), store.ContextRef{NAS: "leaf1", Username: fmt.Sprintf("d%d", i)}, 24*time.Hour)
		fo.responder[c.Leaf.SerialNumber.Text(16)] = "http://dead.test"
		fo.answer[c.Leaf.SerialNumber.Text(16)] = failedAnswer
		dead = append(dead, c)
	}
	for i := 0; i < 20; i++ {
		c := f.client(t, fmt.Sprintf("l%d@example.com", i), f.now.Add(24*time.Hour))
		keep(t, f, c)
		f.st.IndexContext(context.Background(), "user:p", "", certKey(c), store.ContextRef{NAS: "leaf1", Username: fmt.Sprintf("l%d", i)}, 24*time.Hour)
		live = append(live, c)
	}
	start := f.now
	rep, _ := f.b.RecheckPass(context.Background(), every)
	if rep.Complete {
		t.Errorf("a pass with a responder down is complete: %+v", rep)
	}
	if rep.Good != len(live) {
		t.Errorf("the second responder was held up: %d of %d answered", rep.Good, len(live))
	}
	fo.mu2.Lock()
	defer fo.mu2.Unlock()
	at := fo.askedBy["http://dead.test"]
	if len(at) < 6 {
		t.Fatalf("the dead responder was asked %d times", len(at))
	}
	// The five in a row come one at a time, as the responder is unproven.
	for i := 5; i < len(at); i++ {
		gap := at[i].Sub(at[i-1])
		want := backoff(i)
		if gap < want-2*time.Second {
			t.Errorf("question %d came %s after the one before, want at least %s", i+1, gap, want)
		}
	}
	if len(at) > 5+6 {
		t.Errorf("the dead responder was asked %d times in one pass, want 5 and a few single ones: %v", len(at), at)
	}
	_ = start
	_ = dead
}

// The gauge is the oldest time a certificate in use was asked about, so a
// question that failed is still an ask: the re-check itself is running.
func TestTheRecheckMetricIsTheOldestAsk(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
	keep(t, f, f.alice)
	g := func() float64 { return metricValue(f.b.Metrics.CertStatusRecheckOldestAsked) }
	fo.set(f.alice, failedAnswer)
	f.b.RecheckPass(context.Background(), every)
	if d := f.b.Now().Unix() - int64(g()); d > int64(every.Seconds()) || g() == 0 {
		t.Fatalf("a pass whose question failed left the metric %ds old", d)
	}
	fo.set(f.alice, unknownAnswer)
	f.advance(time.Minute)
	f.b.RecheckPass(context.Background(), every)
	if d := f.b.Now().Unix() - int64(g()); d > 2 {
		t.Fatalf("a pass with an unknown answer: the metric is %ds old, want now", d)
	}
}

func TestAnErrorFromTheStoreStopsThePassQuietly(t *testing.T) {
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
	keep(t, f, f.alice)
	f.b.CertRecs = listFails{f.b.CertRecs}
	if _, err := f.b.RecheckPass(context.Background(), every); !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("%v", err)
	}
	if fo.asks() != 0 {
		t.Fatal("asked with no list")
	}
}

type listFails struct{ store.CertRecords }

func (listFails) ListCertRecords(context.Context) ([]store.CertRecord, error) {
	return nil, fmt.Errorf("%w: test", store.ErrUnavailable)
}

// lists is a record store that hands the pass records as a layer below the
// sealing one might get them wrong.
type lists struct {
	store.CertRecords
	edit func([]store.CertRecord)
}

func (l lists) ListCertRecords(ctx context.Context) ([]store.CertRecord, error) {
	recs, err := l.CertRecords.ListCertRecords(ctx)
	l.edit(recs)
	return recs, err
}

// Whatever a record claims, it is used only if it opened, is the certificate
// its key names, and its issuer signed it.
func TestARecordIsUsedOnlyIfItIsTheCertificateItsKeyNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(f *fixture, bob tls.Certificate, r *store.CertRecord)
	}{
		{"another certificate's key", func(f *fixture, bob tls.Certificate, r *store.CertRecord) { r.Key = certKey(bob) }},
		{"did not open", func(f *fixture, bob tls.Certificate, r *store.CertRecord) { r.Unopened = errors.New("does not open") }},
		{"an issuer that did not sign it", func(f *fixture, bob tls.Certificate, r *store.CertRecord) { r.Issuer = bob.Leaf.Raw }},
		{"not a certificate", func(f *fixture, bob tls.Certificate, r *store.CertRecord) { r.Leaf = []byte("x") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, 8)
			fo := withOCSP(t, f, "refuse", nil)
			bob := f.client(t, "bob@example.com", f.now.Add(time.Hour))
			f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
			f.liveContext(t, "leaf1", "bob", "user:bob@example.com", certKey(bob))
			keep(t, f, f.alice)
			f.b.CertRecs = lists{f.b.CertRecs, func(recs []store.CertRecord) {
				for i := range recs {
					tc.edit(f, bob, &recs[i])
				}
			}}
			rep, _ := f.b.RecheckPass(context.Background(), every)
			if fo.asks() != 0 || rep.Unreadable != 1 || rep.Complete {
				t.Fatalf("%+v, asks %d: a record that is not to be used was asked about, or the pass says it is complete", rep, fo.asks())
			}
		})
	}
}

// A session from before the upgrade gets its record when its owner runs
// port49 refresh.
func TestARefreshKeepsTheCertificateToo(t *testing.T) {
	f := newFixture(t, 8)
	withOCSP(t, f, "refuse", nil)
	addr, _ := serveThrough(t, f, DefaultListenerLimits, nil)
	c, br := held(t, f, addr, f.alice)
	f.liveContextAt(t, "leaf1", "alice", alicePrincipal, certKey(f.alice), f.now, f.now.Add(8*time.Hour))
	if len(records(t, f)) != 0 {
		t.Fatal("a record before any request")
	}
	f.advance(time.Hour)
	if status, resp := refreshOn(t, c, br, f.alice); status != 200 || resp.Sessions[0].Outcome != "extended" {
		t.Fatalf("%d %+v", status, resp)
	}
	rec, ok := records(t, f)[certKey(f.alice)]
	if !ok || string(rec.Leaf) != string(f.alice.Leaf.Raw) {
		t.Fatalf("the refresh left no record: %+v", records(t, f))
	}
	// And a refresh whose record cannot be written extends nothing.
	f.advance(time.Hour)
	f.b.CertRecs = certPutFails{f.b.CertRecs}
	f.b.mu.Lock()
	f.b.certKept = nil
	f.b.mu.Unlock()
	f.advance(time.Hour)
	if status, _ := refreshOn(t, c, br, f.alice); status != 503 {
		t.Fatalf("a refresh whose record is not written: status %d, want 503", status)
	}
}

// A certificate this broker issued has no status but the broker's own marks:
// nothing is kept for it, so nothing is ever asked.
func TestACertificateThisBrokerIssuedIsNotKept(t *testing.T) {
	f := newFixture(t, 8)
	withOCSP(t, f, "refuse", nil)
	iss := f.withIssuance(t)
	c := f.issued(t, f.aliceSignIn(iss))
	if err := f.b.keepCert(context.Background(), f.issuedState(c), store.Credential{Method: certMethod,
		Issuer: c.Leaf.Issuer.String(), Serial: c.Leaf.SerialNumber.Text(16)}); err != nil {
		t.Fatal(err)
	}
	if n := len(records(t, f)); n != 0 {
		t.Fatalf("%d records kept for an issued certificate", n)
	}
	keep(t, f, f.alice) // and one of the person's CA still is
	if n := len(records(t, f)); n != 1 {
		t.Fatalf("%d records", n)
	}
}

// The records are in the store, not in a broker: the broker that takes over
// the keyspace's upkeep asks about the same certificates, and finds a
// revocation the one before it had not.
func TestAnotherBrokerTakesOverFromTheStoredRecords(t *testing.T) {
	f := newFixture(t, 8)
	first := withOCSP(t, f, "refuse", nil)
	f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
	keep(t, f, f.alice)
	if rep, _ := f.b.RecheckPass(context.Background(), every); rep.Asked != 1 {
		t.Fatalf("%+v", rep)
	}
	// A second broker over the same store, with a checker of its own, and no memory of the first.
	g := &Broker{Policy: f.b.Policy, Minter: f.b.Minter, Store: f.st, Log: f.b.Log, Metrics: f.b.Metrics, Now: f.b.Now,
		Sessions: f.b.Sessions, CertRecs: f.b.CertRecs, recheckSleep: f.b.recheckSleep, MaxSessionAge: f.b.MaxSessionAge,
		BatchMax: f.b.BatchMax, ContextIdleTTL: f.b.ContextIdleTTL}
	second := newFakeOCSP(g.Now)
	g.CertStatus = second
	second.set(f.alice, certstatus.Result{Verdict: certstatus.Revoked, Source: "ocsp", Name: "http://ocsp.test", RevokedAt: revokedAt})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.RunRevocationQueue(ctx)
	rep, err := g.RecheckPass(ctx, every)
	if err != nil || rep.Revoked != 1 || first.asks() != 1 {
		t.Fatalf("%+v %v, first broker asked %d times", rep, err, first.asks())
	}
	eventually(t, "the session ends", func() bool { return contextRevoked(f, "leaf1", "alice") })
}

// Each region asks about the certificates of its own session store.
func TestEachRegionAsksAboutItsOwnCertificates(t *testing.T) {
	a, b := newFixture(t, 8), newFixture(t, 8)
	fa, fb := withOCSP(t, a, "refuse", nil), withOCSP(t, b, "refuse", nil)
	for _, f := range []*fixture{a, b} {
		f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
		keep(t, f, f.alice)
		if rep, _ := f.b.RecheckPass(context.Background(), every); rep.Asked != 1 {
			t.Fatalf("%+v", rep)
		}
	}
	if fa.asks() != 1 || fb.asks() != 1 {
		t.Fatalf("regions asked %d and %d times, want 1 each", fa.asks(), fb.asks())
	}
}

// Upgrading with sessions open, stepping back to 0.1.1 (a broker that keeps
// and reads no records), and old and new brokers side by side: nothing ends,
// nothing that was allowed is refused, and no record, whatever its form, is
// an error.
func TestUpgradeDowngradeAndOldBesideNew(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, 8)
	fo := withOCSP(t, f, "refuse", nil)
	newCerts := f.b.CertRecs
	f.b.CertRecs = nil // the old broker: no record is kept or read
	if w := f.post(ctx, f.state(f.alice), mintBody, "k1"); w.Code != 200 {
		t.Fatal(answer(w))
	}
	f.liveContext(t, "leaf1", "alice", alicePrincipal, certKey(f.alice))
	if rep, err := f.b.RecheckPass(ctx, every); err != nil || rep.Asked != 0 || !rep.Complete {
		t.Fatalf("an old broker's pass: %+v %v", rep, err)
	}
	f.b.CertRecs = newCerts // upgraded: the session has no record and goes on
	if rep, err := f.b.RecheckPass(ctx, every); err != nil || rep.Asked != 0 || !rep.Complete || contextRevoked(f, "leaf1", "alice") {
		t.Fatalf("after the upgrade: %+v %v", rep, err)
	}
	f.advance(time.Minute)
	if w := f.post(ctx, f.state(f.alice), mintBody, "k2"); w.Code != 200 { // and a token gives it its record
		t.Fatal(answer(w))
	}
	if rep, _ := f.b.RecheckPass(ctx, every); rep.Asked != 1 {
		t.Fatalf("%+v", rep)
	}
	// A step back: the records stay in the store and nobody reads them.
	f.b.CertRecs = nil
	f.advance(time.Minute)
	if w := f.post(ctx, f.state(f.alice), mintBody, "k3"); w.Code != 200 {
		t.Fatal(answer(w))
	}
	if n := len(records(t, &fixture{b: &Broker{CertRecs: newCerts}})); n != 1 {
		t.Fatalf("%d records left by the new broker", n)
	}
	// A record of a form this version does not know is no error.
	f.b.CertRecs = newCerts
	if err := f.st.PutCertRecord(ctx, store.CertRecord{Key: certKey(f.alice), Sealed: []byte("a form from the future"), WrittenAt: f.now}); err != nil {
		t.Fatal(err)
	}
	rep, err := f.b.RecheckPass(ctx, every)
	if err != nil || rep.Unreadable != 1 || rep.Revoked != 0 || fo.asks() != 1 {
		t.Fatalf("a record of an unknown form: %+v %v", rep, err)
	}
	time.Sleep(50 * time.Millisecond)
	if contextRevoked(f, "leaf1", "alice") {
		t.Fatal("the session ended")
	}
	// And a mint rewrites it at the next request that is due.
	f.advance(recheckKeepEvery + time.Minute)
	if w := f.post(ctx, f.state(f.alice), mintBody, "k4"); w.Code != 200 {
		t.Fatal(answer(w))
	}
	if rep, _ := f.b.RecheckPass(ctx, every); rep.Unreadable != 0 || rep.Asked != 1 {
		t.Fatalf("after the rewrite: %+v", rep)
	}
}
