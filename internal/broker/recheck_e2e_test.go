package broker

import (
	"context"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/certstatus"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	"github.com/blanketfish/port49/internal/testpki/ocsptest"
)

const recheckEvery = 150 * time.Millisecond

// e2e is f with a real status checker asking a real responder in this
// process, the sealed certificate records on the fixture's store (memory) or
// on etcd, the revocation queue, and the pass running every recheckEvery.
type e2e struct {
	f    *fixture
	resp *ocsptest.Responder
	st   store.Store
}

func newE2E(t *testing.T, backend, onUnavailable string, validity time.Duration) *e2e {
	t.Helper()
	return newE2EWith(t, backend, onUnavailable, validity, true)
}

func newE2EPass(t *testing.T, backend, onUnavailable string, pass bool) *e2e {
	t.Helper()
	return newE2EWith(t, backend, onUnavailable, 0, pass)
}

func newE2EWith(t *testing.T, backend, onUnavailable string, validity time.Duration, pass bool) *e2e {
	t.Helper()
	f := newFixture(t, 8)
	resp := ocsptest.New(t, f.ca, validity)
	chk := certstatus.New(certstatus.Config{OCSP: &certstatus.OCSPConfig{Responder: resp.URL, Timeout: 300 * time.Millisecond},
		RefreshInterval: time.Minute}, time.Now, f.b.Metrics, nil)
	chk.OnOCSPRevoked(f.b.OnOCSPRevoked)
	f.b.CertStatus, f.b.OnUnavailable = chk, onUnavailable
	var st store.Store = f.st
	keys := crypt.Keys{Current: crypt.NewKey("v1", [32]byte([]byte("broker-test-context-key-32-bytes")))}
	if backend == "etcd" {
		es, sealed, _, _ := onEtcd(t, f)
		st = sealed
		f.b.CertRecs = crypt.SealCertRecords(es, keys, nil)
		f.b.ScanContexts = func(ctx context.Context, fn func(store.ContextKey, store.Context)) error {
			return crypt.ScanOpened(ctx, es, keys, fn)
		}
	} else {
		f.b.CertRecs = crypt.SealCertRecords(f.st, keys, nil)
	}
	runQueue(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if pass {
			f.b.RunRecheck(ctx, recheckEvery)
		}
	}()
	ticked := make(chan struct{})
	go func() { // the broker's clock runs with the real one
		defer close(ticked)
		for t := time.NewTicker(10 * time.Millisecond); ; {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				f.advance(10 * time.Millisecond)
			}
		}
	}()
	t.Cleanup(func() { cancel(); <-done; <-ticked })
	return &e2e{f: f, resp: resp, st: st}
}

// session is alice's live session under her certificate.
func (e *e2e) session(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	k := store.ContextKey{NAS: "leaf1", Username: "alice"}
	if err := e.st.PutContext(ctx, k, store.Context{CtxID: "c1", Principal: alicePrincipal, Username: "alice", PrivLvl: 1,
		AuthTime: e.f.b.Now(), RefreshedAt: e.f.b.Now(), Credential: store.Credential{Method: certMethod,
			Issuer: e.f.alice.Leaf.Issuer.String(), Serial: e.f.alice.Leaf.SerialNumber.Text(16)}}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := e.st.IndexContext(ctx, alicePrincipal, "", certKey(e.f.alice), store.ContextRef{NAS: "leaf1", Username: "alice"}, time.Hour); err != nil {
		t.Fatal(err)
	}
}

func (e *e2e) ended() bool {
	c, err := e.st.GetContext(context.Background(), store.ContextKey{NAS: "leaf1", Username: "alice"})
	return err == nil && !c.RevokedAt.IsZero()
}

func (e *e2e) marked(t *testing.T) bool {
	_, err := e.st.GetRevocation(context.Background(), store.RevocationCert, certKey(e.f.alice))
	return err == nil
}

func (e *e2e) mint(t *testing.T) *httptest.ResponseRecorder {
	return e.f.post(context.Background(), e.f.state(e.f.alice), mintBody, "")
}

// waitAsked waits until the responder has had n more questions than now.
func (e *e2e) waitAsked(t *testing.T, n int) {
	t.Helper()
	want := e.resp.Calls() + n
	eventually(t, fmt.Sprintf("%d more questions", n), func() bool { return e.resp.Calls() >= want })
}

// The CA revokes; nobody comes back; the session ends within a pass, and what
// the person does next is refused credential_revoked. Under refuse and allow,
// on memory and on etcd.
func TestTheCARevokesAndTheSessionEndsWithNobodyComingBack(t *testing.T) {
	for _, backend := range []string{"memory", "etcd"} {
		for _, onUnavailable := range []string{"refuse", "allow"} {
			t.Run(backend+"/"+onUnavailable, func(t *testing.T) {
				e := newE2E(t, backend, onUnavailable, 0)
				if w := e.mint(t); w.Code != 200 {
					t.Fatal(answer(w))
				}
				e.session(t)
				e.waitAsked(t, 2) // passes are asking, and the answer is good
				if e.ended() || e.marked(t) {
					t.Fatal("ended before the revocation")
				}
				e.resp.Revoke(e.f.alice.Leaf.SerialNumber, time.Now().Add(-time.Minute), false)
				eventually(t, "the mark", func() bool { return e.marked(t) })
				eventually(t, "the session ends", e.ended)
				if rv, _ := e.st.GetRevocation(context.Background(), store.RevocationCert, certKey(e.f.alice)); rv.Origin != "ocsp "+e.resp.URL {
					t.Errorf("the mark's origin %q", rv.Origin)
				}
				if w := e.mint(t); w.Code != 401 {
					t.Errorf("a mint after it: %d %s, want 401 credential_revoked", w.Code, w.Body)
				}
			})
		}
	}
}

// A responder that is down, slow, wrong, replaying an old answer or saying
// unknown ends nothing, under either on_unavailable, and the failures are
// counted.
func TestAFailingResponderEndsNothing(t *testing.T) {
	for _, onUnavailable := range []string{"refuse", "allow"} {
		for name, mode := range map[string]ocsptest.Mode{"down": ocsptest.Down, "slow": ocsptest.Hang, "garbage": ocsptest.Garbage,
			"try later": ocsptest.TryLater, "unauthorized": ocsptest.Unauth, "unknown": ocsptest.Unknown, "wrong signature": ocsptest.WrongSign} {
			t.Run(onUnavailable+"/"+name, func(t *testing.T) {
				e := newE2E(t, "memory", onUnavailable, 0)
				if w := e.mint(t); w.Code != 200 {
					t.Fatal(answer(w))
				}
				e.session(t)
				e.waitAsked(t, 1)
				e.resp.Revoke(e.f.alice.Leaf.SerialNumber, time.Now().Add(-time.Minute), false)
				e.resp.SetMode(mode)
				failed := testutil.ToFloat64(e.f.b.Metrics.CertStatusUnavailable.WithLabelValues("broker"))
				e.waitAsked(t, 4)
				time.Sleep(recheckEvery)
				if e.ended() || e.marked(t) {
					t.Fatalf("a responder that is %s ended the session", name)
				}
				answered := mode == ocsptest.Unknown || mode == ocsptest.Unauth // an answer, though not a status
				if got := testutil.ToFloat64(e.f.b.Metrics.CertStatusUnavailable.WithLabelValues("broker")); (got > failed) == answered {
					t.Errorf("port49_cert_status_unavailable_total did not rise: %v then %v", failed, got)
				}
				e.resp.Release()
				e.resp.SetMode(ocsptest.Up)  // and when it answers again, the revocation is found
				e.f.advance(6 * time.Minute) // past a back-off, whose clock is the broker's
				eventually(t, "the revocation after the outage", e.ended)
			})
		}
	}
}

// A replayed answer ends nothing: while it is in date it says good, the limit
// the reference page states; past its end it is no answer.
func TestAReplayedOldAnswerEndsNothing(t *testing.T) {
	e := newE2E(t, "memory", "refuse", 1500*time.Millisecond)
	if w := e.mint(t); w.Code != 200 {
		t.Fatal(answer(w))
	}
	e.session(t)
	e.waitAsked(t, 1)
	e.resp.Revoke(e.f.alice.Leaf.SerialNumber, time.Now().Add(-time.Minute), false)
	e.resp.SetMode(ocsptest.Replay)
	time.Sleep(2500 * time.Millisecond) // the replayed answer is now past its next update
	e.f.advance(6 * time.Minute)        // past the back-off its failures brought
	e.waitAsked(t, 1)
	if e.ended() || e.marked(t) {
		t.Fatal("a replayed answer ended the session")
	}
}

// A hold ends nothing, and ends nothing when it is lifted; a hold that
// becomes a revocation ends the session.
func TestAHoldAtTheCAEndsNothingUntilItIsARevocation(t *testing.T) {
	e := newE2E(t, "memory", "refuse", 0)
	if w := e.mint(t); w.Code != 200 {
		t.Fatal(answer(w))
	}
	e.session(t)
	serial := e.f.alice.Leaf.SerialNumber
	e.resp.Revoke(serial, time.Now().Add(-time.Minute), true)
	e.waitAsked(t, 3)
	if e.ended() || e.marked(t) {
		t.Fatal("a hold ended the session")
	}
	e.resp.Unrevoke(serial)
	e.waitAsked(t, 3)
	if e.ended() || e.marked(t) {
		t.Fatal("a lifted hold ended the session")
	}
	e.resp.Revoke(serial, time.Now().Add(-time.Minute), true)
	e.waitAsked(t, 2)
	e.resp.Revoke(serial, time.Now().Add(-time.Minute), false)
	eventually(t, "the session ends", e.ended)
}
