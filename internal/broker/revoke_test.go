package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/session"
	"github.com/blanketfish/port49/internal/spiffe"
	"github.com/blanketfish/port49/internal/store"
)

// fakeConns stands in for the Listener: the held connections are (principal,
// certKey) pairs, CloseHeld drops those match names, and marked is what
// Revoked was told.
type fakeConns struct {
	held   [][2]string
	marked map[[2]string]bool
}

func (c *fakeConns) Revoked(mark store.Revocation, on bool) {
	if c.marked == nil {
		c.marked = map[[2]string]bool{}
	}
	c.marked[[2]string{mark.Kind, mark.Key}] = on
}

func (c *fakeConns) HoldsCert(certKey string) bool {
	for _, h := range c.held {
		if h[1] == certKey {
			return true
		}
	}
	return false
}

func (c *fakeConns) CloseHeld(match func(principal, certKey string) bool) int {
	var kept [][2]string
	n := 0
	for _, h := range c.held {
		if match(h[0], h[1]) {
			n++
		} else {
			kept = append(kept, h)
		}
	}
	c.held = kept
	return n
}

// A revocation by principal reaches everything (spec §5.1.4): the mark,
// the held connection, every live context, every unspent token, the
// record naming the context it cannot reach, and the next mint.
func TestRevokingAPrincipalReachesEverything(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	conns := &fakeConns{held: [][2]string{{alice, certKey(f.alice)}, {"user:carol@example.com", "x"}}}
	saved := 0
	f.b.Conns = conns
	f.b.Persist = func(context.Context) error { saved++; return nil }
	decodeMint(t, f.post(ctx, f.state(f.alice), `{"devices":["leaf1","nx1"]}`, ""))
	f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
	f.liveContext(t, "bare", "alice", alice, certKey(f.alice))

	rep, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice, Origin: "offline uid 0"})
	if err != nil || rep.Err != nil || rep.SaveErr != nil {
		t.Fatalf("%+v %v", rep, err)
	}
	if rep.Mark.Kind != store.RevocationPrincipal || !rep.Mark.At.Equal(f.now) || len(rep.Contexts) != 2 ||
		rep.TokenKeys != 2 || rep.Connections != 1 || !rep.Saved || saved != 1 {
		t.Fatalf("report: %+v (saved %d)", rep, saved)
	}
	if len(rep.Unreached) != 1 || rep.Unreached[0].NAS != "bare" {
		t.Fatalf("a device the inventory gives no platform is not reached: %+v", rep.Unreached)
	}
	if c, err := f.st.GetContext(ctx, store.ContextKey{NAS: "leaf1", Username: "alice"}); err != nil || !c.RevokedAt.Equal(f.now) {
		t.Fatalf("leaf1's context: %+v %v", c, err)
	}
	for _, dev := range []string{"leaf1", "nx1"} {
		if toks, _ := f.st.Candidates(ctx, store.TokenKey{NAS: dev, Username: "alice"}); len(toks) != 0 {
			t.Fatalf("%d unspent token(s) on %s survived", len(toks), dev)
		}
	}
	if len(conns.held) != 1 || conns.held[0][0] != "user:carol@example.com" {
		t.Fatalf("held connections left: %v", conns.held)
	}
	if !conns.marked[[2]string{store.RevocationPrincipal, alice}] {
		t.Fatal("the listener was not told of the mark")
	}
	recs := eventsOf(f.records(t), "revoke")
	if len(recs) != 1 || recs[0]["verdict"] != "deny" || recs[0]["reason"] != "credential_revoked" ||
		recs[0]["principal"] != alice {
		t.Fatalf("revoke records: %v", recs)
	}
	body := recs[0]["revocation"].(map[string]any)
	if body["by"] != "principal" || body["contexts"] != float64(2) || body["token_keys"] != float64(2) ||
		body["connections"] != float64(1) || body["saved"] != true || body["origin"] != "offline uid 0" {
		t.Fatalf("revocation body: %v", body)
	}
	if un := body["unreached"].([]any); len(un) != 1 || un[0].(map[string]any)["device"] != "bare" {
		t.Fatalf("unreached: %v", body["unreached"])
	}
	if w := f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("a mint after the revocation: %d", w.Code)
	}
	if got := testutil.ToFloat64(f.b.Metrics.Revocations.WithLabelValues("principal", "applied")); got != 1 {
		t.Fatalf("port49_revocations_total{by=principal,outcome=applied} = %v", got)
	}
	text := rep.Text()
	for _, want := range []string{"revoked user:alice@example.com", "2 live context(s) marked", "bare (alice)",
		"port49 revoke --undo --principal user:alice@example.com"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the text lacks %q:\n%s", want, text)
		}
	}
}

// A revocation by certificate reaches what that certificate minted and
// logged into, and leaves the same principal's other certificate alone. A
// serial typed in another case or with 0x is the same certificate, and a
// repeat keeps the first mark's time.
func TestRevokingACertificateReachesThatCertificateAlone(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	renewed := f.client(t, "alice@example.com", f.now.Add(2*time.Hour))
	conns := &fakeConns{held: [][2]string{{alice, certKey(f.alice)}, {alice, certKey(renewed)}}}
	f.b.Conns = conns
	decodeMint(t, f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, ""))
	decodeMint(t, f.post(ctx, f.state(renewed), `{"devices":["nx1"]}`, ""))
	f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
	f.liveContext(t, "nx1", "alice", alice, certKey(renewed))

	req := RevokeRequest{Issuer: f.alice.Leaf.Issuer.String(), Serial: f.alice.Leaf.SerialNumber.Text(16), Origin: "t"}
	rep, err := f.b.Revoke(ctx, req)
	if err != nil || len(rep.Contexts) != 1 || rep.Contexts[0].NAS != "leaf1" || rep.TokenKeys != 1 ||
		rep.Connections != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if len(conns.held) != 1 || conns.held[0][1] != certKey(renewed) {
		t.Fatalf("the other certificate's held connection was closed: %v", conns.held)
	}
	if !conns.marked[[2]string{store.RevocationCert, certKey(f.alice)}] {
		t.Fatalf("the listener was not told of the certificate's mark: %v", conns.marked)
	}
	if c, _ := f.st.GetContext(ctx, store.ContextKey{NAS: "nx1", Username: "alice"}); !c.RevokedAt.IsZero() {
		t.Fatal("the other certificate's context was marked")
	}
	if toks, _ := f.st.Candidates(ctx, store.TokenKey{NAS: "nx1", Username: "alice"}); len(toks) != 1 {
		t.Fatal("the other certificate's token was deleted")
	}
	if toks, _ := f.st.Candidates(ctx, store.TokenKey{NAS: "leaf1", Username: "alice"}); len(toks) != 0 {
		t.Fatal("the revoked certificate's token survived")
	}
	if w := f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("the revoked certificate minted: %d", w.Code)
	}
	if r := decodeMint(t, f.post(ctx, f.state(renewed), `{"devices":["leaf1"]}`, "")); r.Results[0].Verdict != "permit" {
		t.Fatalf("the other certificate: %+v", r)
	}
	rec := eventsOf(f.records(t), "revoke")[0]
	body := rec["revocation"].(map[string]any)
	if _, named := rec["principal"]; named || body["serial"] != req.Serial || body["issuer"] != req.Issuer ||
		body["by"] != "certificate" {
		t.Fatalf("a certificate's record names no principal, and the issuer and serial: %v", rec)
	}
	if got := testutil.ToFloat64(f.b.Metrics.Revocations.WithLabelValues("certificate", "applied")); got != 1 {
		t.Fatalf("port49_revocations_total{by=certificate,outcome=applied} = %v", got)
	}
	f.advance(time.Minute)
	again := req
	again.Serial = "0X" + strings.ToUpper(req.Serial)
	rep2, err := f.b.Revoke(ctx, again)
	if err != nil || rep2.Mark.Key != rep.Mark.Key || !rep2.Mark.At.Equal(rep.Mark.At) {
		t.Fatalf("the same certificate in another spelling: %+v %v", rep2.Mark, err)
	}
	if !strings.Contains(rep.Text(), "--cert-serial "+req.Serial) ||
		!strings.Contains(rep.Text(), "other certificates lost theirs on those devices too") {
		t.Fatalf("the undo command names the serial as compared, and the text the key-wide delete:\n%s", rep.Text())
	}
}

// A revocation reaches the receipts of the principal behind what it marks,
// by principal and by certificate: a receipt left behind would answer a
// retransmission of the revoked login PASS receipt_replayed (spec §13,
// decision 15).
func TestRevokingDeletesTheReceipts(t *testing.T) {
	for _, by := range []string{store.RevocationPrincipal, store.RevocationCert} {
		t.Run(by, func(t *testing.T) {
			f := newFixture(t, 8)
			ctx := context.Background()
			decodeMint(t, f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, ""))
			k := store.TokenKey{NAS: "leaf1", Username: "alice"}
			toks, err := f.st.Candidates(ctx, k)
			if err != nil || len(toks) != 1 {
				t.Fatalf("%d tokens: %v", len(toks), err)
			}
			rk := store.ReceiptKey{NAS: "leaf1", Username: "alice", Kind: store.KindLogin, CredentialSHA256: [32]byte{1}}
			if err := f.st.RedeemAndReceipt(ctx, k, toks[0].ID, store.ReceiptWrite{Key: rk, Principal: alice,
				IndexTTL: time.Hour, Receipt: store.Receipt{FirstRedeemedAt: f.now,
					IdleExpiresAt: f.now.Add(15 * time.Minute), RetainUntil: f.now.Add(3 * time.Hour)}}); err != nil {
				t.Fatal(err)
			}
			f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
			req := RevokeRequest{Principal: alice}
			if by == store.RevocationCert {
				req = RevokeRequest{Issuer: f.alice.Leaf.Issuer.String(), Serial: f.alice.Leaf.SerialNumber.Text(16)}
			}
			// The index still names leaf1, whose token was redeemed: it
			// empties nothing and is not counted (M7).
			if rep, err := f.b.Revoke(ctx, req); err != nil || rep.Err != nil || len(rep.Contexts) != 1 ||
				rep.TokenKeys != 0 {
				t.Fatalf("%+v %v", rep, err)
			}
			if _, err := f.st.GetReceipt(ctx, rk); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the receipt survived the revocation: %v", err)
			}
		})
	}
}

// A context is reached where its platform asks port49 about each command,
// and named unreached where it never does (spec §13 decision 21) or where
// the inventory gives the device no platform: every built-in platform, one
// context each.
func TestARevocationNamesTheContextsEachPlatformCannotReach(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	devs := []admission.Device{f.devices["leaf1"], f.devices["nx1"], f.devices["bare"],
		{Name: "rtr1", Platform: "cisco_iosxe", Addresses: []netip.Addr{netip.MustParseAddr("172.100.100.51")}},
		{Name: "srx1", Platform: "juniper_junos", Addresses: []netip.Addr{netip.MustParseAddr("172.100.100.61")}}}
	pol, err := policy.Parse([]byte(testPolicy), policy.Env{Devices: devs, Now: f.b.Now()})
	if err != nil {
		t.Fatal(err)
	}
	f.b.Policy.Swap(pol)
	for _, d := range devs {
		f.liveContext(t, d.Name, "alice", alice, certKey(f.alice))
	}
	rep, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice})
	if err != nil || rep.Err != nil || len(rep.Contexts) != len(devs) {
		t.Fatalf("%+v %v", rep, err)
	}
	var unreached []string
	for _, ref := range rep.Unreached {
		unreached = append(unreached, ref.NAS)
	}
	sort.Strings(unreached)
	if strings.Join(unreached, ",") != "bare,srx1" {
		t.Fatalf("unreached %v, want the device with no platform and the Junos one", unreached)
	}
	for _, d := range devs {
		if c, err := f.st.GetContext(ctx, store.ContextKey{NAS: d.Name, Username: "alice"}); err != nil ||
			c.RevokedAt.IsZero() {
			t.Fatalf("%s's context is not marked, reached or not: %+v %v", d.Name, c, err)
		}
	}
	if text := rep.Text(); !strings.Contains(text, "bare (alice)") || !strings.Contains(text, "srx1 (alice)") ||
		strings.Contains(text, "leaf1 (alice)") {
		t.Fatalf("the text names exactly the unreached contexts:\n%s", text)
	}
}

type markFailingStore struct{ store.Store }

func (markFailingStore) PutRevocation(context.Context, store.Revocation) error {
	return errors.New("store: connection refused")
}

// A mark that cannot be written revokes nothing else, and says so: nothing
// below it may run without the mark that keeps a mint from undoing it. The
// daemon's own copy keeps it, since the write may have committed with its
// reply lost (Task 4b review M6), and a lift the store answers "not
// revoked" takes it out.
func TestAMarkThatCannotBeWrittenStillReachesThisRegion(t *testing.T) {
	f := newFixture(t, 8)
	conns := &fakeConns{held: [][2]string{{alice, certKey(f.alice)}}}
	f.b.Conns = conns
	f.b.Store = markFailingStore{f.st}
	f.b.Marks = store.NewMarks()
	f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
	if _, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: alice}); err == nil ||
		!strings.Contains(err.Error(), "the revocation may not have been recorded") {
		t.Fatalf("%v", err)
	}
	if !f.b.Marks.Holds(store.RevocationPrincipal, alice) {
		t.Fatal("a mark whose write may have committed is not in the daemon's marks")
	}
	f.b.Store = f.st
	if _, err := f.b.Lift(context.Background(), RevokeRequest{Principal: alice}); !errors.Is(err, ErrNotRevoked) {
		t.Fatalf("the undo: %v", err)
	}
	if f.b.Marks.Holds(store.RevocationPrincipal, alice) {
		t.Fatal("an undo the store answered not revoked left the daemon's mark")
	}
	// The unrecorded revoke reached this region's session store all the same (stores I1): the context is
	// marked, the listener is not.
	if c, _ := f.st.GetContext(context.Background(), store.ContextKey{NAS: "leaf1", Username: "alice"}); c.RevokedAt.IsZero() {
		t.Fatal("an unrecorded revoke did not mark this region's context")
	}
	if len(conns.held) != 1 || len(conns.marked) != 0 {
		t.Fatalf("the listener was reached without the mark: %v %v", conns.held, conns.marked)
	}
	if len(eventsOf(f.records(t), "revoke")) != 0 {
		t.Fatal("a revocation that did not happen was recorded")
	}
}

type markRefusingStore struct{ store.Store }

func (markRefusingStore) PutRevocation(context.Context, store.Revocation) error {
	return store.ErrRefused
}

// A mark the store refused wrote nothing, and the daemon's copy does not
// keep it; a mark that stood already stays (Task 4b review M6).
func TestARefusedMarkLeavesTheDaemonsMarksAsTheyWere(t *testing.T) {
	f := newFixture(t, 8)
	f.b.Store = markRefusingStore{f.st}
	f.b.Marks = store.NewMarks()
	if _, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: alice}); err == nil ||
		!strings.Contains(err.Error(), "nothing was revoked") {
		t.Fatalf("%v", err)
	}
	if f.b.Marks.Holds(store.RevocationPrincipal, alice) {
		t.Fatal("a refused mark is in the daemon's marks")
	}
	stood := store.Revocation{Kind: store.RevocationPrincipal, Key: alice, At: f.b.Now().Add(-time.Hour)}
	f.b.Marks.Set(stood, true)
	if _, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: alice}); err == nil {
		t.Fatal("a refused mark was not an error")
	}
	if !f.b.Marks.Holds(store.RevocationPrincipal, alice) {
		t.Fatal("a refused repeat took out a mark that stood")
	}
}

type indexFailingStore struct{ store.Store }

func (indexFailingStore) TokensByPrincipal(context.Context, string) ([]store.TokenKey, error) {
	return nil, errors.New("store: i/o timeout")
}

// A step that fails after the mark leaves the mark in force, and the
// report, the record, the metric and the text say what was missed. The
// steps after it still run.
func TestAPartialRevocationSaysWhatItMissed(t *testing.T) {
	f := newFixture(t, 8)
	f.b.Store = indexFailingStore{f.st}
	f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
	rep, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: alice})
	if err != nil || rep.Err == nil || !rep.Partial() {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := f.st.GetRevocation(context.Background(), store.RevocationPrincipal, alice); err != nil {
		t.Fatalf("the mark is not in force: %v", err)
	}
	if len(rep.Contexts) != 1 {
		t.Fatalf("a failed token pass stopped the context pass: %+v", rep)
	}
	if body := eventsOf(f.records(t), "revoke")[0]["revocation"].(map[string]any); !strings.Contains(body["error"].(string), "i/o timeout") {
		t.Fatalf("record: %v", body)
	}
	if got := testutil.ToFloat64(f.b.Metrics.Revocations.WithLabelValues("principal", "partial")); got != 1 {
		t.Fatalf("partial: %v", got)
	}
	if !strings.Contains(rep.Text(), "incomplete:") || !strings.Contains(rep.Text(), "run the same command again") ||
		!strings.Contains(rep.Text(), "unspent tokens may still log in") {
		t.Fatal(rep.Text())
	}
}

// A revocation the file could not keep is in force and says a restart
// forgets it.
func TestAnUnsavedRevocationSaysARestartForgetsIt(t *testing.T) {
	f := newFixture(t, 8)
	f.b.Persist = func(context.Context) error { return errors.New("no space left on device") }
	rep, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: alice})
	if err != nil || rep.Saved || rep.SaveErr == nil || !rep.Partial() || !strings.Contains(rep.Text(), "NOT saved") {
		t.Fatalf("%+v %v\n%s", rep, err, rep.Text())
	}
	if body := eventsOf(f.records(t), "revoke")[0]["revocation"].(map[string]any); body["saved"] != false {
		t.Fatalf("record: %v", body)
	}
}

// Lifting removes the mark, in the store and the listener, is recorded
// permit revocation_undone, and the principal mints again; it restores no
// token and un-marks no context, so a fresh login is needed (spec §5.7,
// revocation_undone); lifting what is not in force is ErrNotRevoked.
func TestLiftingARevocation(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	conns := &fakeConns{}
	saved := 0
	f.b.Conns = conns
	f.b.Persist = func(context.Context) error { saved++; return nil }
	decodeMint(t, f.post(ctx, f.state(f.alice), `{"devices":["nx1"]}`, ""))
	f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Minute)
	rep, err := f.b.Lift(ctx, RevokeRequest{Principal: "user:ALICE@example.com", Origin: "offline uid 0"})
	if err != nil || !strings.Contains(rep.LiftedText(), "unless another revocation stands") || !rep.Saved || saved != 2 {
		t.Fatalf("%+v %v (saved %d)", rep, err, saved)
	}
	if on, told := conns.marked[[2]string{store.RevocationPrincipal, alice}]; !told || on {
		t.Fatalf("the listener still holds the mark: %v", conns.marked)
	}
	if _, err := f.st.GetRevocation(ctx, store.RevocationPrincipal, alice); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the mark is still in the store: %v", err)
	}
	recs := eventsOf(f.records(t), "revoke")
	if len(recs) != 2 || recs[1]["verdict"] != "permit" || recs[1]["reason"] != "revocation_undone" ||
		recs[1]["principal"] != alice || recs[1]["revocation"].(map[string]any)["origin"] != "offline uid 0" {
		t.Fatalf("%v", recs)
	}
	if got := testutil.ToFloat64(f.b.Metrics.Revocations.WithLabelValues("principal", "undone")); got != 1 {
		t.Fatalf("undone: %v", got)
	}
	if c, _ := f.st.GetContext(ctx, store.ContextKey{NAS: "leaf1", Username: "alice"}); c.RevokedAt.IsZero() {
		t.Fatal("the undo un-marked a context")
	}
	if toks, _ := f.st.Candidates(ctx, store.TokenKey{NAS: "nx1", Username: "alice"}); len(toks) != 0 {
		t.Fatal("the undo restored a token")
	}
	if r := decodeMint(t, f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, "")); r.Results[0].Verdict != "permit" {
		t.Fatalf("after the undo: %+v", r)
	}
	if _, err := f.b.Lift(ctx, RevokeRequest{Principal: alice}); !errors.Is(err, ErrNotRevoked) {
		t.Fatalf("undoing twice: %v", err)
	}
}

// A certificate's mark is lifted under any spelling of its serial.
func TestLiftingACertificateInAnotherSpelling(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	issuer, serial := f.alice.Leaf.Issuer.String(), f.alice.Leaf.SerialNumber.Text(16)
	if _, err := f.b.Revoke(ctx, RevokeRequest{Issuer: issuer, Serial: serial}); err != nil {
		t.Fatal(err)
	}
	rep, err := f.b.Lift(ctx, RevokeRequest{Issuer: issuer, Serial: "0x" + strings.ToUpper(serial)})
	if err != nil || rep.Mark.Key != certKey(f.alice) {
		t.Fatalf("%+v %v", rep, err)
	}
	if r := decodeMint(t, f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, "")); r.Results[0].Verdict != "permit" {
		t.Fatalf("after the undo: %+v", r)
	}
}

// A revocation names a principal or a certificate, exactly one, in a form
// a mark can hold.
func TestABadRevocationIsRefused(t *testing.T) {
	f := newFixture(t, 8)
	for _, req := range []RevokeRequest{
		{},
		{Principal: alice, Issuer: "CN=x", Serial: "1"},
		{Issuer: "CN=x"},
		{Serial: "1"},
		{Principal: "user:alice\n@example.com"},
		{Issuer: "CN=x", Serial: "not-hex"},
		{Issuer: "CN=x\x00", Serial: "1"},
		{Issuer: "CN=x\u0085", Serial: "1"}, // C1 (M2)
		{Issuer: "CN=\u202ex", Serial: "1"}, // a bidi override
		{Issuer: "CN=x\u200b", Serial: "1"}, // a format character
		{Issuer: "CN=x", Serial: "0x"},
		{Issuer: "CN=x", Serial: "--1"},
		{Principal: "alice@example.com"}, // no prefix (pre-flight I2)
		{Principal: "admin:alice"},
		{Principal: "user:"},
	} {
		if _, err := f.b.Revoke(context.Background(), req); !errors.Is(err, ErrBadRevocation) {
			t.Errorf("revoke %+v: %v", req, err)
		}
		if _, err := f.b.Lift(context.Background(), req); !errors.Is(err, ErrBadRevocation) {
			t.Errorf("undo %+v: %v", req, err)
		}
	}
	if recs := eventsOf(f.records(t), "revoke"); len(recs) != 0 {
		t.Fatalf("a refused request was recorded: %v", recs)
	}
	f.b.Sessions = nil
	if _, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: alice}); err == nil {
		t.Fatal("a broker with no Sessions revoked rather than refusing (M12)")
	}
	if _, err := f.st.GetRevocation(context.Background(), store.RevocationPrincipal, alice); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unwired broker wrote the mark: %v", err)
	}
}

// A principal is compared as Identity spells it: an address in capitals
// marks the lower-case key, and a principal no subject names is still
// marked, behind a warning that the spelling may be wrong (pre-flight I2).
func TestAPrincipalIsSpelledAsTheBrokerSpellsIt(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	rep, err := f.b.Revoke(ctx, RevokeRequest{Principal: "USER:Alice@Example.COM"})
	if err != nil || rep.Request.Principal != alice || rep.Mark.Key != alice {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := f.st.GetRevocation(ctx, store.RevocationPrincipal, alice); err != nil {
		t.Fatalf("the mark is not under the lower-case key: %v", err)
	}
	if w := f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("a mint under the capitalised mark: %d", w.Code)
	}
	if !strings.HasPrefix(rep.Text(), "nothing was found under user:alice@example.com") {
		t.Fatalf("a named principal with nothing reached is warned of:\n%s", rep.Text())
	}
	rep, err = f.b.Revoke(ctx, RevokeRequest{Principal: "user:alce@example.com"})
	if err != nil || !rep.Unnamed {
		t.Fatalf("%+v %v", rep, err)
	}
	if !strings.HasPrefix(rep.Text(), "no subject in the policy in force names user:alce@example.com") {
		t.Fatalf("no warning first:\n%s", rep.Text())
	}
	if _, err := f.st.GetRevocation(ctx, store.RevocationPrincipal, "user:alce@example.com"); err != nil {
		t.Fatal("the mark must still be written (deny more)")
	}
}

// A serial is taken as openssl prints it, with colons, and a negative one
// as Text(16) gives it (pre-flight M16, M17).
func TestASerialIsTakenInTheSpellingsOperatorsHave(t *testing.T) {
	for in, want := range map[string]string{"3F:9A:01": "3f9a01", "0x003f9a01": "3f9a01", "-1F": "-1f",
		"0": "0", "00": "0", "-0": "0", "-0x1f": "-1f"} {
		got, _, _, err := RevokeRequest{Issuer: "CN=x", Serial: in}.normal()
		if err != nil || got.Serial != want {
			t.Errorf("%q: %q %v, want %q", in, got.Serial, err, want)
		}
	}
}

// markBlind is a login that did not see the revocation's mark: it reads
// none and binds its write to none. Since decision 35 a login reads the
// marks and writes its context revoked under one (store.JoinContext), so a
// test of the revocation's context pass hides the mark from the login, or
// the join would revoke the context itself and the pass would carry no
// assertion. The pass is the backstop for a context the marks did not stop.
type markBlind struct{ store.Store }

func (markBlind) GetRevocation(context.Context, string, string) (store.Revocation, error) {
	return store.Revocation{}, store.ErrNotFound
}

func (m markBlind) SwapLogin(ctx context.Context, k store.ContextKey, rev uint64, c store.Context, ttl time.Duration,
	w store.LoginWrite) error {
	w.Marks = nil
	return m.Store.SwapLogin(ctx, k, rev, c, ttl, w)
}

// tokenGatedStore holds DeleteTokens until gate closes, so a redemption can
// land between the token pass and the context pass.
type tokenGatedStore struct {
	store.Store
	entered chan struct{}
	gate    chan struct{}
}

func (g *tokenGatedStore) DeleteTokens(ctx context.Context, k store.TokenKey) error {
	select {
	case g.entered <- struct{}{}:
	default:
	}
	<-g.gate
	return g.Store.DeleteTokens(ctx, k)
}

// A token redeemed while the revocation deletes tokens, on a device with no
// live context, writes a fresh context; the context pass, which runs after
// the token pass for exactly this, marks it (pre-flight I1; the session
// package comment's hole).
func TestAContextARedemptionWritesMidRevocationIsMarked(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	decodeMint(t, f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, ""))
	g := &tokenGatedStore{Store: f.st, entered: make(chan struct{}, 1), gate: make(chan struct{})}
	f.b.Store = g
	done := make(chan RevokeReport, 1)
	go func() {
		rep, _ := f.b.Revoke(ctx, RevokeRequest{Principal: alice})
		done <- rep
	}()
	<-g.entered
	// The daemon's redemption, as authen writes it: join (a fresh context,
	// none being live) and index. The join is blind to the mark (markBlind),
	// so the context is revoked by the context pass or not at all.
	k := store.ContextKey{NAS: "nx1", Username: "alice"}
	login := store.Context{CtxID: "ctx_mid", Principal: alice, Username: "alice", PrivLvl: 1,
		AuthTime: f.now, RefreshedAt: f.now}
	if _, err := store.JoinContext(ctx, markBlind{f.st}, k, login, f.now.Add(-time.Minute), f.now, time.Hour, store.LoginIndex{}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.IndexContext(ctx, alice, "", certKey(f.alice), store.ContextRef{NAS: "nx1", Username: "alice"},
		time.Hour); err != nil {
		t.Fatal(err)
	}
	close(g.gate)
	rep := <-done
	if c, err := f.st.GetContext(ctx, k); err != nil || c.RevokedAt.IsZero() {
		t.Fatalf("the context written mid-revocation is live and unrevoked: %+v %v", c, err)
	}
	if len(rep.Contexts) != 1 || rep.Contexts[0].NAS != "nx1" {
		t.Fatalf("the report must count the second pass's context: %+v", rep.Contexts)
	}
}

// contextRacedStore runs late once, after the first ContextsByPrincipal
// read returns: a redemption that took its token before the token pass and
// writes its context after the first context read.
type contextRacedStore struct {
	store.Store
	once sync.Once
	late func()
}

func (s *contextRacedStore) ContextsByPrincipal(ctx context.Context, principal string) ([]store.ContextRef, error) {
	refs, err := s.Store.ContextsByPrincipal(ctx, principal)
	s.once.Do(s.late)
	return refs, err
}

// A context a redemption in flight writes after the first context read is
// marked by the second (pre-flight I1), and counted once with the first's.
func TestTheSecondContextPassMarksALateContext(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
	k := store.ContextKey{NAS: "nx1", Username: "alice"}
	raced := &contextRacedStore{Store: f.st, late: func() {
		// Blind to the mark (markBlind): the second pass, not the join,
		// revokes it.
		login := store.Context{CtxID: "ctx_late", Principal: alice, Username: "alice", PrivLvl: 1,
			AuthTime: f.now, RefreshedAt: f.now}
		if _, err := store.JoinContext(ctx, markBlind{f.st}, k, login, f.now.Add(-time.Minute), f.now, time.Hour, store.LoginIndex{}); err != nil {
			t.Error(err)
		}
		if err := f.st.IndexContext(ctx, alice, "", certKey(f.alice), store.ContextRef{NAS: "nx1", Username: "alice"},
			time.Hour); err != nil {
			t.Error(err)
		}
	}}
	f.b.Sessions = session.New(raced, f.b.Now, time.Hour)
	rep, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice})
	if err != nil || rep.Err != nil {
		t.Fatalf("%+v %v", rep, err)
	}
	if c, err := f.st.GetContext(ctx, k); err != nil || c.RevokedAt.IsZero() {
		t.Fatalf("the late context is live and unrevoked: %+v %v", c, err)
	}
	var got []string
	for _, ref := range rep.Contexts {
		got = append(got, ref.NAS)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "leaf1,nx1" {
		t.Fatalf("each context once, the late one included: %v", got)
	}
}

// Broker.Revoke landing at each point of a mint leaves no token: before the
// mint writes anything, between its index write and its token write, and
// between two devices of its batch. The mint's read of the marks after its
// last write refuses it, and the revocation's index pass deletes what the
// mint had already written (spec §5.1.4; decision 32).
func TestARevocationAtEachPointOfAMintLeavesNoToken(t *testing.T) {
	for _, at := range [][2]string{{"ReserveIdempotency", ""}, {"PutToken", "leaf1"}, {"PutToken", "nx1"}} {
		t.Run(at[0]+"_"+at[1], func(t *testing.T) {
			f := newFixture(t, 8)
			p := f.pauseAt(at[0], at[1])
			answered := make(chan int, 1)
			go func() {
				answered <- f.post(context.Background(), f.state(f.alice), `{"devices":["leaf1","nx1"]}`, "01P").Code
			}()
			<-p.entered
			if rep, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: alice}); err != nil || rep.Err != nil {
				t.Fatalf("%+v %v", rep, err)
			}
			close(p.gate)
			if code := <-answered; code != http.StatusUnauthorized {
				t.Fatalf("the mint a revocation overtook answered %d", code)
			}
			for _, d := range []string{"leaf1", "nx1"} {
				if n := f.live(t, d); n != 0 {
					t.Fatalf("%d token(s) survived on %s", n, d)
				}
			}
		})
	}
}

// A mint racing a revocation leaves no token under the revoked principal,
// whichever reads the other's write: the revocation's index pass finds what
// the mint indexed before it, and the mint's read after its last write finds
// the mark (spec §5.1.4; decision 32). Run under -race, many times over, the
// revocation started at a spread of offsets so some rounds find the mint
// finished and some find it under way.
func TestAMintRacingARevocationLeavesNoToken(t *testing.T) {
	for i := 0; i < 50; i++ {
		f := newFixture(t, 8)
		ctx := context.Background()
		var wg sync.WaitGroup
		start := make(chan struct{})
		var code int
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			r := f.post(ctx, f.state(f.alice), `{"devices":["leaf1","nx1"]}`, "")
			code = r.Code
		}()
		go func() {
			defer wg.Done()
			<-start
			time.Sleep(time.Duration(i%10) * 100 * time.Microsecond)
			if rep, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice}); err != nil || rep.Err != nil {
				t.Errorf("%+v %v", rep, err)
			}
		}()
		close(start)
		wg.Wait()
		if code != http.StatusOK && code != http.StatusUnauthorized {
			t.Fatalf("round %d: the mint answered %d", i, code)
		}
		for _, dev := range []string{"leaf1", "nx1"} {
			if toks, _ := f.st.Candidates(ctx, store.TokenKey{NAS: dev, Username: "alice"}); len(toks) != 0 {
				t.Fatalf("round %d: %d token(s) on %s survived a revocation that raced their mint (mint %d)",
					i, len(toks), dev, code)
			}
		}
	}
}

// A revocation marks each (device, username) whose tokens it deleted
// superseded, so a retry of a mint from before it, under the same
// Idempotency-Key and after a lift, is minted afresh rather than answered
// with a token that no longer exists (Task 7 review M4).
func TestARevocationSupersedesTheKeysItEmptied(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	first := decodeMint(t, f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, "k1"))
	f.advance(time.Second)
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	if _, err := f.b.Lift(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	again := decodeMint(t, f.post(ctx, f.state(f.alice), `{"devices":["leaf1"]}`, "k1"))
	if again.Results[0].Login == first.Results[0].Login {
		t.Fatal("a retry after the revocation replayed a token the revocation deleted")
	}
	if toks, _ := f.st.Candidates(ctx, store.TokenKey{NAS: "leaf1", Username: "alice"}); len(toks) != 1 {
		t.Fatalf("%d tokens on leaf1, want the fresh one", len(toks))
	}
}

// The list names each mark as the flags that lift it would: a principal,
// or a certificate's issuer and serial.
func TestRevocationsTextNamesEachMark(t *testing.T) {
	at := time.Date(2026, 10, 1, 3, 0, 0, 0, time.UTC)
	noLift := func(string, string) (store.Lift, error) {
		t.Error("an unflagged mark's undo was read")
		return store.Lift{}, store.ErrNotFound
	}
	text := RevocationsText([]store.Revocation{
		{Kind: store.RevocationCert, Key: store.CertKey("CN=Corp CA,O=Example", "3f9a01"), At: at, Origin: "offline uid 0"},
		{Kind: store.RevocationPrincipal, Key: alice, At: at, Origin: "offline uid 0"}}, noLift)
	want := `certificate issuer="CN=Corp CA,O=Example" serial=3f9a01 since 2026-10-01T03:00:00Z (offline uid 0)` +
		"\nprincipal user:alice@example.com since 2026-10-01T03:00:00Z (offline uid 0)"
	if text != want {
		t.Fatalf("got\n%s\nwant\n%s", text, want)
	}
	if RevocationsText(nil, noLift) != "no revocation is in force" {
		t.Fatal(RevocationsText(nil, noLift))
	}
}

// A serial typed in decimal digits alone is read as hex, and the text says
// so: openssl prints a small serial in decimal (M1).
func TestADecimalLookingSerialIsFlagged(t *testing.T) {
	f := newFixture(t, 8)
	rep, err := f.b.Revoke(context.Background(), RevokeRequest{Issuer: "CN=x", Serial: "4096"})
	if err != nil || !strings.Contains(rep.Text(), "the serial 4096 was read as hexadecimal") ||
		!strings.Contains(rep.Text(), "revoke it again with --cert FILE, then undo this one") {
		t.Fatalf("%v\n%s", err, rep.Text())
	}
	rep, err = f.b.Revoke(context.Background(), RevokeRequest{Issuer: "CN=x", Serial: "0x4097"})
	if err != nil || strings.Contains(rep.Text(), "read as hexadecimal") {
		t.Fatalf("a serial written as hex is not flagged: %v\n%s", err, rep.Text())
	}
}

// liftRacedStore holds Revoke after its mark is written, until gate
// closes, so a Lift of the same key can try to land in between.
type liftRacedStore struct {
	store.Store
	once    sync.Once
	entered chan struct{}
	gate    chan struct{}
}

func (s *liftRacedStore) PutRevocation(ctx context.Context, r store.Revocation) error {
	err := s.Store.PutRevocation(ctx, r)
	s.once.Do(func() {
		close(s.entered)
		<-s.gate
	})
	return err
}

// A Lift that arrives while a Revoke of the same key runs waits for it, so
// the listener's copy of the marks ends as the store's does: lifted in
// both. Unserialised, the lift would clear the listener and the revocation
// set it again, refusing handshakes `--list` says nothing refuses (M5).
func TestARevokeAndALiftOfOneKeyDoNotInterleave(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	conns := &fakeConns{}
	f.b.Conns = conns
	raced := &liftRacedStore{Store: f.st, entered: make(chan struct{}), gate: make(chan struct{})}
	f.b.Store = raced
	revoked := make(chan error, 1)
	go func() {
		_, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice})
		revoked <- err
	}()
	<-raced.entered
	lifted := make(chan error, 1)
	go func() {
		_, err := f.b.Lift(ctx, RevokeRequest{Principal: alice})
		lifted <- err
	}()
	select {
	case err := <-lifted:
		t.Fatalf("the undo ran inside the revocation: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(raced.gate)
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
	if err := <-lifted; err != nil {
		t.Fatal(err)
	}
	_, err := f.st.GetRevocation(ctx, store.RevocationPrincipal, alice)
	if on := conns.marked[[2]string{store.RevocationPrincipal, alice}]; on || !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the listener holds the mark %v, the store %v: they must agree", on, err)
	}
}

// A Revoke or Lift waiting behind one held by a hung store call gives up
// when its ctx ends, saying nothing was done and, for a revocation, how to
// cut access another way (I1).
func TestARevokeOrLiftBehindAHungOneGivesUpAtItsDeadline(t *testing.T) {
	for _, lift := range []bool{false, true} {
		f := newFixture(t, 8)
		raced := &liftRacedStore{Store: f.st, entered: make(chan struct{}), gate: make(chan struct{})}
		f.b.Store = raced
		first := make(chan error, 1)
		go func() {
			_, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: alice})
			first <- err
		}()
		<-raced.entered
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		var err error
		want := []string{"another revocation or undo is still running", "nothing was revoked", "cut access another way"}
		if lift {
			_, err = f.b.Lift(ctx, RevokeRequest{Principal: alice})
			want = []string{"another revocation or undo is still running", "nothing was undone"}
		} else {
			_, err = f.b.Revoke(ctx, RevokeRequest{Principal: "user:carol@example.com"})
		}
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("undo %v: %v", lift, err)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Fatalf("undo %v: the error lacks %q: %v", lift, w, err)
			}
		}
		close(raced.gate)
		if err := <-first; err != nil {
			t.Fatal(err)
		}
		if !lift {
			if _, err := f.st.GetRevocation(context.Background(), store.RevocationPrincipal, "user:carol@example.com"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the revocation that gave up wrote its mark: %v", err)
			}
		} else if _, err := f.st.GetRevocation(context.Background(), store.RevocationPrincipal, alice); err != nil {
			t.Fatalf("the undo that gave up undone: %v", err)
		}
	}
}

// A caller whose ctx ends after the mark is written, as when the operator's
// SSH session drops, does not leave the revocation half-done: the held
// connection is closed, the tokens deleted, the contexts marked and the
// file saved, each on a ctx the caller's end does not reach. A lift whose
// caller goes the same way is lifted and saved too.
func TestARevocationWhoseCallerGoesFinishes(t *testing.T) {
	f := newFixture(t, 8)
	conns := &fakeConns{held: [][2]string{{alice, certKey(f.alice)}}}
	f.b.Conns = conns
	var persisted []error
	f.b.Persist = func(ctx context.Context) error { persisted = append(persisted, ctx.Err()); return ctx.Err() }
	decodeMint(t, f.post(context.Background(), f.state(f.alice), `{"devices":["leaf1","nx1"]}`, ""))
	f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
	raced := &liftRacedStore{Store: f.st, entered: make(chan struct{}), gate: make(chan struct{})}
	f.b.Store = raced

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan RevokeReport, 1)
	go func() {
		rep, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice})
		if err != nil {
			t.Error(err)
		}
		done <- rep
	}()
	<-raced.entered // the mark is written
	cancel()
	close(raced.gate)
	rep := <-done
	if rep.Err != nil || rep.SaveErr != nil || !rep.Saved || rep.Partial() || rep.TokenKeys != 2 ||
		len(rep.Contexts) != 1 || rep.Connections != 1 {
		t.Fatalf("%+v", rep)
	}
	if len(persisted) != 1 || persisted[0] != nil {
		t.Fatalf("Persist ran on an ended ctx: %v", persisted)
	}
	bg := context.Background()
	for _, dev := range []string{"leaf1", "nx1"} {
		if toks, _ := f.st.Candidates(bg, store.TokenKey{NAS: dev, Username: "alice"}); len(toks) != 0 {
			t.Fatalf("%d unspent token(s) on %s survived", len(toks), dev)
		}
	}
	if c, err := f.st.GetContext(bg, store.ContextKey{NAS: "leaf1", Username: "alice"}); err != nil || c.RevokedAt.IsZero() {
		t.Fatalf("leaf1's context: %+v %v", c, err)
	}

	lifting := &liftGatedStore{Store: f.st, entered: make(chan struct{}), gate: make(chan struct{})}
	f.b.Store = lifting
	ctx, cancel = context.WithCancel(context.Background())
	lifted := make(chan error, 1)
	go func() {
		rep, err := f.b.Lift(ctx, RevokeRequest{Principal: alice})
		if err == nil && (!rep.Saved || rep.SaveErr != nil) {
			err = fmt.Errorf("unsaved: %+v", rep)
		}
		lifted <- err
	}()
	<-lifting.entered // the lift holds the semaphore
	cancel()
	close(lifting.gate)
	if err := <-lifted; err != nil {
		t.Fatal(err)
	}
	if len(persisted) != 2 || persisted[1] != nil {
		t.Fatalf("Persist ran on an ended ctx: %v", persisted)
	}
	if _, err := f.st.GetRevocation(bg, store.RevocationPrincipal, alice); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the undo did not land: %v", err)
	}
	if conns.marked[[2]string{store.RevocationPrincipal, alice}] {
		t.Fatal("the listener still holds the undone mark")
	}
}

// liftGatedStore holds a Lift at its first read of the mark, after it took
// the semaphore, until gate closes.
type liftGatedStore struct {
	store.Store
	once    sync.Once
	entered chan struct{}
	gate    chan struct{}
}

func (s *liftGatedStore) GetRevocation(ctx context.Context, kind, key string) (store.Revocation, error) {
	s.once.Do(func() {
		close(s.entered)
		<-s.gate
	})
	return s.Store.GetRevocation(ctx, kind, key)
}

// A caller already gone when the semaphore is free gets the same answer
// every time: the slot is taken and the revocation runs whole. Only a wait
// is cut short by its ctx's end.
func TestACallerAlreadyGoneWithTheSlotFreeIsRevokedEveryTime(t *testing.T) {
	f := newFixture(t, 8)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 50; i++ {
		if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice}); err != nil {
			t.Fatalf("revoke %d: %v", i, err)
		}
		if _, err := f.b.Lift(ctx, RevokeRequest{Principal: alice}); err != nil {
			t.Fatalf("undo %d: %v", i, err)
		}
	}
}

// The daemon's marks follow the broker's (plan 7d; Ruling 17): a
// revocation puts its mark in force once it is written, and a lift takes
// it out once the store's is gone.
func TestRevokeAndLiftKeepTheDaemonsMarks(t *testing.T) {
	f := newFixtureWithPolicy(t, 8, sharedPolicy)
	f.b.Marks = store.NewMarks()
	ctx := context.Background()
	alice := store.Context{Principal: alicePrincipal}
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alicePrincipal, Origin: "t"}); err != nil {
		t.Fatal(err)
	}
	if f.b.Marks.RevokedAt(alice).IsZero() {
		t.Fatal("a revocation left the daemon's marks without it")
	}
	// A repeat keeps the time of the mark that stands, as the store does.
	first := f.b.Marks.Standing(alicePrincipal, "")
	f.now = f.now.Add(time.Minute)
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alicePrincipal, Origin: "t"}); err != nil {
		t.Fatal(err)
	}
	if got := f.b.Marks.Standing(alicePrincipal, ""); !got.Equal(first) {
		t.Fatalf("a repeat moved the daemon's mark from %v to %v", first, got)
	}
	// A mark the store holds and the daemon's copy lacks takes the store's
	// time, not the one this revocation was sent with.
	f.b.Marks = store.NewMarks()
	f.now = f.now.Add(time.Minute)
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alicePrincipal, Origin: "t"}); err != nil {
		t.Fatal(err)
	}
	if got := f.b.Marks.Standing(alicePrincipal, ""); !got.Equal(first) {
		t.Fatalf("the daemon's mark is at %v, the store's at %v", got, first)
	}
	if _, err := f.b.Lift(ctx, RevokeRequest{Principal: alicePrincipal}); err != nil {
		t.Fatal(err)
	}
	if !f.b.Marks.RevokedAt(alice).IsZero() {
		t.Fatal("an undo left the mark in the daemon's marks")
	}
}

func TestNormalPrincipalTakesAppVerbatim(t *testing.T) {
	got, err := normalPrincipal("app:Port49-CI")
	if err != nil || got != "app:Port49-CI" {
		t.Fatalf("app:Port49-CI → %q, %v; a client id is case-sensitive", got, err)
	}
	if got, _ := normalPrincipal("APP:svc"); got != "app:svc" {
		t.Fatalf("the prefix is not normalized: %q", got)
	}
	if got, _ := normalPrincipal("User:Alice@Example.com"); got != "user:alice@example.com" {
		t.Fatalf("a user: principal is still lower-cased: %q", got)
	}
	if _, err := normalPrincipal("app:"); err == nil {
		t.Fatal("an empty client id is a principal")
	}
}

// A workload's principal is revoked as the log spells it, verbatim: every
// certificate it renews to is refused, and its unspent tokens deleted
// (decision 40 rulings 8 and 15).
func TestARevokedPrincipalRefusesEveryCertificateOfTheWorkload(t *testing.T) {
	f, wca, w := newWorkloadFixture(t)
	if res := f.post(context.Background(), chainState(w, wca), mintLeaf1, "k1"); res.Code != http.StatusOK {
		t.Fatalf("%s", answer(res))
	}
	rep, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: workloadID, Origin: "offline uid 0"})
	if err != nil || rep.TokenKeys != 1 || rep.Mark.Key != workloadID {
		t.Fatalf("%+v %v", rep, err)
	}
	renewed := f.workloadCert(t, wca, workloadID) // a new serial, the same ID
	if res := f.post(context.Background(), chainState(renewed, wca), mintLeaf1, "k2"); res.Code != http.StatusUnauthorized ||
		!strings.Contains(res.Body.String(), "credential_revoked") {
		t.Fatalf("the renewed certificate: %s", answer(res))
	}
}

func TestASpiffePrincipalIsNormalisedVerbatimOrRefused(t *testing.T) {
	for in, want := range map[string]string{
		workloadID: workloadID,
		"spiffe://corp.example.com/ns/Netops/sa/Oxidized": "spiffe://corp.example.com/ns/Netops/sa/Oxidized",
	} {
		if got, err := normalPrincipal(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"SPIFFE://corp.example.com/x", "spiffe://Corp.example.com/x", "spiffe://corp.example.com"} {
		if got, err := normalPrincipal(in); !errors.Is(err, ErrBadRevocation) {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
}

// A mark by certificate names (issuer, serial), and a renewal brings a new
// serial: the answer says so for the workload anchor's certificates
// (decision 40 ruling 8).
func TestRevokingAWorkloadCertificateSaysItDoesNotFollowARenewal(t *testing.T) {
	f, _, w := newWorkloadFixture(t)
	rep, err := f.b.Revoke(context.Background(), RevokeRequest{Issuer: w.Leaf.Issuer.String(),
		Serial: w.Leaf.SerialNumber.Text(16), Origin: "offline uid 0"})
	if err != nil {
		t.Fatal(err)
	}
	if text := rep.Text(); !strings.Contains(text, "the workload renews it under a new serial this mark does not name") ||
		!strings.Contains(text, "port49 revoke --principal spiffe://") {
		t.Fatalf("%s", text)
	}
	alice, err := f.b.Revoke(context.Background(), RevokeRequest{Issuer: f.alice.Leaf.Issuer.String(),
		Serial: f.alice.Leaf.SerialNumber.Text(16), Origin: "offline uid 0"})
	if err != nil || strings.Contains(alice.Text(), "renews it") {
		t.Fatalf("a person's certificate: %s %v", alice.Text(), err)
	}
}

// A workload certificate under an intermediate of the workload anchor gets
// the note too, once the broker has seen that intermediate issue a verified
// workload chain (pre-flight M-1).
func TestRevokingAWorkloadCertificateUnderAnIntermediateSaysItToo(t *testing.T) {
	f, wca, _ := newWorkloadFixture(t)
	sub, err := wca.IssueCA("Workloads Issuing CA", f.now.Add(-time.Hour), f.now.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	w := f.workloadCert(t, sub, workloadID)
	cs := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{w.Leaf, sub.Cert, wca.Cert}}}
	if _, err := f.b.CertCallerOf(cs, f.now); err != nil {
		t.Fatal(err)
	}
	rep, err := f.b.Revoke(context.Background(), RevokeRequest{Issuer: w.Leaf.Issuer.String(),
		Serial: w.Leaf.SerialNumber.Text(16), Origin: "offline uid 0"})
	if err != nil || !strings.Contains(rep.Text(), "the workload renews it under a new serial this mark does not name") {
		t.Fatalf("%s %v", rep.Text(), err)
	}
}

// Nothing found under a spiffe:// principal is said in a workload's terms.
func TestAnUnknownWorkloadPrincipalIsSaidInItsOwnTerms(t *testing.T) {
	f, _, _ := newWorkloadFixture(t)
	rep, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: "spiffe://corp.example.com/host/nobody",
		Origin: "offline uid 0"})
	if err != nil || !strings.Contains(rep.Text(), "a workload's principal is its certificate's SPIFFE ID, verbatim") {
		t.Fatalf("%s %v", rep.Text(), err)
	}
}

// longWorkloadID is a valid SPIFFE ID of n bytes in corp.example.com.
func longWorkloadID(n int) string {
	const head = "spiffe://corp.example.com/host/"
	return head + strings.Repeat("a", n-len(head))
}

// WorkloadPrincipal accepts an ID up to spiffe.MaxLen, so revoke and explain
// must too, or an operator cannot revoke what the log names.
func TestALongWorkloadIDIsRevokedAndExplained(t *testing.T) {
	id := longWorkloadID(1500)
	f := newFixtureWithPolicy(t, 8, strings.Replace(workloadPolicy, workloadID, id, 1))
	wca := f.withWorkload(t)
	w := f.workloadCert(t, wca, id)
	if got, err := normalPrincipal(id); err != nil || got != id {
		t.Fatalf("%q %v", got, err)
	}
	if res := f.post(context.Background(), chainState(w, wca), mintLeaf1, "k1"); res.Code != http.StatusOK {
		t.Fatalf("%s", answer(res))
	}
	f.loadPolicy(t, strings.Replace(strings.Replace(workloadPolicy, workloadID, id, 1), "username: alice, enable: token,",
		"username: alice, api: [explain_others], enable: token,", 1))
	res := f.call(context.Background(), f.state(f.alice), "POST", "/v1/explain",
		`{"device":"leaf1","command":"show running-config","principal":"`+id+`"}`)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"verdict":"permit"`) {
		t.Fatalf("explain: %s", answer(res))
	}
	rep, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: id, Origin: "offline uid 0"})
	if err != nil || rep.TokenKeys != 1 || rep.Mark.Key != id {
		t.Fatalf("%+v %v", rep, err)
	}
	if res := f.post(context.Background(), chainState(w, wca), mintLeaf1, "k2"); res.Code != http.StatusUnauthorized ||
		!strings.Contains(res.Body.String(), "credential_revoked") {
		t.Fatalf("after the revocation: %s", answer(res))
	}
}

func TestAnIDOverMaxLenIsRefusedByRevoke(t *testing.T) {
	if got, err := normalPrincipal(longWorkloadID(spiffe.MaxLen)); err != nil {
		t.Fatalf("MaxLen itself: %q %v", got, err)
	}
	if got, err := normalPrincipal(longWorkloadID(spiffe.MaxLen + 1)); !errors.Is(err, ErrBadRevocation) {
		t.Fatalf("MaxLen+1: %q %v", got, err)
	}
}

// ReachMark reaches what a mark made elsewhere names in this broker's
// session store, and writes no mark and no record: the region that made it
// recorded it (plan 11a, R20).
func TestReachMarkReachesWhatAMarkMadeElsewhereNames(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	decodeMint(t, f.post(ctx, f.state(f.alice), `{"devices":["leaf1","nx1"]}`, ""))
	f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
	n, refs, err := f.b.ReachMark(ctx, store.Revocation{Kind: store.RevocationPrincipal, Key: alice, At: f.now,
		Origin: "offline uid 0"})
	if err != nil || n != 2 || len(refs) != 1 || refs[0].NAS != "leaf1" {
		t.Fatalf("%d %v %v", n, refs, err)
	}
	if c, err := f.st.GetContext(ctx, store.ContextKey{NAS: "leaf1", Username: "alice"}); err != nil ||
		c.RevokedAt.IsZero() {
		t.Fatalf("leaf1's context: %+v %v", c, err)
	}
	for _, dev := range []string{"leaf1", "nx1"} {
		if toks, _ := f.st.Candidates(ctx, store.TokenKey{NAS: dev, Username: "alice"}); len(toks) != 0 {
			t.Fatalf("%d unspent token(s) on %s survived", len(toks), dev)
		}
	}
	if _, err := f.st.GetRevocation(ctx, store.RevocationPrincipal, alice); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ReachMark wrote a mark: %v", err)
	}
	if recs := eventsOf(f.records(t), "revoke"); len(recs) != 0 {
		t.Fatalf("ReachMark wrote a record: %v", recs)
	}
}

// A certificate mark reaches the contexts of its issuer and serial, split at
// the key's last '|'; a cert mark whose key has no '|' is an error, not a
// silent no-op (plan 11a, R20: marks arrive from other regions).
func TestReachMarkByCertSplitsIssuerAndSerial(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
	n, refs, err := f.b.ReachMark(ctx, store.Revocation{Kind: store.RevocationCert, Key: certKey(f.alice), At: f.now,
		Origin: "offline uid 0"})
	if err != nil || n != 0 || len(refs) != 1 || refs[0].NAS != "leaf1" {
		t.Fatalf("%d %v %v", n, refs, err)
	}
	if c, err := f.st.GetContext(ctx, store.ContextKey{NAS: "leaf1", Username: "alice"}); err != nil ||
		c.RevokedAt.IsZero() {
		t.Fatalf("leaf1's context: %+v %v", c, err)
	}
	_, refs, err = f.b.ReachMark(ctx, store.Revocation{Kind: store.RevocationCert, Key: "no-split", At: f.now})
	if err == nil || len(refs) != 0 || !strings.Contains(err.Error(), store.RevocationCert) {
		t.Fatalf("malformed cert mark: %v %v", refs, err)
	}
}

// copyMissStore is a store whose copy has no mark (GetRevocation misses) and
// that can ask the directory itself (ReadRevocation), as the placement router
// in a split does.
type copyMissStore struct {
	store.Store
	read func(kind, key string) (store.Revocation, error)
}

func (c copyMissStore) GetRevocation(context.Context, string, string) (store.Revocation, error) {
	return store.Revocation{}, store.ErrNotFound
}

func (c copyMissStore) ReadRevocation(_ context.Context, kind, key string) (store.Revocation, error) {
	return c.read(kind, key)
}

// A lift whose copy misses reads the directory: a directory that does not
// answer fails the lift closed, never "not revoked" (plan 11a, Task 9).
func TestALiftWhoseCopyMissesAndWhoseDirectoryIsCutFailsClosed(t *testing.T) {
	f := newFixture(t, 8)
	f.b.Marks = store.NewMarks()
	ctx := context.Background()
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	f.b.Store = copyMissStore{Store: f.st, read: func(string, string) (store.Revocation, error) {
		return store.Revocation{}, fmt.Errorf("%w: the directory store did not answer", store.ErrUnavailable)
	}}
	_, err := f.b.Lift(ctx, RevokeRequest{Principal: alice})
	if errors.Is(err, ErrNotRevoked) || !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("a cut directory must fail the undo, not report it not revoked: %v", err)
	}
	if _, ok := f.b.Marks.Get(store.RevocationPrincipal, alice); !ok {
		t.Fatal("the undo un-marked the copy while the directory was cut")
	}
}

// A mark the copy has not followed yet is found in the directory and lifted
// from it.
func TestALiftWhoseCopyMissesLiftsTheDirectorysMark(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	mark, err := f.st.GetRevocation(ctx, store.RevocationPrincipal, alice)
	if err != nil {
		t.Fatal(err)
	}
	f.b.Store = copyMissStore{Store: f.st, read: func(string, string) (store.Revocation, error) { return mark, nil }}
	if _, err := f.b.Lift(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.GetRevocation(ctx, store.RevocationPrincipal, alice); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the directory's mark was not deleted: %v", err)
	}
}

// deleteRevocationFails is a store whose lifts fail with err.
type deleteRevocationFails struct {
	store.Store
	err error
}

func (s deleteRevocationFails) DeleteRevocation(context.Context, string, string, store.Lift) error {
	return s.err
}

// A lift whose mark was revoked again while it ran lifts nothing, and says
// so in the operator's words, never the store's "context changed" (dial fix
// round 4 review, I1); any other failure says the lift may not have been
// recorded. Neither is recorded, and the listener keeps the mark.
func TestALiftThatFindsTheMarkMadeAgainSaysNothingWasLifted(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	conns := &fakeConns{}
	f.b.Conns = conns
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	st := f.b.Store
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("%w: the principal or certificate was revoked again while the undo ran", store.ErrConflict),
			"broker: nothing was undone: principal " + alice + " was revoked again while this undo ran, and that " +
				"revocation stands; undo again only if it should go too"},
		{fmt.Errorf("%w: no quorum", store.ErrUnavailable),
			"broker: the undo may not have been recorded: the store did not confirm the delete (store: unavailable: " +
				"no quorum), so the mark may or may not be gone and this port49d keeps denying what it names; after " +
				"the heal check `port49 revoke --list` and undo again if it stands"},
	} {
		f.b.Store = deleteRevocationFails{st, c.err}
		if _, err := f.b.Lift(ctx, RevokeRequest{Principal: alice}); err == nil || err.Error() != c.want {
			t.Fatalf("Undo = %v\nwant %s", err, c.want)
		}
	}
	if on, told := conns.marked[[2]string{store.RevocationPrincipal, alice}]; !told || !on {
		t.Fatalf("the listener lost the mark: %v", conns.marked)
	}
	if recs := eventsOf(f.records(t), "revoke"); len(recs) != 1 {
		t.Fatalf("a failed undo was recorded: %v", recs)
	}
}

// A broker that keeps no broker.revocations_file (a standalone port49-broker, whose marks live in
// the directory store) has nothing to save: its answer and its record carry no saved at all. A
// saved:false there made `port49 revoke` exit 3 on a revocation that had worked.
func TestARevocationWithNoFileToWriteReportsNoSaved(t *testing.T) {
	f := newFixture(t, 8)
	f.b.Persist = nil
	rep, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: alice})
	if err != nil || rep.Partial() || rep.Attempted {
		t.Fatalf("%+v %v", rep, err)
	}
	if got := rep.response(); !got.Standing || got.Saved != nil {
		t.Fatalf("the wire form of a revocation with no file: standing %v, saved %v", got.Standing, got.Saved)
	}
	body := eventsOf(f.records(t), "revoke")[0]["revocation"].(map[string]any)
	if _, ok := body["saved"]; ok {
		t.Fatalf("the record carries saved: %v", body)
	}
	lifted, err := f.b.Lift(context.Background(), RevokeRequest{Principal: alice})
	if err != nil || lifted.Attempted || lifted.response().Saved != nil {
		t.Fatalf("an undo with no file: %+v %v", lifted, err)
	}
}

// With a file to write, saved is reported either way.
func TestARevocationWithAFileReportsSaved(t *testing.T) {
	f := newFixture(t, 8)
	f.b.Persist = func(context.Context) error { return nil }
	rep, err := f.b.Revoke(context.Background(), RevokeRequest{Principal: alice})
	if err != nil || !rep.Attempted || rep.response().Saved == nil || !*rep.response().Saved {
		t.Fatalf("%+v %v", rep, err)
	}
	if body := eventsOf(f.records(t), "revoke")[0]["revocation"].(map[string]any); body["saved"] != true {
		t.Fatalf("record: %v", body)
	}
	f.b.Persist = func(context.Context) error { return errors.New("no space left on device") }
	rep, _ = f.b.Revoke(context.Background(), RevokeRequest{Principal: alice})
	if s := rep.response().Saved; s == nil || *s {
		t.Fatalf("a failed write must say saved:false: %v", s)
	}
}

// A mark of a kind port49 does not know is listed as such, with the kind and key as stored, never as a principal.
func TestAMarkOfAnUnknownKindIsListedAsUnknown(t *testing.T) {
	r := store.Revocation{Kind: "cert", Key: "CN=Corp CA|0a", At: time.Unix(1_000_000, 0).UTC(), Origin: "o"}
	if got := markWhat(r); got != `unknown kind "cert": CN=Corp CA|0a` {
		t.Fatalf("markWhat: %q", got)
	}
	text := RevocationsText([]store.Revocation{r}, nil)
	if !strings.Contains(text, `unknown kind "cert": CN=Corp CA|0a since `) || !strings.Contains(text, "otherwise end the access again with port49 revoke") {
		t.Fatalf("the list says %q", text)
	}
	if mark := listedMark(r); mark.Kind != "unknown" || mark.Principal != "" {
		t.Fatalf("the API says %+v", mark)
	}
}

// oddStore holds revocations of a kind this port49 does not know, as an older port49 left them: no write of this one makes one.
type oddStore struct {
	store.Store
	odd map[[2]string]store.Revocation
}

func (o *oddStore) GetRevocation(ctx context.Context, kind, key string) (store.Revocation, error) {
	if r, ok := o.odd[[2]string{kind, key}]; ok {
		return r, nil
	}
	return o.Store.GetRevocation(ctx, kind, key)
}

func (o *oddStore) DeleteRevocation(ctx context.Context, kind, key string, by store.Lift) error {
	if _, ok := o.odd[[2]string{kind, key}]; ok {
		delete(o.odd, [2]string{kind, key})
		return nil
	}
	return o.Store.DeleteRevocation(ctx, kind, key, by)
}

// `port49 revoke --undo` removes an entry that --list shows as unknown kind, by what the list prints for it: the entry is gone from the
// store and the marks, the count of unknown entries falls to 0 (which ends the alert), and the record is the undo's, naming no guess.
func TestAnUnknownKindEntryIsRemovedByWhatTheListPrints(t *testing.T) {
	f := newFixture(t, 8)
	odd := store.Revocation{Kind: "cert", Key: "CN=Old CA|0b", At: f.now, Origin: "o"}
	f.b.Store = &oddStore{Store: f.st, odd: map[[2]string]store.Revocation{{odd.Kind, odd.Key}: odd}}
	f.b.Marks = store.NewMarks()
	unknown := -1
	f.b.Marks.CountUnknown(func(n int) { unknown = n })
	f.b.Marks.Set(odd, true)
	if unknown != 1 {
		t.Fatalf("counted %d", unknown)
	}
	listed := listedMark(odd)
	if listed.Kind != "unknown" || listed.UnknownKind != "cert" || listed.UnknownKey != "CN=Old CA|0b" {
		t.Fatalf("the list gives %+v", listed)
	}
	if _, err := f.b.Lift(context.Background(), RevokeRequest{UnknownKind: "principal", UnknownKey: "user:a@example.com", Origin: "api x"}); !errors.Is(err, ErrBadRevocation) {
		t.Fatalf("a known kind is taken for an unknown one: %v", err)
	}
	rep, err := f.b.Lift(context.Background(), RevokeRequest{UnknownKind: listed.UnknownKind, UnknownKey: listed.UnknownKey, Origin: "api x"})
	if err != nil {
		t.Fatal(err)
	}
	if unknown != 0 || f.b.Marks.Len() != 0 {
		t.Fatalf("after the undo: counted %d, %d marks", unknown, f.b.Marks.Len())
	}
	if !strings.Contains(rep.LiftedText(), `unknown kind "cert": CN=Old CA|0b`) {
		t.Fatalf("the answer says %q", rep.LiftedText())
	}
	body := eventsOf(f.records(t), "revoke")[0]["revocation"].(map[string]any)
	if body["by"] != "unknown" || body["kind"] != "cert" || body["key"] != "CN=Old CA|0b" {
		t.Fatalf("the record: %v", body)
	}
	if _, err := f.b.Lift(context.Background(), RevokeRequest{UnknownKind: "cert", UnknownKey: "CN=Old CA|0b", Origin: "api x"}); !errors.Is(err, ErrNotRevoked) {
		t.Fatalf("a second undo: %v", err)
	}
}

// A kind or key with a line break or an escape character never reaches the list as more than one line, nor a command: the list says the
// name can't be typed. A single quote in a key survives one trip through a shell.
func TestAnUnknownEntryWithAnUntypableNameIsOneLineAndNoCommand(t *testing.T) {
	odd := store.Revocation{Kind: "cert", Key: "CN=A\nport49-broker: forged line\x1b[31m|0b", At: time.Unix(1_000_000, 0).UTC(), Origin: "o"}
	got := RevocationsText([]store.Revocation{odd}, nil)
	if strings.Count(got, "\n") != 0 || strings.ContainsAny(got, "\x1b\r") || strings.Contains(got, "--unknown-key") ||
		!strings.Contains(got, "by hand") {
		t.Fatalf("%q", got)
	}
	if UnknownNameTypable(odd.Kind, odd.Key) || UnknownNameTypable("cert\n", "k") || UnknownNameTypable("", "k") {
		t.Fatal("an untypable name was taken for a typable one")
	}
	if _, _, _, err := (RevokeRequest{UnknownKind: odd.Kind, UnknownKey: odd.Key}).normal(); !errors.Is(err, ErrBadRevocation) {
		t.Fatalf("the undo took it: %v", err)
	}
	quoted := store.Revocation{Kind: "cert", Key: "CN=O'Brien CA|0b"}
	cmd := UnknownRemoval(quoted, "")
	i := strings.Index(cmd, "--unknown-kind")
	out, err := exec.Command("sh", "-c", "printf '%s\\n' "+cmd[i:]).Output()
	if err != nil || string(out) != "--unknown-kind\ncert\n--unknown-key\nCN=O'Brien CA|0b\n" {
		t.Fatalf("%q %v", out, err)
	}
}

// A mark written from another region never reached this region's sessions. The
// undo applies it here first, so a session it names stays denied once the mark
// is gone (and the answer says how to end old sessions elsewhere).
func TestLiftingAMarkAppliesItHereFirst(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	f.liveContext(t, "leaf1", "alice", alice, certKey(f.alice))
	if err := f.st.PutRevocation(ctx, store.Revocation{Kind: store.RevocationPrincipal, Key: alice, At: f.now}); err != nil {
		t.Fatal(err)
	}
	if c, _ := f.st.GetContext(ctx, store.ContextKey{NAS: "leaf1", Username: "alice"}); !c.RevokedAt.IsZero() {
		t.Fatal("the mark reached the session before the undo: the test proves nothing")
	}
	f.advance(time.Minute)
	if _, err := f.b.Lift(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	if c, _ := f.st.GetContext(ctx, store.ContextKey{NAS: "leaf1", Username: "alice"}); c.RevokedAt.IsZero() {
		t.Fatal("a session the revocation never reached works again after the undo")
	}
}

// A fault while applying the mark is logged and the undo goes on.
func TestLiftingAMarkGoesOnWhenApplyingItFails(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	if err := f.st.PutRevocation(ctx, store.Revocation{Kind: store.RevocationPrincipal, Key: alice, At: f.now}); err != nil {
		t.Fatal(err)
	}
	f.b.Sessions = nil
	if _, err := f.b.Lift(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.GetRevocation(ctx, store.RevocationPrincipal, alice); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the mark is still in the store: %v", err)
	}
}

// With several regions the undo's answer says how to end old sessions elsewhere.
func TestTheUndoAnswerForSeveralRegionsSaysHowToEndOldSessions(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	f.b.Regions = true
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	rep, err := f.b.Lift(ctx, RevokeRequest{Principal: alice})
	if err != nil {
		t.Fatal(err)
	}
	if txt := rep.LiftedText(); !strings.Contains(txt, "port49 revoke --device NAME --username NAME") {
		t.Fatalf("%s", txt)
	}
	f.b.Regions = false
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	rep, err = f.b.Lift(ctx, RevokeRequest{Principal: alice})
	if err != nil {
		t.Fatal(err)
	}
	if txt := rep.LiftedText(); strings.Contains(txt, "NAME") {
		t.Fatalf("one region, and the answer talks of others: %s", txt)
	}
}

// slowReach blocks the store calls that applying a mark to the sessions makes,
// until their context ends.
type slowReach struct{ store.Store }

func (s slowReach) TokensByPrincipal(ctx context.Context, p string) ([]store.TokenKey, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// Applying the mark to this region's sessions has a limit of its own: the undo
// still deletes the mark, and the answer says that the first part did not finish.
func TestAnUndoWhoseFirstPartIsTooSlowStillDeletesTheMark(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	if err := f.st.PutRevocation(ctx, store.Revocation{Kind: store.RevocationPrincipal, Key: alice, At: f.now}); err != nil {
		t.Fatal(err)
	}
	was := liftReachTimeout
	liftReachTimeout = 150 * time.Millisecond
	t.Cleanup(func() { liftReachTimeout = was })
	f.b.Store = slowReach{f.st}
	start := time.Now()
	rep, err := f.b.Lift(ctx, RevokeRequest{Principal: alice})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	if _, err := f.st.GetRevocation(ctx, store.RevocationPrincipal, alice); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the mark is still in the store: %v", err)
	}
	txt := rep.LiftedText()
	if !strings.Contains(txt, "could not all be ended") || !strings.Contains(txt, "port49 revoke --device NAME --username NAME") {
		t.Fatalf("%s", txt)
	}
}

func TestAnUndoThatReachedItsSessionsSaysNothingOfAFailure(t *testing.T) {
	f := newFixture(t, 8)
	ctx := context.Background()
	if _, err := f.b.Revoke(ctx, RevokeRequest{Principal: alice}); err != nil {
		t.Fatal(err)
	}
	rep, err := f.b.Lift(ctx, RevokeRequest{Principal: alice})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rep.LiftedText(), "could not all be ended") {
		t.Fatal(rep.LiftedText())
	}
}
