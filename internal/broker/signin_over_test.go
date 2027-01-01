package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/store"
)

// noteCounter counts the sign-in attempts written to the store.
type noteCounter struct {
	store.Store
	notes atomic.Int64
}

func (c *noteCounter) NoteSignInAttempt(ctx context.Context, key string, window time.Duration) (int, time.Time, error) {
	c.notes.Add(1)
	return c.Store.NoteSignInAttempt(ctx, key, window)
}

// signInFrom posts one sign-in that is wrong, as if it came from remote.
func signInFrom(t *testing.T, f *fixture, remote string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(api.SignInRequest{Name: "nobody", Password: "x", Code: "123456", CSR: csrOf(t, newECKey(t))})
	r := httptest.NewRequest("POST", "/v1/sign-in", strings.NewReader(string(body)))
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	f.b.Handler().ServeHTTP(w, r)
	return w
}

func overLimitFixture(t *testing.T, limit int) (*fixture, *noteCounter) {
	t.Helper()
	f, _ := newSignInFixture(t)
	f.b.PasswordSignIn.FailuresPerSource = limit
	c := &noteCounter{Store: f.b.Store}
	f.b.Store = c
	return f, c
}

// An address past its limit is refused from memory until its window ends: the
// store is asked once, for the attempt that went over.
func TestAnAddressOverItsLimitIsRefusedWithoutWritingToTheStore(t *testing.T) {
	f, c := overLimitFixture(t, 3)
	const src = "198.51.100.7:1"
	for range 3 {
		if w := signInFrom(t, f, src); w.Code != 401 {
			t.Fatalf("%d", w.Code)
		}
	}
	for i := range 50 {
		w := signInFrom(t, f, src)
		if w.Code != 429 || w.Header().Get("Retry-After") == "" {
			t.Fatalf("request %d: %d %q", i, w.Code, w.Header().Get("Retry-After"))
		}
	}
	if n := c.notes.Load(); n != 4 {
		t.Fatalf("%d writes to the store, want 4 (3 inside the limit, 1 over)", n)
	}
	if w := signInFrom(t, f, "198.51.100.8:1"); w.Code != 401 {
		t.Fatalf("another address: %d", w.Code)
	}
}

// The refusal ends with the window, as the store's count does.
func TestAnAddressOverItsLimitIsLetInWhenTheWindowEnds(t *testing.T) {
	f, _ := overLimitFixture(t, 3)
	const src = "198.51.100.7:1"
	for range 5 {
		signInFrom(t, f, src)
	}
	f.advance(f.b.PasswordSignIn.Window - time.Second)
	if w := signInFrom(t, f, src); w.Code != 429 {
		t.Fatalf("before the window ends: %d", w.Code)
	}
	f.advance(2 * time.Second)
	if w := signInFrom(t, f, src); w.Code != 401 {
		t.Fatalf("after the window ends: %d", w.Code)
	}
}

// A restart empties the memory; the store's count still refuses.
func TestTheLimitCountsAcrossARestart(t *testing.T) {
	f, c := overLimitFixture(t, 3)
	const src = "198.51.100.7:1"
	for range 5 {
		signInFrom(t, f, src)
	}
	f.b.over = overLimit{}
	before := c.notes.Load()
	if w := signInFrom(t, f, src); w.Code != 429 {
		t.Fatalf("after a restart: %d", w.Code)
	}
	if c.notes.Load() != before+1 {
		t.Fatal("a restarted broker did not ask the store")
	}
}

// A count that is given back ends the refusal from memory: nobody is refused
// longer than the store's count says.
func TestAGivenBackCountEndsTheRefusalFromMemory(t *testing.T) {
	f, c := overLimitFixture(t, 3)
	const src = "198.51.100.7:1"
	for range 4 {
		signInFrom(t, f, src)
	}
	if w := signInFrom(t, f, src); w.Code != 429 {
		t.Fatalf("%d", w.Code)
	}
	s := &signInAttempt{b: f.b, now: f.now, counted: []string{"source:198.51.100.7/32"}}
	s.giveBack()
	before := c.notes.Load()
	signInFrom(t, f, src)
	if c.notes.Load() != before+1 {
		t.Fatal("the broker went on refusing from memory after the count was given back")
	}
}

// A limit that was raised applies at once.
func TestARaisedLimitEndsTheRefusalFromMemory(t *testing.T) {
	f, _ := overLimitFixture(t, 3)
	const src = "198.51.100.7:1"
	for range 5 {
		signInFrom(t, f, src)
	}
	f.b.PasswordSignIn.FailuresPerSource = 100
	if w := signInFrom(t, f, src); w.Code != 401 {
		t.Fatalf("with the limit raised: %d", w.Code)
	}
}

func TestTheOverLimitMemoryIsBounded(t *testing.T) {
	var o overLimit
	now := time.Now()
	for i := range localMax + 500 {
		o.remember(fmt.Sprint(i), now.Add(time.Hour), 3, now)
	}
	if len(o.m) > localMax {
		t.Fatalf("%d entries", len(o.m))
	}
}

// gateStore holds every NoteSignInAttempt until release is closed, and
// records how many run at once.
type gateStore struct {
	store.Store
	release chan struct{}
	in, max atomic.Int64
	entered chan struct{}
}

func (g *gateStore) NoteSignInAttempt(ctx context.Context, key string, window time.Duration) (int, time.Time, error) {
	n := g.in.Add(1)
	defer g.in.Add(-1)
	for {
		m := g.max.Load()
		if n <= m || g.max.CompareAndSwap(m, n) {
			break
		}
	}
	select {
	case g.entered <- struct{}{}:
	default:
	}
	select {
	case <-g.release:
	case <-ctx.Done():
	}
	return g.Store.NoteSignInAttempt(ctx, key, window)
}

// The check from memory comes before the body is read: a body that is not JSON
// is answered 429 when its address is over, and 400 from any other.
func TestAnAddressOverItsLimitIsRefusedBeforeItsBodyIsRead(t *testing.T) {
	f, _ := overLimitFixture(t, 3)
	const src = "198.51.100.7:1"
	for range 5 {
		signInFrom(t, f, src)
	}
	post := func(remote, path string) int {
		r := httptest.NewRequest("POST", path, strings.NewReader("not json"))
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		f.b.Handler().ServeHTTP(w, r)
		return w.Code
	}
	for _, path := range []string{"/v1/sign-in", "/v1/sign-in/confirm"} {
		if c := post(src, path); c != 429 {
			t.Fatalf("%s from the address over its limit: %d", path, c)
		}
		if c := post("198.51.100.8:1", path); c != 400 {
			t.Fatalf("%s from another address: %d", path, c)
		}
	}
}

// At most 8 sign-ins count themselves in the store at once; the rest wait, and
// all of them finish when the store answers.
func TestAtMostEightSignInsCountAtOnce(t *testing.T) {
	f, _ := overLimitFixture(t, 1000)
	g := &gateStore{Store: f.b.Store, release: make(chan struct{}), entered: make(chan struct{}, 100)}
	f.b.Store = g
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			signInFrom(t, f, fmt.Sprintf("198.51.100.%d:1", i+1))
		}()
	}
	time.Sleep(300 * time.Millisecond)
	if n := g.in.Load(); n != 8 {
		t.Fatalf("%d counting at once while the store holds them, want 8", n)
	}
	close(g.release)
	wg.Wait()
	if m := g.max.Load(); m > 8 {
		t.Fatalf("up to %d at once", m)
	}
}

// A sign-in that waits for a slot ends when its request ends, and an honest
// sign-in gets through once the slots are free.
func TestAWaitingSignInEndsWithItsRequestAndAnHonestOneGetsThrough(t *testing.T) {
	f, _ := overLimitFixture(t, 1000)
	g := &gateStore{Store: f.b.Store, release: make(chan struct{}), entered: make(chan struct{}, 100)}
	f.b.Store = g
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); signInFrom(t, f, fmt.Sprintf("198.51.100.%d:1", i+1)) }()
	}
	for g.in.Load() < 8 {
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		body, _ := json.Marshal(api.SignInRequest{Name: "nobody", Password: "x", Code: "123456", CSR: csrOf(t, newECKey(t))})
		r := httptest.NewRequest("POST", "/v1/sign-in", strings.NewReader(string(body))).WithContext(ctx)
		r.RemoteAddr = "203.0.113.9:1"
		w := httptest.NewRecorder()
		f.b.Handler().ServeHTTP(w, r)
		done <- w.Code
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a waiting sign-in went on after its request ended")
	}
	honest := make(chan int, 1)
	go func() { honest <- signInFrom(t, f, "203.0.113.10:1").Code }()
	close(g.release)
	wg.Wait()
	select {
	case c := <-honest:
		if c != 401 {
			t.Fatalf("the honest sign-in: %d", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the honest sign-in did not finish")
	}
}

// Another broker may take counts back: a broker that remembers an address as
// over its limit asks the store again every few seconds, so it never refuses
// the address longer than the store's count does.
func TestAnOverLimitAddressIsAskedAboutAgainAfterAFewSeconds(t *testing.T) {
	f, c := overLimitFixture(t, 3)
	const src = "198.51.100.7:1"
	for range 5 {
		signInFrom(t, f, src)
	}
	for range 3 { // broker A gives back the places its sign-ins took
		if err := f.b.Store.UndoSignInAttempt(context.Background(), "source:198.51.100.7/32"); err != nil {
			t.Fatal(err)
		}
	}
	before := c.notes.Load()
	if w := signInFrom(t, f, src); w.Code != 429 || c.notes.Load() != before {
		t.Fatalf("at once: %d, %d writes", w.Code, c.notes.Load()-before)
	}
	f.advance(overAsksEvery + time.Second)
	if w := signInFrom(t, f, src); w.Code != 401 {
		t.Fatalf("after %v: %d", overAsksEvery, w.Code)
	}
}

// A count is given back when the broker had a fault, also when the client has
// gone and the eight places are taken: giving back waits on its own time only.
func TestAGivenBackCountDoesNotWaitOnTheClient(t *testing.T) {
	f, _ := overLimitFixture(t, 1000)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the client has gone
	s := &signInAttempt{b: f.b, now: f.now, req: ctx, counted: []string{"source:198.51.100.7/32"}}
	if _, _, err := f.b.Store.NoteSignInAttempt(context.Background(), "source:198.51.100.7/32", time.Hour); err != nil {
		t.Fatal(err)
	}
	s.giveBack()
	n, err := f.b.Store.ClearSignInAttempts(context.Background(), "source:198.51.100.7/32")
	if err != nil || n != 0 {
		t.Fatalf("%d counted after the give back (%v)", n, err)
	}
}

// Refusals at the source limit are one record for each address and minute,
// with how many were left out; the metric, which the alert reads, counts every
// one, and the first refusal of an address is always recorded at once.
func TestRefusalsAtTheSourceLimitAreOneRecordAMinute(t *testing.T) {
	f, _ := overLimitFixture(t, 3)
	const a, b = "198.51.100.7:1", "198.51.100.8:1"
	throttled := func() []map[string]any {
		var out []map[string]any
		for _, r := range eventsOf(f.records(t), "issue") {
			if r["reason"] == "sign_in_throttled" {
				out = append(out, r)
			}
		}
		return out
	}
	for range 3 {
		signInFrom(t, f, a)
	}
	signInFrom(t, f, a) // the first refusal
	if n := len(throttled()); n != 1 {
		t.Fatalf("%d records for the first refusal, want 1 at once", n)
	}
	for range 99 {
		signInFrom(t, f, a)
	}
	if n := len(throttled()); n != 1 {
		t.Fatalf("%d records for 100 refusals in a minute, want 1", n)
	}
	if got := f.outcome("throttled"); got != 100 {
		t.Fatalf("the metric counts %v refusals, want 100", got)
	}
	for range 4 { // another address has its own first record
		signInFrom(t, f, b)
	}
	if n := len(throttled()); n != 2 {
		t.Fatalf("%d records with a second address, want 2", n)
	}
	f.advance(time.Minute + time.Second)
	signInFrom(t, f, a)
	recs := throttled()
	if len(recs) != 3 {
		t.Fatalf("%d records after the minute, want 3", len(recs))
	}
	si := signInOf(recs[2])
	if si["repeated"] != float64(99) || si["failed"] != "source_limit" {
		t.Fatalf("the record after the minute: %v", si)
	}
	if first := signInOf(recs[0]); first["repeated"] != nil {
		t.Fatalf("the first record says repeated: %v", first)
	}
}

// A refusal inside a person's wait is recorded every time, as it was.
func TestRefusalsAtThePrincipalLimitAreEachRecorded(t *testing.T) {
	f, _ := newSignInFixture(t)
	f.b.PasswordSignIn.FailuresPerSource = 0
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	bad := wrongCode(t, secret, f.now)
	for range 9 {
		f.signIn(t, api.SignInRequest{Name: "alice", Password: "right", Code: bad, CSR: csrOf(t, newECKey(t))})
	}
	n := 0
	for _, r := range eventsOf(f.records(t), "issue") {
		if r["reason"] == "sign_in_throttled" {
			n++
		}
	}
	if n < 3 || float64(n) != f.outcome("throttled") {
		t.Fatalf("%d records, %v throttled", n, f.outcome("throttled"))
	}
}
