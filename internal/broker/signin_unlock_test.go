package broker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	"github.com/blanketfish/port49/internal/store/memory"
)

// twoBrokers is f's broker and a second one on the same store and enrollments,
// with a memory of its own, as two port49-broker processes are. The
// enrollments are sealed; raw is what a writer of the backend reaches.
func twoBrokers(t *testing.T) (f *fixture, other *Broker, raw store.Enrollments, secret []byte) {
	t.Helper()
	f, _ = newSignInFixture(t)
	f.b.PasswordSignIn.FailuresPerSource = 0
	rawEnr := memory.NewEnrollments(f.b.Now)
	k := crypt.NewKey("v1", [32]byte([]byte("broker-test-context-key-32-bytes")))
	f.b.Enrollments = crypt.WrapEnrollments(rawEnr, crypt.Keys{Current: k}, nil)
	if err := f.b.Enrollments.CreateEnrollmentMark(context.Background(), store.EnrollmentMark{CreatedAt: f.now}); err != nil {
		t.Fatal(err)
	}
	if err := f.b.CheckEnrollmentStore(context.Background()); err != nil {
		t.Fatal(err)
	}
	secret = f.enrolled(t, alicePrincipal, "uuid:alice")
	other = second(f)
	other.Issuer, other.NoX509, other.PasswordSignIn = f.b.Issuer, f.b.NoX509, f.b.PasswordSignIn
	other.Enrollments, other.SignInDirectory = f.b.Enrollments, f.b.SignInDirectory
	if err := other.CheckEnrollmentStore(context.Background()); err != nil {
		t.Fatal(err)
	}
	return f, other, rawEnr, secret
}

// signInAt posts a sign-in with a code to broker b.
func signInAt(t *testing.T, f *fixture, b *Broker, code string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(api.SignInRequest{Name: "alice", Password: "right", Code: code, CSR: csrOf(t, newECKey(t))})
	r := httptest.NewRequest("POST", "/v1/sign-in", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	b.Handler().ServeHTTP(w, r)
	return w
}

// held wrong codes at b until it answers 429.
func wrongUntilHeld(t *testing.T, f *fixture, b *Broker, secret []byte) {
	t.Helper()
	for range f.b.PasswordSignIn.FailuresPerPrincipal + 2 {
		if signInAt(t, f, b, wrongCode(t, secret, f.b.Now())).Code == 429 {
			return
		}
	}
	t.Fatal("no wait began")
}

// `port49 directory unlock` on one broker restarts the count in the memory of
// every other: a person held at B signs in at once after it.
func TestAnUnlockOnOneBrokerReachesTheOthers(t *testing.T) {
	f, other, _, secret := twoBrokers(t)
	wrongUntilHeld(t, f, other, secret)
	if w := signInAt(t, f, other, codeAt(t, secret, f.b.Now())); w.Code != 429 {
		t.Fatalf("inside the wait: %d", w.Code)
	}
	if _, err := f.b.UnlockSignIn(context.Background(), alicePrincipal, "test"); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	if w := signInAt(t, f, other, codeAt(t, secret, f.b.Now())); w.Code != 200 {
		t.Fatalf("after the unlock: %d %s", w.Code, w.Body.String())
	}
}

// An unlock a writer made up, or an old one put back, restarts no count.
func TestAMadeUpOrOldUnlockRestartsNoCount(t *testing.T) {
	f, other, raw, secret := twoBrokers(t)
	ctx := context.Background()
	// A real unlock, saved.
	if _, err := f.b.UnlockSignIn(ctx, alicePrincipal, "test"); err != nil {
		t.Fatal(err)
	}
	old, err := sealedOf(ctx, raw, alicePrincipal)
	if err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	// The other broker sees it, then the person is held there.
	signInAt(t, f, other, wrongCode(t, secret, f.b.Now()))
	if _, err := f.b.UnlockSignIn(ctx, alicePrincipal, "test"); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	signInAt(t, f, other, wrongCode(t, secret, f.b.Now()))
	wrongUntilHeld(t, f, other, secret)
	// Made up: a time in the clear, newer than any.
	if err := raw.PutUnlock(ctx, alicePrincipal, f.b.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if w := signInAt(t, f, other, codeAt(t, secret, f.b.Now())); w.Code != 429 {
		t.Fatalf("a made-up unlock restarted the count: %d", w.Code)
	}
	// An old real one put back over the made-up one.
	if err := putSealed(ctx, raw, alicePrincipal, old); err != nil {
		t.Fatal(err)
	}
	if w := signInAt(t, f, other, codeAt(t, secret, f.b.Now())); w.Code != 429 {
		t.Fatalf("an old unlock put back restarted the count: %d", w.Code)
	}
}

// A mistake at one broker does not count against the person at another half a
// day later: this memory forgets a count an hour after the last try.
func TestAnOldMistakeAtOneBrokerIsForgotten(t *testing.T) {
	f, other, _, secret := twoBrokers(t)
	for range 4 {
		signInAt(t, f, f.b, wrongCode(t, secret, f.b.Now()))
	}
	if w := signInAt(t, f, other, codeAt(t, secret, f.b.Now())); w.Code != 200 {
		t.Fatalf("the good sign-in at the other broker: %d", w.Code)
	}
	f.advance(2 * time.Hour)
	for i := range 2 {
		if w := signInAt(t, f, f.b, wrongCode(t, secret, f.b.Now())); w.Code == 429 {
			t.Fatalf("try %d, hours after the old ones, was held", i+1)
		}
	}
}

// A good sign-in ends the count and keeps the newest unlock seen: saved ones put back after it, oldest first, give no more tries. An
// unlock moved to another person is none.
func TestAnOldUnlockPutBackAfterAGoodSignInRestartsNoCount(t *testing.T) {
	f, other, raw, secret := twoBrokers(t)
	ctx := context.Background()
	if _, err := f.b.UnlockSignIn(ctx, alicePrincipal, "test"); err != nil {
		t.Fatal(err)
	}
	old, err := sealedOf(ctx, raw, alicePrincipal)
	if err != nil {
		t.Fatal(err)
	}
	f.advance(time.Minute)
	if _, err := f.b.UnlockSignIn(ctx, alicePrincipal, "test"); err != nil {
		t.Fatal(err)
	}
	newest, err := sealedOf(ctx, raw, alicePrincipal)
	if err != nil {
		t.Fatal(err)
	}
	f.advance(time.Minute)
	if w := signInAt(t, f, other, codeAt(t, secret, f.b.Now())); w.Code != 200 {
		t.Fatalf("the good sign-in: %d", w.Code)
	}
	f.advance(time.Minute)
	if err := putSealed(ctx, raw, alicePrincipal, old); err != nil {
		t.Fatal(err)
	}
	wrongUntilHeld(t, f, other, secret)
	if err := putSealed(ctx, raw, alicePrincipal, newest); err != nil {
		t.Fatal(err)
	}
	if w := signInAt(t, f, other, codeAt(t, secret, f.b.Now())); w.Code != 429 {
		t.Fatalf("a saved unlock put back after a good sign-in restarted the count: %d", w.Code)
	}

	const bob = "user:bob@example.com"
	if err := raw.PutUnlock(ctx, bob, f.b.Now()); err != nil {
		t.Fatal(err)
	}
	if err := putSealed(ctx, raw, bob, old); err != nil {
		t.Fatal(err)
	}
	if at, err := f.b.Enrollments.GetUnlock(ctx, bob); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("alice's unlock opened for bob: %v %v", at, err)
	}
}

// sealedOf is the sealed part of principal's unlock, as the store holds it.
func sealedOf(ctx context.Context, raw store.Enrollments, principal string) ([]byte, error) {
	rec, err := raw.ReadUnlock(ctx, principal)
	return rec.Sealed, err
}

// putSealed replaces the sealed part of principal's unlock, as a writer of
// the store can, leaving its clear time.
func putSealed(ctx context.Context, raw store.Enrollments, principal string, sealed []byte) error {
	rec, err := raw.ReadUnlock(ctx, principal)
	if err != nil {
		return err
	}
	return raw.SwapUnlock(ctx, principal, rec.At, sealed, rec.Rev)
}
