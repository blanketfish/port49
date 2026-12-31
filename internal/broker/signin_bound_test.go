package broker

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/session"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
)

// sealedSignIn puts f's broker on the sealing layer over the memory store, or
// over etcd, and returns the raw store a writer of the backend reaches.
func sealedSignIn(t *testing.T, f *fixture, etcd bool) store.Store {
	t.Helper()
	if etcd {
		es, _, _, _ := onEtcd(t, f)
		return es
	}
	k := crypt.NewKey("v1", [32]byte([]byte("broker-test-context-key-32-bytes")))
	sealed := crypt.Wrap(f.st, crypt.Keys{Current: k}, nil)
	f.b.Store = sealed
	f.b.Sessions = session.New(sealed, f.b.Now, time.Hour)
	return f.st
}

func eachBackend(t *testing.T, run func(t *testing.T, etcd bool)) {
	for _, etcd := range []bool{false, true} {
		name := "memory"
		if etcd {
			name = "etcd"
		}
		t.Run(name, func(t *testing.T) { run(t, etcd) })
	}
}

// A handle a store writer made up, moved from another person's record, or
// put back after it was used, confirms nothing: no certificate is issued,
// even with the right code.
func TestAnEnrollmentHandleThatIsNotRealConfirmsNothing(t *testing.T) {
	eachBackend(t, func(t *testing.T, etcd bool) {
		f, _ := newSignInFixture(t)
		f.b.PasswordSignIn.OpenUntil = f.now.Add(time.Hour)
		raw := sealedSignIn(t, f, etcd)
		ctx := context.Background()
		e, secret := enrollAlice(t, f)
		end := f.now.Add(10 * time.Minute)
		confirm := func(handle string) int {
			return f.confirm(t, api.ConfirmRequest{Handle: handle, Code: codeAt(t, secret, f.b.Now()), CSR: csrOf(t, newECKey(t))}).Code
		}
		// Made up.
		if ok, err := raw.PutOnce(ctx, handleKey("made-up"), handleValue(alicePrincipal, end), time.Hour); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if code := confirm("made-up"); code == 200 {
			t.Fatal("a made-up handle confirmed")
		}
		// Empty.
		if ok, err := raw.PutOnce(ctx, handleKey("empty"), nil, time.Hour); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if code := confirm("empty"); code == 200 {
			t.Fatal("an empty handle confirmed")
		}
		// Moved: the real record, copied to another key.
		real, err := raw.TakeOnce(ctx, handleKey(e.Handle))
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := raw.PutOnce(ctx, handleKey("moved"), real, time.Hour); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if code := confirm("moved"); code == 200 {
			t.Fatal("a moved handle confirmed")
		}
		// The real one, as it is: confirms once (the control).
		if ok, err := raw.PutOnce(ctx, handleKey(e.Handle), real, time.Hour); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if code := confirm(e.Handle); code != 200 {
			t.Fatalf("the real handle: %d", code)
		}
		// Put back after use.
		f.advance(30 * time.Second)
		if ok, err := raw.PutOnce(ctx, handleKey(e.Handle), real, time.Hour); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if code := confirm(e.Handle); code == 200 {
			t.Fatal("a handle written back after use confirmed")
		}
	})
}

// A writer who deletes the store's try counts after every code still meets
// the wait: this broker counts the person's tries in its own memory.
func TestDeletingTheStoresTryCountsDoesNotRemoveTheWait(t *testing.T) {
	eachBackend(t, func(t *testing.T, etcd bool) {
		f, _ := newSignInFixture(t)
		f.b.PasswordSignIn.OpenUntil = f.now.Add(time.Hour)
		f.b.PasswordSignIn.FailuresPerSource = 0
		raw := sealedSignIn(t, f, etcd)
		ctx := context.Background()
		e, secret := enrollAlice(t, f)
		free := f.b.PasswordSignIn.FailuresPerPrincipal
		held := 0
		for i := 0; i < free+5; i++ {
			w := f.confirm(t, api.ConfirmRequest{Handle: e.Handle, Code: wrongCode(t, secret, f.now), CSR: csrOf(t, newECKey(t))})
			if w.Code == 429 {
				held++
			}
			if _, err := raw.ClearSignInTries(ctx, "principal:"+alicePrincipal); err != nil {
				t.Fatal(err)
			}
		}
		if held == 0 {
			t.Fatalf("%d wrong codes with the store's count deleted after each were all judged", free+5)
		}
		// The sign-in with a code is held the same way.
		w := f.signIn(t, api.SignInRequest{Name: "alice", Password: "right", Code: wrongCode(t, secret, f.now), CSR: csrOf(t, newECKey(t))})
		if w.Code != 429 && !strings.Contains(w.Body.String(), "sign_in_throttled") {
			t.Fatalf("the sign-in inside the wait: %d", w.Code)
		}
	})
}
