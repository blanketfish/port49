package crypt

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

// racing is an enrollment store that runs a function after each read of an
// unlock, where another operator's unlock can land.
type racing struct {
	store.Enrollments
	afterRead func()
	readErr   error
}

func (r *racing) ReadUnlock(ctx context.Context, p string) (store.UnlockRecord, error) {
	rec, err := r.Enrollments.ReadUnlock(ctx, p)
	if r.readErr != nil {
		return store.UnlockRecord{}, r.readErr
	}
	if f := r.afterRead; f != nil {
		f()
	}
	return rec, err
}

func testKeys(t *testing.T) Keys {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return Keys{Current: NewKey("k1", b)}
}

var unlockT = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

// Two unlocks at once leave the later: the one that read first swaps again.
func TestTwoUnlocksAtOnceLeaveTheLater(t *testing.T) {
	ctx := context.Background()
	in := memory.NewEnrollments(time.Now)
	h := &racing{Enrollments: in}
	keys := testKeys(t)
	a, b := WrapEnrollments(h, keys, nil), WrapEnrollments(in, keys, nil)
	h.afterRead = func() {
		h.afterRead = nil
		if err := b.PutUnlock(ctx, "user:p", unlockT.Add(time.Second)); err != nil {
			t.Error(err)
		}
	}
	if err := a.PutUnlock(ctx, "user:p", unlockT); err != nil {
		t.Fatal(err)
	}
	if at, err := a.GetUnlock(ctx, "user:p"); err != nil || at.Before(unlockT.Add(time.Second)) {
		t.Fatalf("the newest unlock was +1s; the store holds %v (%v)", at.Sub(unlockT), err)
	}
}

// An unlock from a clock ahead stands, and two operators unlocking after it
// leave a time after it, whichever lands last.
func TestUnlocksAfterOneFromAClockAheadNeverGoBack(t *testing.T) {
	ctx := context.Background()
	in := memory.NewEnrollments(time.Now)
	h := &racing{Enrollments: in}
	keys := testKeys(t)
	a, b := WrapEnrollments(h, keys, nil), WrapEnrollments(in, keys, nil)
	ahead := unlockT.Add(10 * time.Minute)
	if err := b.PutUnlock(ctx, "user:p", ahead); err != nil {
		t.Fatal(err)
	}
	h.afterRead = func() {
		h.afterRead = nil
		if err := b.PutUnlock(ctx, "user:p", unlockT); err != nil {
			t.Error(err)
		}
	}
	if err := a.PutUnlock(ctx, "user:p", unlockT); err != nil {
		t.Fatal(err)
	}
	if at, _ := a.GetUnlock(ctx, "user:p"); !at.After(ahead.Add(time.Nanosecond)) {
		t.Fatalf("the store went back to %v after the unlock from the clock ahead", at.Sub(ahead))
	}
}

// When it cannot land it says so in plain words and records nothing.
func TestAnUnlockThatCannotLandSaysSo(t *testing.T) {
	ctx := context.Background()
	in := memory.NewEnrollments(time.Now)
	h := &racing{Enrollments: in}
	keys := testKeys(t)
	e, other := WrapEnrollments(h, keys, nil), WrapEnrollments(in, keys, nil)
	reads := 0
	h.afterRead = func() {
		reads++
		if err := other.PutUnlock(ctx, "user:p", unlockT.Add(time.Duration(reads)*time.Second)); err != nil {
			t.Error(err)
		}
	}
	err := e.PutUnlock(ctx, "user:p", unlockT)
	if err == nil || !strings.Contains(err.Error(), "run the unlock again") {
		t.Fatalf("PutUnlock = %v, want an error that says to run it again", err)
	}
	if reads != unlockTries {
		t.Fatalf("%d reads, want %d", reads, unlockTries)
	}
}

// A store error on the read is the unlock's error.
func TestAnUnlockReturnsTheStoresErrorFromItsRead(t *testing.T) {
	in := memory.NewEnrollments(time.Now)
	e := WrapEnrollments(&racing{Enrollments: in, readErr: store.ErrUnavailable}, testKeys(t), nil)
	if err := e.PutUnlock(context.Background(), "user:p", unlockT); !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("PutUnlock = %v", err)
	}
}

// An unlock is refused with no time and with no person, as the store refuses.
func TestAnUnlockNeedsItsTimeAndItsPerson(t *testing.T) {
	e := WrapEnrollments(memory.NewEnrollments(time.Now), testKeys(t), nil)
	if err := e.PutUnlock(context.Background(), "user:p", time.Time{}); !errors.Is(err, store.ErrBadUnlock) {
		t.Fatalf("no time: %v", err)
	}
	if err := e.PutUnlock(context.Background(), "", unlockT); !errors.Is(err, store.ErrNoPrincipal) {
		t.Fatalf("no person: %v", err)
	}
}
