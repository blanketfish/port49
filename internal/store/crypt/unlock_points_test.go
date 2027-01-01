package crypt

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

type pointHook struct {
	store.Enrollments
	afterRead, beforeSwap, afterSwap func()
}

func runOnce(f *func()) {
	if g := *f; g != nil {
		*f = nil
		g()
	}
}

func (h *pointHook) ReadUnlock(ctx context.Context, p string) (store.UnlockRecord, error) {
	r, err := h.Enrollments.ReadUnlock(ctx, p)
	runOnce(&h.afterRead)
	return r, err
}
func (h *pointHook) SwapUnlock(ctx context.Context, p string, at time.Time, b []byte, rev uint64) error {
	runOnce(&h.beforeSwap)
	err := h.Enrollments.SwapUnlock(ctx, p, at, b, rev)
	runOnce(&h.afterSwap)
	return err
}

// A second unlock at every point of the first, with and without one standing from a clock ahead.
func TestASecondUnlockAtEveryPointKeepsTheNewest(t *testing.T) {
	ctx := context.Background()
	ahead := unlockT.Add(10 * time.Minute)
	for _, standing := range []bool{false, true} {
		for point := range 3 {
			in := memory.NewEnrollments(time.Now)
			h := &pointHook{Enrollments: in}
			keys := testKeys(t)
			a, b := WrapEnrollments(h, keys, nil), WrapEnrollments(in, keys, nil)
			min := unlockT.Add(time.Second)
			if standing {
				if err := b.PutUnlock(ctx, "user:p", ahead); err != nil {
					t.Fatal(err)
				}
				min = ahead.Add(2 * time.Nanosecond)
			}
			f := func() {
				if err := b.PutUnlock(ctx, "user:p", unlockT.Add(time.Second)); err != nil {
					t.Error(err)
				}
			}
			*[]*func(){&h.afterRead, &h.beforeSwap, &h.afterSwap}[point] = f
			if err := a.PutUnlock(ctx, "user:p", unlockT); err != nil {
				t.Fatal(err)
			}
			if at, err := a.GetUnlock(ctx, "user:p"); err != nil || at.Before(min) {
				t.Errorf("standing %v, point %d: %v before the newest (%v)", standing, point, at.Sub(min), err)
			}
		}
	}
}

// Many operators at once, clocks apart: the end is not before any of them, and each ok is recorded in order.
func TestManyUnlocksAtOnceNeverEndBeforeAnyOfThem(t *testing.T) {
	ctx := context.Background()
	in := memory.NewEnrollments(time.Now)
	keys := testKeys(t)
	var wg sync.WaitGroup
	var busy atomic.Int32
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := WrapEnrollments(in, keys, nil).PutUnlock(ctx, "user:p", unlockT.Add(time.Duration(i%7)*time.Second)); err != nil {
				busy.Add(1)
			}
		}()
	}
	wg.Wait()
	at, err := WrapEnrollments(in, keys, nil).GetUnlock(ctx, "user:p")
	t.Logf("%d said busy", busy.Load())
	if err != nil || busy.Load() == 0 && at.Before(unlockT.Add(6*time.Second)) {
		t.Fatal(at, err)
	}
}
