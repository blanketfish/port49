package enrollfile

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	"github.com/blanketfish/port49/internal/store/memory"
)

// Memory and the file answer a swap of the unlock alike: the compare is on a
// revision that includes the sealed part, a failed write changes nothing, and a
// reopened file holds the new unlock.
func TestSwapUnlockInTheFileAndInMemory(t *testing.T) {
	ctx, now := context.Background(), time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := crypt.Keys{Current: crypt.NewKey("k", testKey())}
	path := filepath.Join(dir, "e")
	open := func() *File {
		f, err := Open(path, keys, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := open()
	if err := f.PutEnrollmentMark(ctx, store.EnrollmentMark{CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]store.Enrollments{"file": f, "memory": memory.NewEnrollments(time.Now)} {
		r, err := e.ReadUnlock(ctx, "user:p")
		if err != nil || r.Rev != 0 {
			t.Error(name, "none", r, err)
		}
		if err := e.SwapUnlock(ctx, "", now, nil, 0); !errors.Is(err, store.ErrNoPrincipal) {
			t.Error(name, err)
		}
		if err := e.SwapUnlock(ctx, "user:p", time.Time{}, nil, 0); !errors.Is(err, store.ErrBadUnlock) {
			t.Error(name, err)
		}
		if err := e.SwapUnlock(ctx, "user:p", now, nil, 9); !errors.Is(err, store.ErrConflict) {
			t.Error(name, err)
		}
		if err := e.SwapUnlock(ctx, "user:p", now, []byte("s1"), 0); err != nil {
			t.Error(name, err)
		}
		r, _ = e.ReadUnlock(ctx, "user:p")
		if err := e.SwapUnlock(ctx, "user:p", now, []byte("s2"), 0); !errors.Is(err, store.ErrConflict) {
			t.Error(name, "over a standing one at 0", err)
		}
		if err := e.SwapUnlock(ctx, "user:p", now, []byte("s2"), r.Rev); err != nil {
			t.Error(name, "a swap on the revision read", err)
		}
		if err := e.SwapUnlock(ctx, "user:p", now, []byte("s3"), r.Rev); !errors.Is(err, store.ErrConflict) {
			t.Error(name, "a record whose time is the same and whose seal changed", err)
		}
		r, _ = e.ReadUnlock(ctx, "user:p")
		if err := e.PutUnlock(ctx, "user:p", now); err != nil { // drops the seal, moves the time
			t.Error(name, err)
		}
		if err := e.SwapUnlock(ctx, "user:p", now, []byte("s2"), r.Rev); !errors.Is(err, store.ErrConflict) {
			t.Error(name, "a moved record", err)
		}
	}
	w := crypt.WrapEnrollments(f, keys, nil)
	if err := w.PutUnlock(ctx, "user:p", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if at, err := crypt.WrapEnrollments(open(), keys, nil).GetUnlock(ctx, "user:p"); err != nil || !at.Equal(now.Add(time.Minute)) {
		t.Fatal("after a reopen", at, err)
	}
	// the write fails: nothing changes in memory or on disk
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	err := w.PutUnlock(ctx, "user:p", now.Add(time.Hour))
	_ = os.Chmod(dir, 0o700)
	if err == nil {
		t.Fatal("no error from a failed write")
	}
	for _, x := range []*File{f, open()} {
		if at, err := crypt.WrapEnrollments(x, keys, nil).GetUnlock(ctx, "user:p"); err != nil || !at.Equal(now.Add(time.Minute)) {
			t.Fatal("after a failed write", at, err)
		}
	}
}

func testKey() [32]byte {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return b
}
