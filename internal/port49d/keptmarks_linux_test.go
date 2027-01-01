package port49d

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

func keptView(keys ...string) snapshotView {
	var v snapshotView
	for _, k := range keys {
		v.marks = append(v.marks, store.Revocation{Kind: store.RevocationPrincipal, Key: k, At: time.Now()})
	}
	v.records = 1
	return v
}

func newKept(t *testing.T, out *syncBuffer) *keptMarks {
	t.Helper()
	return &keptMarks{path: filepath.Join(safeDir(t), "accounting.jsonl.revocations.json"), prefix: "/port49/", out: out}
}

// What the kept file does on each bad day: a start is never stopped and no
// mark is taken away from the saved copies' own.
func TestKeptMarksOnABadDay(t *testing.T) {
	const ceiling = 4 * time.Hour
	for name, c := range map[string]struct {
		prepare func(t *testing.T, k *keptMarks)
		want    int
		says    string
	}{
		"written, one more than the copies": {func(t *testing.T, k *keptMarks) { k.save(time.Now(), keptView("a", "b").marks) }, 2, "are in none of the copies"},
		"no file":                           {func(*testing.T, *keptMarks) {}, 1, ""},
		"older than the ceiling":            {func(t *testing.T, k *keptMarks) { k.save(time.Now().Add(-5*time.Hour), keptView("a", "b").marks) }, 1, ""},
		"from the future":                   {func(t *testing.T, k *keptMarks) { k.save(time.Now().Add(time.Hour), keptView("a", "b").marks) }, 1, ""},
		"another keyspace's": {func(t *testing.T, k *keptMarks) {
			o := *k
			o.prefix = "/x/"
			o.save(time.Now(), keptView("a", "b").marks)
		}, 1, ""},
		"damaged": {func(t *testing.T, k *keptMarks) {
			if err := os.WriteFile(k.path, []byte("{\"marks\":["), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 1, "moved aside"},
		"too big": {func(t *testing.T, k *keptMarks) {
			if err := os.WriteFile(k.path, []byte(strings.Repeat(" ", keptMarksMaxBytes+1)), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 1, "larger than"},
		"not a file": {func(t *testing.T, k *keptMarks) {
			if err := os.Mkdir(k.path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, 1, "not a regular file"},
	} {
		t.Run(name, func(t *testing.T) {
			var out syncBuffer
			k := newKept(t, &out)
			c.prepare(t, k)
			v := keptView("a")
			k.add(&v, ceiling)
			if len(v.marks) != c.want || c.says != "" && !strings.Contains(out.String(), c.says) || c.says == "" && out.String() != "" {
				t.Fatalf("%d marks, said %q", len(v.marks), out.String())
			}
		})
	}
}

func TestKeptMarksAWriteThatFailsKeepsTheOldFile(t *testing.T) {
	var out syncBuffer
	dir := safeDir(t)
	k := &keptMarks{path: filepath.Join(dir, "acct.jsonl.revocations.json"), prefix: "/port49/", out: &out}
	k.save(time.Now(), keptView("a").marks)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	more := keptView("a", "b").marks
	k.save(time.Now(), more)
	k.save(time.Now(), more)
	if n := strings.Count(out.String(), "saving the revocations"); n != 1 {
		t.Fatalf("said %d times: %q", n, out.String())
	}
	v := keptView()
	k.add(&v, time.Hour)
	if len(v.marks) != 1 {
		t.Fatalf("the old file holds %d marks, want 1", len(v.marks))
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	k.save(time.Now(), more)
	v = keptView()
	k.add(&v, time.Hour)
	if len(v.marks) != 2 {
		t.Fatalf("%d marks after the disk came back", len(v.marks))
	}
}

func TestKeptMarksTheFileIsOwnerOnlyAndLeavesNoTemporaryFile(t *testing.T) {
	var out syncBuffer
	k := newKept(t, &out)
	k.save(time.Now(), keptView("a").marks)
	fi, err := os.Stat(k.path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %04o", fi.Mode().Perm())
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(k.path), ".tmp-*"))
	if len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

func TestKeptMarksALiftedMarkGoesFromTheFile(t *testing.T) {
	var out syncBuffer
	k := newKept(t, &out)
	k.save(time.Now(), keptView("a", "b").marks)
	k.save(time.Now(), keptView("a").marks)
	v := keptView()
	k.add(&v, time.Hour)
	if len(v.marks) != 1 || v.marks[0].Key != "a" {
		t.Fatalf("marks %v", v.marks)
	}
	k.save(time.Now(), nil)
	v = keptView()
	k.add(&v, time.Hour)
	if len(v.marks) != 0 {
		t.Fatalf("marks %v after the last was lifted", v.marks)
	}
}

func TestKeptMarksNothingChangedNothingWritten(t *testing.T) {
	var out syncBuffer
	k := newKept(t, &out)
	ms := keptView("a").marks
	k.save(time.Now(), ms)
	was, _ := os.Stat(k.path)
	time.Sleep(20 * time.Millisecond)
	k.save(time.Now(), ms)
	now, _ := os.Stat(k.path)
	if !os.SameFile(was, now) {
		t.Fatal("written again with no change")
	}
}

// The file holds at most keptMarksMaxBytes: more marks than that are not
// written, said once, and the old file stands.
func TestKeptMarksTooManyMarksAreNotWritten(t *testing.T) {
	var out syncBuffer
	k := newKept(t, &out)
	k.save(time.Now(), keptView("a").marks)
	var many []store.Revocation
	for i := 0; len(many) < keptMarksMaxBytes/50; i++ {
		many = append(many, store.Revocation{Kind: store.RevocationPrincipal, Key: strings.Repeat("k", 60) + string(rune('a'+i%26)), At: time.Now()})
	}
	k.save(time.Now(), many)
	k.save(time.Now(), many)
	if n := strings.Count(out.String(), "larger than"); n != 1 {
		t.Fatalf("said %d times: %q", n, out.String())
	}
	if fi, err := os.Stat(k.path); err != nil || fi.Size() > keptMarksMaxBytes {
		t.Fatalf("file %v %v", fi, err)
	}
	v := keptView()
	k.add(&v, time.Hour)
	if len(v.marks) != 1 {
		t.Fatalf("the old file holds %d marks, want 1", len(v.marks))
	}
}

// A nil keptMarks (stores.shared: no directory split) does nothing.
func TestKeptMarksNilDoesNothing(t *testing.T) {
	var k *keptMarks
	v := keptView("a")
	k.add(&v, time.Hour)
	k.save(time.Now(), v.marks)
	if len(v.marks) != 1 {
		t.Fatal("changed")
	}
}

// A saved copy that the directory confirmed more than a minute after the file
// was written knows better: what it lacks was undone since, so the file is
// not used. A copy confirmed with the file, or a put-back copy, older, is not
// enough to set it aside.
func TestKeptMarksAreSetAsideByANewerCopy(t *testing.T) {
	for name, c := range map[string]struct {
		copyAt time.Duration // the copy's confirmation, from the file's
		want   int
	}{
		"a copy confirmed long after the file": {10 * time.Minute, 1},
		"just beyond the allowed skew":         {snapshotSkew + time.Second, 1},
		"within the skew":                      {snapshotSkew - time.Second, 2},
		"the same moment":                      {0, 2},
		"an older copy, put back":              {-time.Hour, 2},
	} {
		t.Run(name, func(t *testing.T) {
			var out syncBuffer
			k := newKept(t, &out)
			at := time.Now().Add(-20 * time.Minute)
			k.save(at, keptView("a", "b").marks)
			v := keptView("a")
			v.confirmed = at.Add(c.copyAt)
			k.add(&v, time.Hour)
			if len(v.marks) != c.want {
				t.Fatalf("%d marks, want %d", len(v.marks), c.want)
			}
		})
	}
}
