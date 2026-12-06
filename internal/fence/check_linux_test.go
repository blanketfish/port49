//go:build linux

package fence

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// goodSecret is a 0600 file of ours in a directory only we can write.
func goodSecret(t *testing.T) (path, within string) {
	t.Helper()
	within = filepath.Join(safeDir(t), "keys")
	if err := os.Mkdir(within, 0o700); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(within, "k")
	if err := os.WriteFile(path, []byte("not-a-real-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, within
}

// secretFixtures are the faults and the good shapes the existing ReadSecret tests build, as one table.
// A fixture may swap a seam; it restores it with t.Cleanup, so each runs in its own subtest.
func secretFixtures(t *testing.T) map[string]func(t *testing.T) (path, within string) {
	t.Helper()
	return map[string]func(t *testing.T) (string, string){
		"good": goodSecret,
		"missing": func(t *testing.T) (string, string) {
			p, w := goodSecret(t)
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			return p, w
		},
		"mode 0644": func(t *testing.T) (string, string) {
			p, w := goodSecret(t)
			if err := os.Chmod(p, 0o644); err != nil {
				t.Fatal(err)
			}
			return p, w
		},
		"foreign group, group-readable": func(t *testing.T) (string, string) {
			p, w := goodSecret(t)
			if err := os.Chmod(p, 0o440); err != nil {
				t.Fatal(err)
			}
			f, g, e := FileGroup, getgroups, getegid
			t.Cleanup(func() { FileGroup, getgroups, getegid = f, g, e })
			FileGroup = func(fs.FileInfo) (uint32, bool) { return 4242, true }
			getegid = func() int { return 1000 }
			getgroups = func() ([]int, error) { return []int{2000}, nil }
			return p, w
		},
		"link out of within": func(t *testing.T) (string, string) {
			_, w := goodSecret(t)
			other := filepath.Join(safeDir(t), "other")
			if err := os.WriteFile(other, []byte("not-a-real-secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			l := filepath.Join(w, "out")
			if err := os.Symlink(other, l); err != nil {
				t.Fatal(err)
			}
			return l, w
		},
		"fifo": func(t *testing.T) (string, string) {
			p, w := goodSecret(t)
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
			return p, w
		},
		"over max": func(t *testing.T) (string, string) {
			p, w := goodSecret(t)
			if err := os.WriteFile(p, make([]byte, 65), 0o600); err != nil {
				t.Fatal(err)
			}
			return p, w
		},
		"secret volume chain at 0440": func(t *testing.T) (string, string) {
			dir := secretVolume(t)
			return filepath.Join(dir, "k"), dir
		},
		"within is not absolute": func(t *testing.T) (string, string) {
			p, _ := goodSecret(t)
			return p, "keys"
		},
		"within is /": func(t *testing.T) (string, string) {
			p, _ := goodSecret(t)
			return p, "/"
		},
	}
}

// Every refusal ReadSecret makes, CheckSecret makes in the same words, and a file both accept gives
// CheckSecret its size.
func TestCheckSecretRefusesWhatReadSecretRefusesInItsWords(t *testing.T) {
	for name, mk := range secretFixtures(t) {
		t.Run(name, func(t *testing.T) {
			path, within := mk(t)
			raw, rerr := ReadSecret(path, within, 64)
			n, cerr := CheckSecret(path, within, 64)
			if fmt.Sprint(rerr) != fmt.Sprint(cerr) {
				t.Errorf("ReadSecret %v, CheckSecret %v", rerr, cerr)
			}
			if rerr == nil && n != int64(len(raw)) {
				t.Errorf("size %d, read %d bytes", n, len(raw))
			}
		})
	}
}

// CheckSecret never reaches the read: BeforeSecretRead is not called.
func TestCheckSecretReadsNoByte(t *testing.T) {
	path, within := goodSecret(t)
	called := false
	defer func(f func(string)) { BeforeSecretRead = f }(BeforeSecretRead)
	BeforeSecretRead = func(string) { called = true }
	if _, err := CheckSecret(path, within, 64); err != nil || called {
		t.Fatalf("err %v, read hook called %v", err, called)
	}
	if _, err := ReadSecret(path, within, 64); err != nil || !called {
		t.Fatalf("ReadSecret: err %v, read hook called %v", err, called)
	}
}
