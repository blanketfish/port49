//go:build linux

package keyfile

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

// writePair writes a lab certificate and its key (0600) into a directory only we can write.
func writePair(t *testing.T) (cert, key string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := testpki.WriteLab(dir, "alice@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, testpki.LabClientCert), filepath.Join(dir, testpki.LabClientKey)
}

// Every fault LoadX509KeyPair and ReadSecret refuse a file for, the checks refuse in the same words.
func TestCheckSaysWhatTheLoadSays(t *testing.T) {
	for name, mk := range map[string]func(t *testing.T) (cert, key string){
		"good": writePair,
		"missing key": func(t *testing.T) (string, string) {
			c, k := writePair(t)
			if err := os.Remove(k); err != nil {
				t.Fatal(err)
			}
			return c, k
		},
		"missing cert": func(t *testing.T) (string, string) {
			c, k := writePair(t)
			if err := os.Remove(c); err != nil {
				t.Fatal(err)
			}
			return c, k
		},
		"no certificate in the certificate file": func(t *testing.T) (string, string) {
			c, k := writePair(t)
			if err := os.WriteFile(c, []byte("junk\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return c, k
		},
		"the key in the certificate file": func(t *testing.T) (string, string) {
			_, k := writePair(t)
			return k, k
		},
		"a certificate that does not parse": func(t *testing.T) (string, string) {
			c, k := writePair(t)
			if err := os.WriteFile(c, []byte("-----BEGIN CERTIFICATE-----\nanVuaw==\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return c, k
		},
		"world-readable key": func(t *testing.T) (string, string) {
			c, k := writePair(t)
			if err := os.Chmod(k, 0o644); err != nil {
				t.Fatal(err)
			}
			return c, k
		},
		"key is a FIFO": func(t *testing.T) (string, string) {
			c, k := writePair(t)
			if err := os.Remove(k); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(k, 0o600); err != nil {
				t.Fatal(err)
			}
			return c, k
		},
	} {
		t.Run(name, func(t *testing.T) {
			cert, key := mk(t)
			_, lerr := LoadX509KeyPair(cert, key)
			leaf, cerr := CheckX509KeyPair(cert, key)
			if (leaf == nil) != (cerr != nil) {
				t.Errorf("certificate %v with error %v", leaf, cerr)
			}
			if fmt.Sprint(lerr) != fmt.Sprint(cerr) {
				t.Errorf("LoadX509KeyPair %v, CheckX509KeyPair %v", lerr, cerr)
			}
			_, rerr := ReadSecret(key)
			n, kerr := CheckSecret(key)
			if fmt.Sprint(rerr) != fmt.Sprint(kerr) {
				t.Errorf("ReadSecret %v, CheckSecret %v", rerr, kerr)
			}
			if rerr == nil && n <= 0 {
				t.Errorf("size %d", n)
			}
		})
	}
}

// A pair whose key does not match its certificate passes the check (ruling 3: the key is not read).
func TestCheckX509KeyPairDoesNotMatchThePair(t *testing.T) {
	cert, _ := writePair(t)
	_, otherKey := writePair(t)
	if _, err := CheckX509KeyPair(cert, otherKey); err != nil {
		t.Fatalf("a mismatched pair is the start's to refuse: %v", err)
	}
	if _, err := LoadX509KeyPair(cert, otherKey); err == nil {
		t.Fatal("the start loads a mismatched pair")
	}
}
