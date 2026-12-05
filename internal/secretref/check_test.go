package secretref

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeSecret writes body to dir/name, mode 0600, and returns the path.
func writeSecret(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A checking resolver gives Resolve's errors for every file fault, looks up no variable, and reads
// no file. readFile and lookupEnv are left nil on purpose: a call panics the test.
func TestACheckingResolverReadsNothing(t *testing.T) {
	r := NewChecking()
	if !r.Checking() || New().Checking() {
		t.Fatal("Checking reports the resolver's mode")
	}
	dir := secretDir(t)
	missing := Ref{Scheme: SchemeFile, Name: filepath.Join(dir, "gone")}
	_, rerr := New().Resolve(missing, "")
	if _, cerr := r.Check("encryption.current.secret_ref (id \"v1\")", missing, ""); rerr == nil ||
		fmt.Sprint(rerr) != fmt.Sprint(cerr) {
		t.Fatalf("Resolve %v, Check %v", rerr, cerr)
	}
	empty := writeSecret(t, dir, "empty", "")
	if _, err := r.Check("k", Ref{Scheme: SchemeFile, Name: empty}, ""); err == nil || !strings.Contains(err.Error(), "the secret is empty") {
		t.Fatal(err)
	}
	good := writeSecret(t, dir, "good", "0123456789\n")
	if n, err := r.Check("k", Ref{Scheme: SchemeFile, Name: good}, ""); err != nil || n != 11 {
		t.Fatalf("a good file: %d %v", n, err)
	}
	n, err := r.Check("keys.k version 1 secret_ref", Ref{Scheme: SchemeEnv, Name: "PORT49_KEY_X"}, "")
	if n != -1 || err != nil {
		t.Fatalf("env: %d %v", n, err)
	}
	// Once, in first-seen order.
	if _, _, err := r.CheckText("keys.k version 1 secret_ref", "env:PORT49_KEY_X"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.CheckText("keys.j version 2 secret_ref", "env:PORT49_KEY_Y"); err != nil {
		t.Fatal(err)
	}
	want := []string{"keys.k version 1 secret_ref", "keys.j version 2 secret_ref"}
	if got := r.Unchecked(); !slices.Equal(got, want) {
		t.Fatalf("Unchecked %q", got)
	}
	r.Unchecked()[0] = "changed"
	if got := r.Unchecked(); !slices.Equal(got, want) {
		t.Fatalf("Unchecked is not a copy: %q", got)
	}
	if _, err := r.Resolve(missing, ""); err == nil {
		t.Fatal("a checking resolver resolved")
	}
}

// CheckText has ResolveText's error prefixes: a reference that does not parse is not printed.
func TestCheckTextSaysWhatResolveTextSays(t *testing.T) {
	dir := secretDir(t)
	gone := "file:" + filepath.Join(dir, "gone")
	for _, text := range []string{"not-a-ref", "file:relative", gone} {
		_, _, rerr := New().ResolveText("at.key", text)
		_, _, cerr := NewChecking().CheckText("at.key", text)
		if rerr == nil || fmt.Sprint(rerr) != fmt.Sprint(cerr) {
			t.Errorf("%q: ResolveText %v, CheckText %v", text, rerr, cerr)
		}
	}
}
