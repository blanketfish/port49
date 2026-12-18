//go:build linux

package port49d

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/fence"
)

// emptyDir fails the test if dir holds anything: the probe leaves nothing.
func emptyDir(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("%d entries left in %s: %v", len(ents), dir, ents)
	}
}

// failCreate swaps createProbe for one that fails with errno, as the
// kernel would for a read-only or full filesystem.
func failCreate(t *testing.T, errno syscall.Errno) {
	t.Helper()
	real := createProbe
	t.Cleanup(func() { createProbe = real })
	createProbe = func(dir, pattern string) (*os.File, error) {
		return nil, &fs.PathError{Op: "open", Path: filepath.Join(dir, "x"), Err: errno}
	}
}

func TestWritableStateDirPassesAndLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	synced := false
	real := syncProbe
	t.Cleanup(func() { syncProbe = real })
	syncProbe = func(f *os.File) error { synced = true; return real(f) }
	if err := writableStateDir(dir); err != nil {
		t.Fatal(err)
	}
	if !synced {
		t.Fatal("the probe was never synced: a full filesystem would pass")
	}
	emptyDir(t, dir)
}

func TestWritableStateDirNamesChownForAReadOnlyMode(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a 0500 directory")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	err := writableStateDir(dir)
	if err == nil {
		t.Fatal("a 0500 directory passed")
	}
	uid := os.Geteuid()
	for _, want := range []string{
		"broker.state_dir " + dir + " cannot be written by this process (uid " + fmt.Sprint(uid) + ")",
		"chown " + fmt.Sprint(uid) + " " + dir,
		"chmod 0700",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %q", want, err)
		}
	}
	if strings.Contains(err.Error(), ".port49-broker-write-check") {
		t.Errorf("the line names the probe file: %q", err)
	}
	if strings.Contains(err.Error(), "\n") {
		t.Errorf("more than one line: %q", err)
	}
}

func TestWritableStateDirNamesTheUidTheProcessRunsAs(t *testing.T) {
	dir := t.TempDir()
	failCreate(t, syscall.EACCES)
	defer func(f func() int) { fence.Geteuid = f }(fence.Geteuid)
	fence.Geteuid = func() int { return 65532 }
	err := writableStateDir(dir)
	if err == nil {
		t.Fatal("no refusal")
	}
	for _, want := range []string{"(uid 65532)", "chown 65532 " + dir} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %q", want, err)
		}
	}
}

func TestWritableStateDirReadOnlyFilesystem(t *testing.T) {
	dir := t.TempDir()
	failCreate(t, syscall.EROFS)
	err := writableStateDir(dir)
	if err == nil || !strings.Contains(err.Error(), "read-only filesystem: mount it read-write") {
		t.Fatalf("got %v", err)
	}
}

func TestWritableStateDirFullFilesystem(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ENOSPC, syscall.EDQUOT} {
		dir := t.TempDir()
		failCreate(t, errno)
		err := writableStateDir(dir)
		if err == nil || !strings.Contains(err.Error(), "its filesystem is full: free space there") {
			t.Fatalf("%v: got %v", errno, err)
		}
	}
}

func TestWritableStateDirOtherErrorsSayTheErrorAlone(t *testing.T) {
	dir := t.TempDir()
	failCreate(t, syscall.EIO)
	err := writableStateDir(dir)
	if err == nil || !strings.Contains(err.Error(), "input/output error") ||
		!strings.Contains(err.Error(), "port49-broker keeps its own state there") {
		t.Fatalf("got %v", err)
	}
}

// A sync that fails (a full disk under delayed allocation) leaves no file
// behind and is refused with the full-filesystem fix.
func TestWritableStateDirRemovesOnSyncFailure(t *testing.T) {
	dir := t.TempDir()
	real := syncProbe
	t.Cleanup(func() { syncProbe = real })
	called := false
	syncProbe = func(*os.File) error { called = true; return syscall.ENOSPC }
	err := writableStateDir(dir)
	if !called {
		t.Fatal("syncProbe not called")
	}
	if err == nil || !strings.Contains(err.Error(), "its filesystem is full") {
		t.Fatalf("got %v", err)
	}
	emptyDir(t, dir)
}

// A write that fails after the file exists leaves nothing either.
func TestWritableStateDirRemovesOnWriteFailure(t *testing.T) {
	dir := t.TempDir()
	real := createProbe
	t.Cleanup(func() { createProbe = real })
	createProbe = func(d, pattern string) (*os.File, error) {
		f, err := real(d, pattern)
		if err != nil {
			return nil, err
		}
		f.Close() // a closed file fails its write with a non-errno error
		return f, nil
	}
	err := writableStateDir(dir)
	if err == nil {
		t.Fatal("no refusal")
	}
	emptyDir(t, dir)
}

func TestWritableStateDirErrorCarriesNoSecret(t *testing.T) {
	dir := t.TempDir()
	failCreate(t, syscall.EACCES)
	err := writableStateDir(dir)
	if err == nil {
		t.Fatal("no refusal")
	}
	if errors.Unwrap(err) != nil {
		t.Errorf("the line wraps another error, which a caller could print: %v", errors.Unwrap(err))
	}
}

// The start refuses with the probe's line exactly, before etcd is reached.
func TestRunBrokerRefusesAnUnwritableStateDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a 0500 directory")
	}
	f := splitFleet(t)
	cfg, _ := loadBroker(t, f.broker)
	if err := os.Chmod(cfg.Broker.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(cfg.Broker.StateDir, 0o700) })
	want := writableStateDir(cfg.Broker.StateDir)
	if want == nil {
		t.Fatal("the directory is writable")
	}
	var errOut syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &errOut
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	got := runBroker(ctx, f.broker)
	if got == nil || got.Error() != want.Error() {
		t.Fatalf("the start says %v, want %q", got, want)
	}
}

// check-config says what the start says, from the same function.
func TestCheckConfigRefusesAnUnwritableStateDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a 0500 directory")
	}
	f := splitFleet(t)
	cfg, _ := loadBroker(t, f.broker)
	if err := os.Chmod(cfg.Broker.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(cfg.Broker.StateDir, 0o700) })
	want := writableStateDir(cfg.Broker.StateDir)
	if want == nil {
		t.Fatal("the directory is writable")
	}
	var out bytes.Buffer
	if n := checkConfig(f.broker, config.RoleBroker, &out); n == 0 {
		t.Fatalf("no refusal:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "port49-broker: "+want.Error()+"\n") {
		t.Fatalf("want the line %q in:\n%s", want, out.String())
	}
}
