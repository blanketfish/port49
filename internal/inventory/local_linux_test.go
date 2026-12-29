package inventory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// shortDir is a directory whose socket path is short enough, whatever the test's name.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "i")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func serveLocal(t *testing.T, rig *syncRig, dir string) *Client {
	t.Helper()
	l, err := ListenLocal(dir, rig.out)
	if err != nil {
		t.Fatal(err)
	}
	runs := NewRuns(rig.s, rig.out)
	t.Cleanup(runs.Close)
	a := &API{Syncer: rig.s, Runs: runs, Now: rig.s.Now, Log: rig.out, Metrics: rig.s.Metrics}
	srv := LocalServer(a.LocalHandler(), log.New(io.Discard, "", 0))
	done := make(chan struct{})
	go func() { defer close(done); srv.Serve(l) }()
	t.Cleanup(func() { srv.Close(); <-done })
	return NewLocalClient(dir)
}

// runLocal starts a run over the socket and asks until it is done.
func runLocal(t *testing.T, c *Client, req RunRequest) (RunState, error) {
	t.Helper()
	st, err := c.Start(t.Context(), req)
	for err == nil && st.State != RunDone {
		time.Sleep(5 * time.Millisecond)
		st, err = c.State(t.Context(), st.Run)
	}
	return st, err
}

// On the service's host nobody needs a certificate, and the log has the user's number.
func TestTheLocalSocketSyncs(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	dir := shortDir(t)
	c := serveLocal(t, rig, dir)
	ctx := context.Background()
	if st, err := runLocal(t, c, RunRequest{DryRun: true}); err != nil || st.Result == nil || !st.Result.DryRun || rig.s.Current() != nil {
		t.Fatalf("%+v, %v", st, err)
	}
	if st, err := runLocal(t, c, RunRequest{}); err != nil || st.Result == nil || st.Result.Outcome != "published" {
		t.Fatalf("%+v, %v", st, err)
	}
	if _, err := runLocal(t, c, RunRequest{Approve: &Approval{ID: "0000000000000000", Count: 1}}); !errors.Is(err, ErrUnknownChange) {
		t.Fatal(err)
	}
	me := fmt.Sprintf("local (user %d)", os.Geteuid())
	for _, want := range []string{"dry run requested by " + me, "sync requested by " + me, "asked to approve list 0000000000000000, and it was refused"} {
		if !strings.Contains(rig.out.String(), want) {
			t.Errorf("want %q in: %s", want, rig.out.String())
		}
	}
	// Nothing but the paths of a run, so the signed inventory isn't here either.
	for _, path := range []string{"/v1/bundle", "/v1/bundle/version", "/v1/devices/10.0.0.1", "/"} {
		resp, err := c.do(ctx, "GET", path, nil, nil)
		if err != nil || resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %v, %v", path, resp, err)
			continue
		}
		resp.Body.Close()
	}
	if fi, err := os.Stat(filepath.Join(dir, socketName)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v", fi, err)
	}
}

// One mistake with a listener opens nothing: the local handler refuses a connection that the local listener didn't accept, and
// the API refuses one without a certificate, whatever the lists name.
func TestNeitherHandlerTakesTheOthersConnections(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	a := &API{Syncer: rig.s, Runs: NewRuns(rig.s, rig.out), Readers: []string{"local", ""}, Brokers: []string{"local", ""}, Now: rig.s.Now, Log: rig.out, Metrics: rig.s.Metrics}
	for name, h := range map[string]http.Handler{"local": a.LocalHandler(), "API": a.Handler()} {
		for _, path := range []string{"/v1/runs"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader(`{}`)))
			if w.Code != http.StatusForbidden {
				t.Errorf("%s %s: %d", name, path, w.Code)
			}
		}
	}
	if rig.s.Current() != nil {
		t.Fatal("it synced")
	}
}

func TestTheLocalSocketNeedsAClosedDirectory(t *testing.T) {
	dir := shortDir(t)
	for _, mode := range []os.FileMode{0o750, 0o770, 0o701, 0o2770} { // 0o770 is the root of a volume on Kubernetes
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if l, err := ListenLocal(dir, io.Discard); err == nil || !strings.Contains(err.Error(), "mode 0700") {
			t.Errorf("%o: %v, %v", mode, l, err)
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(shortDir(t), "l")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenLocal(link, io.Discard); err == nil || !strings.Contains(err.Error(), "is a symbolic link") {
		t.Errorf("a symbolic link: %v", err)
	}
	long := filepath.Join(dir, strings.Repeat("d", 100))
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenLocal(long, io.Discard); err == nil || !strings.Contains(err.Error(), "a shorter state_dir") {
		t.Errorf("a long path: %v", err)
	}
}

func TestASocketLeftFromACrashIsReplacedAndAUsedOneIsNot(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, socketName)
	left, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ListenLocal(dir, io.Discard); !errors.Is(err, ErrStateDirInUse) {
		t.Fatalf("a socket in use: %v", err)
	}
	if err := CheckNotInUse(dir); !errors.Is(err, ErrStateDirInUse) {
		t.Fatalf("a socket in use: %v", err)
	}
	left.SetUnlinkOnClose(false)
	left.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("the test left no socket")
	}
	if err := CheckNotInUse(dir); err != nil {
		t.Fatal(err)
	}
	l, err := ListenLocal(dir, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenLocal(dir, io.Discard); err == nil || !strings.Contains(err.Error(), "is not a socket") {
		t.Fatalf("a file: %v", err)
	}
}

func TestTheLocalCommandSaysThatTheServiceIsStopped(t *testing.T) {
	dir := shortDir(t)
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	_, err := NewLocalClient(dir).Start(context.Background(), RunRequest{})
	if !errors.Is(err, ErrNoConnection) || !strings.Contains(err.Error(), "has mode 0750") || !strings.Contains(err.Error(), "`chmod 0700 "+dir+"`") {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = NewLocalClient(dir).Start(context.Background(), RunRequest{})
	if !errors.Is(err, ErrNoConnection) || !strings.Contains(err.Error(), "stopped or still starting") || strings.Contains(err.Error(), "http://") {
		t.Fatal(err)
	}
}

func TestOnlyRootAndTheServicesUserMayCallLocally(t *testing.T) {
	me := uint32(os.Geteuid())
	if !mayCallLocally(0) || !mayCallLocally(me) || mayCallLocally(me+1) {
		t.Fatal("the wrong users may call")
	}
}
