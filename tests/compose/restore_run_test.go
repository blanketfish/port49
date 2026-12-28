//go:build compose

package compose

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// restoreRun runs the page's blocks from a folder that holds the stack's local/, as an operator in the Compose folder would, with the environment that
// names this test's project and files.
type restoreRun struct {
	t    *testing.T
	s    stack
	dir  string
	home string // HOME of the commands, for the pages' ~/port49-secrets; empty keeps the test's own
}

func newRestoreRun(t *testing.T, s stack) restoreRun {
	t.Helper()
	dir := t.TempDir()
	if err := os.Symlink(s.local, filepath.Join(dir, "local")); err != nil {
		t.Fatal(err)
	}
	return restoreRun{t: t, s: s, dir: dir}
}

// sh runs a block as written. Its output is the filtered text, which is never a secret: the blocks print restore errors and file names.
func (r restoreRun) sh(script string) (string, error) {
	r.t.Helper()
	cmd := exec.Command("sh", "-c", script)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "COMPOSE_PROJECT_NAME="+project, "COMPOSE_FILE="+r.s.file,
		"PORT49_COMPOSE_LOCAL="+r.s.local, "PORT49_COMPOSE_CONFIG="+r.s.config)
	if r.home != "" {
		cmd.Env = append(cmd.Env, "HOME="+r.home)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// must is sh for a command that has to succeed.
func (r restoreRun) must(what, script string) string {
	r.t.Helper()
	out, err := r.sh(script)
	if err != nil {
		r.t.Fatalf("%s failed: %v\n%s", what, err, out)
	}
	return out
}

// folders is what the three members' data volumes hold, two levels down, by name. Nothing of what is inside a file is read: a running etcd writes to
// its database, and what a failed restore must not do is move or make a folder.
func (r restoreRun) folders() string {
	r.t.Helper()
	return r.must("listing the members' volumes", `docker compose run -T --rm --no-deps --entrypoint sh setup -c '
  for n in 1 2 3; do echo "etcd-$n:"; (cd /vol/etcd-$n-data && find . -maxdepth 2 | sort); done'`)
}

func (r restoreRun) running() int {
	r.t.Helper()
	out := r.must("asking which etcd members run", "docker compose ps --status running -q etcd-1 etcd-2 etcd-3")
	return len(strings.Fields(out))
}

// The restore page's Containers steps, as written there, with a snapshot of this stack: with no file at SNAP nothing changes and etcd goes on, and with
// one member's restored folder missing step 2 moves nothing, says which member, and a start of etcd as the page says brings the stack back.
func TestComposeRestorePageMovesNothingWhenItCannotRestore(t *testing.T) {
	s := newStack(t)
	r := newRestoreRun(t, s)
	stop := pageBlock(t, restorePage, "## 1. Stop port49", "docker compose stop port49-broker port49d")
	step1 := pageBlock(t, restorePage, "## 2. Restore etcd", "export SNAP=")
	step2 := pageBlock(t, restorePage, "## 2. Restore etcd", "mkdir before-restore")
	snapshot := pageBlock(t, backupsPage, "## 1. Back up etcd", "snapshot save")
	oldSnap := exportLine(t, step1)

	s.run("build")
	s.run("up", "-d")
	s.ready("127.0.0.1:9050")
	s.ready("127.0.0.1:9049")
	key, err := os.ReadFile(filepath.Join(s.local, "keys", "tacacs_v1"))
	if err != nil {
		t.Fatal(err)
	}
	dev := shapetest.Device{T: t, Addr: "127.0.0.1:49", Key: key}
	mint := func() string { return shapetest.Mint(t, filepath.Join(s.local, "broker"), "127.0.0.1:8443", "smoke1") }
	login := func(when string) {
		t.Helper()
		if st := dev.Login("alice", mint()); st != wire.AuthenStatusPass {
			t.Fatalf("%s: a device login got status %d", when, st)
		}
	}
	login("before the snapshot")

	// The snapshot is the backup page's command, into a folder of this test's.
	snapDir := filepath.Join(t.TempDir(), "backups")
	// The page makes this folder with sudo, so it belongs to root, and TempDir's removal could not delete it. Cleanups run last in, first out: this one runs
	// before TempDir's, and gives back exactly this folder.
	t.Cleanup(func() {
		if out, err := exec.Command("sudo", "-n", "chown", "-R", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), snapDir).CombinedOutput(); err != nil {
			t.Logf("giving %s back to the test's user: %v\n%s", snapDir, err, out)
		}
	})
	r.must("the backup page's snapshot", strings.ReplaceAll(snapshot, "/var/backups/port49", snapDir))
	snap := strings.TrimSpace(r.must("finding the snapshot", "sudo sh -c 'ls "+snapDir+"/etcd-*.db'"))
	if strings.Contains(snap, "\n") || snap == "" {
		t.Fatalf("the snapshot command left %q", snap)
	}

	r.must("step 1 of the page, stop port49", stop)
	before := r.folders()
	if strings.Contains(before, "restored") || strings.Contains(before, "before-restore") {
		t.Fatalf("the members' volumes hold a restore before the test made one:\n%s", before)
	}

	// A file that is not there: the page says it changed nothing, and etcd still runs.
	missing := filepath.Join(t.TempDir(), "no-such-snapshot.db")
	out := r.must("step 2.1 with no snapshot file", strings.Replace(step1, oldSnap, "export SNAP="+missing, 1))
	if !strings.Contains(out, "There is no file "+missing+". Nothing was changed.") {
		t.Fatalf("the page's block did not say that nothing was changed:\n%s", out)
	}
	if after := r.folders(); after != before {
		t.Fatalf("a restore from a file that is not there changed the members' volumes:\n%s\nthen\n%s", before, after)
	}
	if n := r.running(); n != 3 {
		t.Fatalf("a restore from a file that is not there left %d etcd members running, want 3", n)
	}

	// The real snapshot: the page stops etcd and restores each member into its volume's restored/.
	r.must("step 2.1 with the snapshot", strings.Replace(step1, oldSnap, "export SNAP="+snap, 1))
	restored := r.folders()
	if strings.Count(restored, "./restored\n") != 3 {
		t.Fatalf("after step 2.1 each of the three members' volumes must hold ./restored:\n%s", restored)
	}
	// One member loses its restored folder. Step 2 moves nothing and says which member.
	r.must("removing one member's restored folder", `docker compose run -T --rm --no-deps --entrypoint sh setup -c 'rm -rf /vol/etcd-2-data/restored'`)
	held := r.folders()
	out, err = r.sh(step2)
	if err == nil {
		t.Fatalf("step 2.2 succeeded with etcd-2's restored folder gone:\n%s", out)
	}
	if !strings.Contains(out, "etcd-2 has no restored data. Nothing was moved.") {
		t.Fatalf("step 2.2 did not name the member that has no restored data:\n%s", out)
	}
	if after := r.folders(); after != held {
		t.Fatalf("a refused step 2.2 moved something:\n%s\nthen\n%s", held, after)
	}
	if n := r.running(); n != 0 {
		t.Fatalf("a refused step 2.2 left %d etcd members running, want 0 (step 2.1 stopped them)", n)
	}

	// Back, as the page says: start etcd. Nothing was moved, so the stack comes up as it was, and a login works.
	r.must("starting etcd as the page says", "docker compose start etcd-1 etcd-2 etcd-3")
	r.must("starting port49", "docker compose up -d")
	s.ready("127.0.0.1:9050")
	s.ready("127.0.0.1:9049")
	login("after a refused restore and a start of etcd")
}
