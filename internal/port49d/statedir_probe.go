package port49d

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"github.com/blanketfish/port49/internal/fence"
)

// stateProbePattern names the probe file in broker.state_dir. Nothing reads
// the directory's listing, so a file a SIGKILL left behind is inert.
const stateProbePattern = ".port49-broker-write-check-*"

// The probe's two fallible steps, variables so a test can fail them as a
// read-only or a full filesystem does.
var (
	createProbe = os.CreateTemp
	syncProbe   = func(f *os.File) error { return f.Sync() }
)

// writableStateDir refuses a broker.state_dir this process cannot write
// (spec decision 63): ownStateDir says who owns it, which a root-owned 0755
// directory passes and the service user cannot write. It creates a probe
// file (O_EXCL, 0600), writes a byte, syncs, closes and removes it, the
// remove on every path. The sync makes a full filesystem or an exhausted
// quota fail now, under delayed allocation, rather than at the first real
// write. The one-line error names the fix and is not wrapped, so it shows
// neither the probe's path nor a wrapped error, and it holds no secret.
func writableStateDir(dir string) error {
	f, err := createProbe(dir, stateProbePattern)
	if err != nil {
		return unwritableStateDir(dir, err)
	}
	name := f.Name()
	_, err = f.Write([]byte{0})
	if err == nil {
		err = syncProbe(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	// Removed whether or not the write and sync worked. A remove that fails
	// leaves a file behind, which is a fault of its own.
	if rerr := os.Remove(name); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) && err == nil {
		err = rerr
	}
	if err != nil {
		return unwritableStateDir(dir, err)
	}
	return nil
}

// unwritableStateDir is the refusal: the errno's own text, then the fix its
// kind calls for.
func unwritableStateDir(dir string, err error) error {
	uid := fence.Geteuid()
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err // the text without the probe file's name
	}
	// What is wrong (the errno's text), why it matters, what to do.
	const why = "the broker keeps its revocations and its certificate authority key there and cannot run without writing them: "
	var fix string
	switch {
	case errors.Is(err, syscall.EROFS):
		fix = why + "mount a read-write volume there (compose: not :ro; Kubernetes: not readOnly; systemd: keep state_dir inside StateDirectory=)"
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		fix = why + "it is out of space or over its quota: free space there or raise the quota"
	case errors.Is(err, fs.ErrPermission):
		fix = fmt.Sprintf("%sas root, run chown %d:%d %s and chmod 0700 %s", why, uid, os.Getegid(), dir, dir)
	default:
		fix = "the broker cannot run without writing there: check the disk and the mount"
	}
	return fmt.Errorf("broker.state_dir %s cannot be written by this process (uid %d): %s; %s", dir, uid, err.Error(), fix)
}
