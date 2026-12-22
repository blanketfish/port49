//go:build lab

package lab

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	l104FillBytes = 512 << 10 // one write of the fill
	l104FillMax   = 200       // writes before the fill gives up: 100 MiB, far over the lab's 16 MiB quota
	l104Quota     = 16 << 20
)

// l104FillLoop overwrites one key until etcd refuses for space. Overwriting one key makes the bulk history, which is what an etcd
// with no compaction fills with and what the page's compact and defragment free; distinct keys would be live data (the page's
// other case, measured by a test in internal/port49d). It writes l104FillKey and nothing else.
func l104FillLoop(put func(key string, val []byte) error) error {
	val := make([]byte, l104FillBytes)
	for i := 0; i < l104FillMax; i++ {
		if _, err := rand.Read(val); err != nil {
			return err
		}
		if err := put(l104FillKey, val); err != nil {
			if strings.Contains(err.Error(), "database space exceeded") {
				return nil
			}
			return fmt.Errorf("the fill's write %d: %w", i+1, err)
		}
	}
	return fmt.Errorf("etcd took %d writes of %d KiB without refusing: its quota is not %d MiB", l104FillMax, l104FillBytes>>10, l104Quota>>20)
}

// l104Sweep ends an etcd that a crashed run left behind. The pidfile holds the pid, then the data dir. Only a process whose command
// line is this etcd binary run on that data dir is ended: a pid that something else has reused is left alone. The data dir goes too
// when it is a test's own temporary one. It says what it did, for the log.
func l104Sweep(pidfile, bin string, cmdline func(pid int) ([]byte, error), term func(pid int) error) (said string, err error) {
	raw, err := os.ReadFile(pidfile)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer os.Remove(pidfile)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		return "the pidfile " + pidfile + " is not a pid and a data dir; removed", nil
	}
	pid, perr := strconv.Atoi(lines[0])
	dir := lines[1]
	if perr != nil || pid <= 1 || dir == "" {
		return "the pidfile " + pidfile + " names no process; removed", nil
	}
	said = fmt.Sprintf("an earlier run's etcd (pid %d) is not running or is not this etcd: left alone", pid)
	if cmd, err := cmdline(pid); err == nil {
		args := strings.Split(strings.TrimRight(string(cmd), "\x00"), "\x00")
		if len(args) > 0 && args[0] == filepath.Join(bin, "etcd") && l104HasDataDir(args, dir) {
			if err := term(pid); err != nil {
				return "", fmt.Errorf("ending the etcd of an earlier run (pid %d): %w", pid, err)
			}
			said = fmt.Sprintf("ended the etcd of an earlier run (pid %d, data dir %s)", pid, dir)
		}
	}
	if strings.Contains(dir, "TestL104") && filepath.IsAbs(dir) {
		_ = os.RemoveAll(dir)
	}
	return said, nil
}

func l104HasDataDir(args []string, dir string) bool {
	for i, a := range args {
		if a == "--data-dir" && i+1 < len(args) && args[i+1] == dir {
			return true
		}
		if a == "--data-dir="+dir {
			return true
		}
	}
	return false
}

// l104WritePidfile records the member's pid and data dir for the next run's sweep.
func l104WritePidfile(path string, pid int, dir string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, bytes.NewBufferString(fmt.Sprintf("%d\n%s\n", pid, dir)).Bytes(), 0o600)
}
