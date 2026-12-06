package port49d

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
)

// baselinePath is where this process keeps what the inventory diff reads of
// the bundle it last had in force (#86): beside the accounting spool for
// port49d, in broker.state_dir for port49-broker, both files the process
// already owns.
func baselinePath(cfg config.Config) string {
	if procOf(cfg) == "port49-broker" {
		return filepath.Join(config.BrokerStateDir(cfg.Broker), "baseline.json")
	}
	return cfg.Accounting.SpoolPath + ".baseline.json"
}

// maxBaselineBytes is the most a kept baseline may be: a 10 000-device fleet
// keeps about 5 MiB. A var so a test can lower it.
var maxBaselineBytes int64 = 64 << 20

// readBaseline is the kept baseline at path. ok is false with a nil error when
// there is no file. Any other fault, naming path, is one the caller says in a
// line and goes on past: a file another user owns or anyone can write, one that
// does not decode, one of another version.
func readBaseline(path string) (b bundle.Baseline, ok bool, err error) {
	fi, serr := os.Lstat(path)
	if serr != nil && !errors.Is(serr, fs.ErrNotExist) {
		return b, false, serr
	}
	if serr == nil && fi.Mode().IsRegular() && fi.Size() > maxBaselineBytes {
		return b, false, fmt.Errorf("%s: %d bytes, larger than the %d a baseline is read at", path, fi.Size(),
			maxBaselineBytes)
	}
	// Owner and kind first: a symlink or a file another user owns gets its own
	// words, not the mode's.
	body, err := readOwnerOnly(path)
	if err != nil {
		return b, false, fmt.Errorf("%s: %w", path, err)
	}
	if body == nil {
		return b, false, nil
	}
	if int64(len(body)) > maxBaselineBytes {
		return b, false, fmt.Errorf("%s: larger than the %d bytes a baseline is read at", path, maxBaselineBytes)
	}
	if serr == nil && fi.Mode().Perm()&0o022 != 0 {
		// A baseline anyone can write could hide a change from the next start.
		return b, false, fmt.Errorf("%s: writable by its group or others (mode %04o), so it is not trusted: whoever "+
			"could write it could hide a change from the next start", path, fi.Mode().Perm())
	}
	if err := json.Unmarshal(body, &b); err != nil {
		return bundle.Baseline{}, false, fmt.Errorf("%s: %w", path, err)
	}
	if b.Version != bundle.BaselineVersion {
		return bundle.Baseline{}, false, fmt.Errorf("%s: version %d, this port49 reads %d", path, b.Version,
			bundle.BaselineVersion)
	}
	if b.Bundle == "" || len(b.Devices) == 0 || b.Scopes == nil {
		// Used, it would read every device in the fleet as added. The writer
		// never makes one: keepBaseline keeps nothing for a bundle with no device.
		return bundle.Baseline{}, false, fmt.Errorf("%s: it names no bundle or no device", path)
	}
	for _, s := range b.Scopes {
		// The diff walks each scope's list in step with the sorted device names; an
		// unsorted one would report changes that did not happen.
		if !slices.IsSorted(s.Selects) {
			return bundle.Baseline{}, false, fmt.Errorf("%s: scope %s lists its devices out of order", path, s.Name)
		}
	}
	return b, true, nil
}

// writeBaseline keeps b at path, atomically and at mode 0600.
func writeBaseline(cfg config.Config, path string, b bundle.Baseline) error {
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	what := "accounting.spool_path's directory "
	if procOf(cfg) == "port49-broker" {
		what = "broker.state_dir "
	}
	return writeOwnerOnlyAs(what, path, body)
}
