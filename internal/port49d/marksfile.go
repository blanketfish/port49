package port49d

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

// keptMarks is port49d's own copy, on its disk, of the marks it last had
// from the directory store. The saved copies (keepSnapshot) are in the
// session store: they are sealed, but someone who can write to that etcd can
// put every one of them back as it was before a revocation, and a port49d
// that starts while the directory store does not answer has nothing else to
// go by. It adds this file's marks to theirs. The file is no source of its
// own: a start with no saved copy young enough stays closed, whatever the
// file holds.
//
// The file is bound by the same ceiling as a saved copy, and that is enough:
// a copy put back is from before the revocation, so while it is young the
// file, written after the revocation, is younger. A file that is missing,
// old, too big, or cannot be read or written is said and changes nothing
// else: the start goes by the saved copies alone.
type keptMarks struct {
	path, prefix string
	out          io.Writer
	last         []store.Revocation
	written      bool
	failing      bool
}

// keptMarksMaxBytes bounds the file, written and read: about 50,000 marks.
const keptMarksMaxBytes = 8 << 20

type keptMarksFile struct {
	Prefix    string           `json:"prefix"`
	Confirmed time.Time        `json:"confirmed"`
	Marks     []keptMarksEntry `json:"marks"`
}

type keptMarksEntry struct {
	Kind            string    `json:"kind"`
	Key             string    `json:"key"`
	At              time.Time `json:"at"`
	Origin          string    `json:"origin,omitempty"`
	LandedAfterLift bool      `json:"landed_after_lift,omitempty"`
}

// keptMarksPath is beside the spool, as the restore record is: the one
// place every port49d keeps through a restart.
func keptMarksPath(spoolPath string) string { return spoolPath + ".revocations.json" }

// keptMarksEvery is how often keep looks; a variable so a test can shorten it.
var keptMarksEvery = time.Second

// keep saves the marks when they changed, while the directory confirms them,
// until ctx ends. It has a goroutine of its own, so a disk that hangs holds
// up neither the marks feed nor the saved copies.
func (k *keptMarks) keep(ctx context.Context, fresh *store.Freshness, marks func() []store.Revocation) {
	t := time.NewTicker(keptMarksEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if reach, _ := fresh.Reachable(); !reach {
			continue
		}
		if at, ok := fresh.Confirmed(); ok && !fresh.Snapshot() {
			k.save(at, marks())
		}
	}
}

// save writes marks, confirmed at at, when they are not what the file holds.
func (k *keptMarks) save(at time.Time, marks []store.Revocation) {
	if k == nil || k.written && slices.Equal(k.last, marks) {
		return
	}
	f := keptMarksFile{Prefix: k.prefix, Confirmed: at.UTC(), Marks: []keptMarksEntry{}}
	for _, r := range marks {
		f.Marks = append(f.Marks, keptMarksEntry{r.Kind, r.Key, r.At, r.Origin, r.LandedAfterLift})
	}
	body, err := json.Marshal(f)
	if err == nil && len(body) > keptMarksMaxBytes {
		err = fmt.Errorf("the revocations are larger than %d bytes", keptMarksMaxBytes)
	}
	if err == nil {
		err = writeOwnerOnlyAs("accounting.spool_path's directory ", k.path, body)
	}
	if err != nil {
		if !k.failing {
			fmt.Fprintf(k.out, "port49d: directory store: saving the revocations in %s: %v; tried again every %v. Until it is "+
				"written, a restart while the directory store does not answer goes by the copies in the session store alone\n",
				k.path, err, keptMarksEvery)
		}
		k.failing = true
		return
	}
	k.failing, k.written, k.last = false, true, slices.Clone(marks)
}

// add adds the file's marks to v, a start's union, when the file is this
// keyspace's and young. It says which ones no saved copy held: each process
// writes its copy and this file together, so in an honest store there are
// none, except after a revocation was undone while this port49d was stopped.
// Whatever is wrong with the file, it says one line and adds nothing.
func (k *keptMarks) add(v *snapshotView, ceiling time.Duration) {
	if k == nil {
		return
	}
	fi, err := os.Lstat(k.path)
	switch {
	case os.IsNotExist(err):
		return // a first start, or a disk that is not kept
	case err != nil:
		k.unusable(err)
		return
	case !fi.Mode().IsRegular():
		k.unusable(fmt.Errorf("it is not a regular file; remove it"))
		return
	case fi.Size() > keptMarksMaxBytes:
		k.unusable(fmt.Errorf("it is larger than %d bytes; remove it", keptMarksMaxBytes))
		return
	}
	body, err := readOwnerOnly(k.path)
	if err != nil {
		k.unusable(err)
		return
	}
	var f keptMarksFile
	if err := json.Unmarshal(body, &f); err != nil {
		now := time.Now()
		aside := k.path + ".bad-" + now.UTC().Format("20060102T150405.000000000Z")
		moved := "moved aside to " + aside
		if rerr := os.Rename(k.path, aside); rerr != nil {
			moved = fmt.Sprintf("could not be moved aside (%v)", rerr)
		}
		fmt.Fprintf(k.out, "port49d: directory store: reading %s: %v; %s; this start goes by the copies in the session store "+
			"alone\n", k.path, err, moved)
		return
	}
	now := time.Now()
	if f.Prefix != k.prefix || f.Confirmed.After(now.Add(snapshotSkew)) || now.Sub(f.Confirmed) >= ceiling {
		return
	}
	// A copy the directory confirmed after this file was written knows better:
	// what it lacks was undone since. One put back is older than the file.
	if v.confirmed.After(f.Confirmed.Add(snapshotSkew)) {
		return
	}
	held := map[[2]string]bool{}
	for _, r := range v.marks {
		held[[2]string{r.Kind, r.Key}] = true
	}
	var missing []store.Revocation
	for _, e := range f.Marks {
		if e.Key != "" && !e.At.IsZero() && !held[[2]string{e.Kind, e.Key}] {
			held[[2]string{e.Kind, e.Key}] = true
			missing = append(missing, store.Revocation{Kind: e.Kind, Key: e.Key, At: e.At, Origin: e.Origin,
				LandedAfterLift: e.LandedAfterLift})
		}
	}
	if len(missing) == 0 {
		return
	}
	v.marks = append(v.marks, missing...)
	fmt.Fprintf(k.out, "port49d: directory store: %d revocation(s) in %s are in none of the copies in the session store, and stay "+
		"in force here: %s. Either they were undone while this port49d was stopped, or older copies were put back in the "+
		"session store: check who can write to its etcd\n", len(missing), k.path, namedMarks(missing))
}

// unusable says that the file cannot be used; the start goes on without it.
func (k *keptMarks) unusable(err error) {
	fmt.Fprintf(k.out, "port49d: directory store: %s cannot be used: %v; this start goes by the copies in the session store "+
		"alone\n", k.path, err)
}
