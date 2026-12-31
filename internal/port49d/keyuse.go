package port49d

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/blanketfish/port49/internal/advice"
	"github.com/blanketfish/port49/internal/keyring"
	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/keyuse"
	"github.com/blanketfish/port49/internal/store"
)

// keyUsePhrase is what every line about the report of key use calls it.
const keyUsePhrase = "which TACACS+ keys the devices use"

// keyUseEvery is how often a pass runs; a test shortens it.
var keyUseEvery = keyuse.SaveEvery

// keyUseStopWithin is how long a clean stop may spend writing what is left.
const keyUseStopWithin = 2 * time.Second

// newKeyTracker is the process's tracker, named by the host as the directory
// snapshots are: two port49d on one host share a record.
func newKeyTracker(now func() time.Time) *keyuse.Tracker {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	return keyuse.New(host, now)
}

// markKeyUse is Deps.KeySeen: the metric's count and the tracker's map. Both
// are a mutex and a map write; nothing in it waits for a store or can fail.
func markKeyUse(seen *keyring.Seen, tr *keyuse.Tracker) func(device, keyRef string, version int, addr netip.Addr) {
	return func(device, keyRef string, version int, addr netip.Addr) {
		seen.Mark(device, keyRef, version)
		if tr != nil {
			tr.Mark(device, keyRef, version, addr)
		}
	}
}

// keyUseSayer is what port49d says of a spell of failures: the grant line for
// a refusal, otherwise the cause, and once when it works again. The tracker
// calls it for the first failure of a spell, every ten minutes while it lasts,
// and with nil at the end.
func keyUseSayer(proc string, out io.Writer, grant func() string) func(error) {
	return func(err error) {
		switch {
		case err == nil:
			fmt.Fprintf(out, "%s: %s can be stored again.\n", proc, keyUsePhrase)
		case errors.Is(err, store.ErrRefused) && grant != nil:
			fmt.Fprintf(out, "%s: etcd refuses to save %s. Logins work. `port49 keys status` can't answer until you run, "+
				"as etcd's root: %s\n", proc, keyUsePhrase, grant())
		default:
			fmt.Fprintf(out, "%s: %s can't be saved right now (%v). Logins aren't affected. port49d tries again every %d seconds.\n",
				proc, keyUsePhrase, err, int(keyUseEvery/time.Second))
		}
	}
}

// keyUseRun is the background passes of one run.
type keyUseRun struct {
	tr     *keyuse.Tracker
	st     store.KeyUses
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
	proc   string
	out    io.Writer
}

// startKeyUse does one pass before the listeners open, at most timeout, and
// then runs a pass every keyUseEvery until join or stop. A failure is said and
// never stops the start.
func startKeyUse(ctx context.Context, tr *keyuse.Tracker, st store.KeyUses, timeout time.Duration, proc string,
	out io.Writer, grant func() string) *keyUseRun {
	say := keyUseSayer(proc, out, grant)
	if out != nil {
		tr.OnDoubled(func(name string) {
			fmt.Fprintf(out, "%s: Two port49d servers use the name %s, so `port49 keys status` can't tell them apart. "+
				"Give each its own hostname, then restart them "+advice.StoreFirst+".\n", proc, name)
		})
	}
	pc, cancelPass := context.WithTimeout(ctx, timeout)
	if err := tr.Save(pc, st); err != nil {
		say(err)
	}
	cancelPass()
	rc, cancel := context.WithCancel(ctx)
	k := &keyUseRun{tr: tr, st: st, cancel: cancel, done: make(chan struct{}), proc: proc, out: out}
	tr.SetEvery(keyUseEvery)
	go func() {
		defer close(k.done)
		tr.Run(rc, st, timeout, say)
	}()
	return k
}

// join ends the passes and waits for them, so the store can close.
func (k *keyUseRun) join() {
	k.once.Do(k.cancel)
	<-k.done
}

// stop is a clean stop: the passes end, then every use is written and this
// port49d's own record is marked stopped, in at most keyUseStopWithin. With the
// store down, or too slow, it gives up in that time, says so in one line and the
// stop goes on.
func (k *keyUseRun) stop() {
	k.join()
	ctx, cancel := context.WithTimeout(context.Background(), keyUseStopWithin)
	defer cancel()
	err := k.tr.Stop(ctx, k.st)
	var left *keyuse.NotWritten
	switch {
	case err == nil || k.out == nil:
	case errors.As(err, &left):
		noun := "records"
		if left.Left == 1 {
			noun = "record"
		}
		fmt.Fprintf(k.out, "%s: stopped before %d %s of %s %s written (%v). Its own record is not marked stopped, "+
			"so `port49 keys status` keeps its answer on the safe side until port49d runs again.\n", k.proc, left.Left, noun, keyUsePhrase,
			map[bool]string{true: "was", false: "were"}[left.Left == 1], err)
	default:
		fmt.Fprintf(k.out, "%s: stopped without marking its record of %s as stopped (%v), so `port49 keys status` "+
			"keeps its answer on the safe side until port49d runs again.\n", k.proc, keyUsePhrase, err)
	}
}

// withdrawGone tells tr every version that old names and next doesn't, in any
// role: a version that moved to accept or retired is still in the policy and
// keeps its records.
func withdrawGone(tr *keyuse.Tracker, old, next map[string]keyset.Set) {
	has := func(sets map[string]keyset.Set, ref string, version int) bool {
		s, ok := sets[ref]
		if !ok {
			return false
		}
		if s.Current.Version == version {
			return true
		}
		return slices.ContainsFunc(s.Accept, func(v keyset.Version) bool { return v.Version == version }) ||
			slices.ContainsFunc(s.Retired, func(v keyset.Version) bool { return v.Version == version })
	}
	for _, ref := range slices.Sorted(maps.Keys(old)) {
		s := old[ref]
		versions := []int{s.Current.Version}
		for _, v := range s.Accept {
			versions = append(versions, v.Version)
		}
		for _, v := range s.Retired {
			versions = append(versions, v.Version)
		}
		for _, v := range versions {
			if !has(next, ref, v) {
				tr.Withdraw(ref, v)
			}
		}
	}
}
