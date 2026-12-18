package port49d

import (
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/blanketfish/port49/internal/advice"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/store/crypt"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// keyAlarm is what the process knows about the store's current key
// (meta/seal_keys) against the ones it holds, kept across a store gone as
// the ledger is (review m-1, m-4): the outage would otherwise clear
// port49_crypt_store_key_unknown with nothing fixed. The start's check
// (checkSealKeysAs) and the running one (keyWatch) share it, so a key is
// said once by whichever finds it first.
type keyAlarm struct {
	mu sync.Mutex
	// unheld is whether the last record read names a key this process does
	// not hold. A start also sets it for a record that does not decode.
	unheld bool
	// overwrote is set when a takeover writes its own window over such a
	// record. The record can then no longer show the key as held again, and
	// the sessions under it are still refused, so it lasts until a restart.
	overwrote bool
	said      *storedKey // nil before any is said, and once the key is held again
}

// storedKey is the key a record named, as keyAlarm remembers it.
type storedKey struct {
	undecodable bool
	current     string
}

func newKeyAlarm() *keyAlarm { return &keyAlarm{} }

// raise sets the alarm for k, for good with overwrites, and says it once
// until a held key clears it.
func (a *keyAlarm) raise(k storedKey, overwrites bool, say func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.unheld = true
	a.overwrote = a.overwrote || overwrites
	if a.said != nil && *a.said == k {
		return
	}
	a.said = &k
	say()
}

// clear is a record that names a held key. It calls say when that turns the
// gauge off.
func (a *keyAlarm) clear(say func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	was := a.unheld
	a.unheld, a.said = false, nil
	if was && !a.overwrote {
		say()
	}
}

// gauge sets port49_crypt_store_key_unknown, whose registry is the run's.
func (a *keyAlarm) gauge(m *metrics.Metrics) {
	a.mu.Lock()
	defer a.mu.Unlock()
	m.CryptStoreKeyUnknown.Set(b2f(a.unheld || a.overwrote))
}

// keyAdvice ends every line about a key this process lacks. The process that
// says it may be the one with the wrong key: adding the other as its
// previous key would clear the alert, and leave the sessions it saves
// refused by every other process. So the keys are compared first.
const keyAdvice = "Compare encryption.current on every port49 process. If one process has a wrong key, correct it there. " +
	"If a rotation is under way, or its last step came too early, give every process both keys: one as " +
	"encryption.current and the other as encryption.previous. Restart each process you change " + advice.StoreFirst

// holds reports whether id is one of keys.
func holds(keys crypt.Keys, id string) bool {
	return id == keys.Current.ID || keys.Previous != nil && id == keys.Previous.ID
}

// keyWatch is the key check of a running process (#121): another process can
// change the store's key long after this one's start checked it. It has no
// loop of its own. port49d's comes with the restore floor's read each second
// (restoreFloor.keep), port49-broker's with keepBundle's round.
type keyWatch struct {
	proc  string
	keys  crypt.Keys
	m     *metrics.Metrics
	out   io.Writer
	alarm *keyAlarm
}

// saw takes a record the store answered with. A read that failed, or a
// record that is missing or does not decode, never reaches it: neither says
// that a key is unknown, nor that an unknown one is back, so the gauge keeps
// its value. Only the record's current key is compared. A process without
// its previous one is normal in a rotation's last step.
func (w *keyWatch) saw(rec etcdstore.SealKeys) {
	switch {
	case rec.Current == "":
		return
	case holds(w.keys, rec.Current):
		w.alarm.clear(func() {
			fmt.Fprintf(w.out, "%s: crypt: the store's current encryption key is now %q, which this %s holds. Any "+
				"session saved under another key stays refused; its user can log in again\n",
				w.proc, crypt.LineKeyID(rec.Current), w.proc)
		})
	default:
		id := crypt.LineKeyID(rec.Current)
		w.alarm.raise(storedKey{current: rec.Current}, false, func() {
			fmt.Fprintf(w.out, "%s: crypt: the store's current encryption key is now %q, set by another port49 "+
				"process, and this %s does not hold it (%s). It keeps running, but refuses every session saved under "+
				"%q (store_unavailable); none is deleted. "+keyAdvice+"\n", w.proc, id, w.proc, keyWindow(w.keys), id)
		})
	}
	w.alarm.gauge(w.m)
}

// read is one check by a process that has no other read to share.
func (w *keyWatch) read(ctx context.Context, s *etcdstore.Store) {
	if rec, ok, err := s.SealKeys(ctx); err == nil && ok {
		w.saw(rec)
	}
}
