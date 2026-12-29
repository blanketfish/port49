// Package keyuse notes which version of its shared key each device used, and writes
// it to the store in the background. A login only ever does a map write under
// a mutex here: it never waits for the store and no store error reaches it.
package keyuse

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

const (
	// SaveEvery is how often a pass runs.
	SaveEvery = 30 * time.Second
	// RefreshEvery is how often an entry that is already stored is written again.
	RefreshEvery = 10 * time.Minute
	// Forget is how long an entry may go unused before the tracker and the
	// broker drop it.
	Forget = 90 * 24 * time.Hour

	chunk = 128 // puts in one store call: etcd's default limit of operations in one transaction
)

// useKey is one entry: a device, from one address, on one key version. A
// device that is a pair has an entry for each address, so the old key on one
// member is never hidden by the new key on the other.
type useKey struct {
	device, keyRef string
	version        int
	addr           netip.Addr
}

// seen is the first and the last use of an entry in this process.
// urgent says the version differs from the one last marked for the device and address.
type seen struct {
	first, at time.Time
	urgent    bool
}

// who is a device at one address of one key.
type who struct {
	device, keyRef string
	addr           netip.Addr
}

// saved is what the store holds for an entry, as far as this process knows.
type saved struct {
	useAt  time.Time // the use that was written
	passAt time.Time // when its pass began
}

type withdrawn struct {
	keyRef  string
	version int
}

// Tracker holds one port49d's uses until a pass writes them. Its map has an
// entry for each device, key, version and source address, so it is bounded by
// the addresses of the inventory and the versions the policy declares (a
// packet is only marked after the admission of its address and a valid key),
// and an entry that has not been used for Forget is dropped by the next pass.
type Tracker struct {
	server  string
	now     func() time.Time
	started time.Time
	every   time.Duration // SaveEvery; a test shortens it

	passMu sync.Mutex // one pass at a time; Mark never takes it

	mu        sync.Mutex
	latest    map[useKey]seen
	lastVer   map[who]int // the version last marked for each device and address
	last      map[useKey]saved
	withdrawn []withdrawn
	doubled   time.Time         // when another port49d of this name was last found writing
	foreign   int               // passes in a row that replaced another process's record
	said      bool              // OnDoubled was called
	onDoubled func(name string) // told once when the name is found used twice
	failed    bool              // the last pass failed
	perCall   time.Duration     // each store call of a pass may take this long; 0 is the context's
}

// New returns a tracker for the port49d named server.
func New(server string, now func() time.Time) *Tracker {
	return &Tracker{
		server: server, now: now, started: now(), every: SaveEvery,
		latest: map[useKey]seen{}, last: map[useKey]saved{}, lastVer: map[who]int{},
	}
}

// SetEvery sets how often Run saves; it is SaveEvery unless a test shortens it.
func (t *Tracker) SetEvery(d time.Duration) { t.every = d }

// Mark notes that a packet from device at addr was opened by this key version.
func (t *Tracker) Mark(device, keyRef string, version int, addr netip.Addr) {
	at := t.now()
	k := useKey{device, keyRef, version, addr}
	t.mu.Lock()
	e, ok := t.latest[k]
	if !ok {
		e.first = at
	}
	e.at = at
	w := who{device, keyRef, addr}
	if v, seenBefore := t.lastVer[w]; seenBefore && v != version {
		e.urgent = true // a device that goes back and forth is seen within a pass
	}
	t.lastVer[w] = version
	t.latest[k] = e
	t.mu.Unlock()
}

// Withdraw forgets every use of a version that left the policy, and has the
// next pass delete its records. A version that is declared again later starts
// with a first use of its own.
func (t *Tracker) Withdraw(keyRef string, version int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k := range t.latest {
		if k.keyRef == keyRef && k.version == version {
			delete(t.latest, k)
		}
	}
	for k := range t.last {
		if k.keyRef == keyRef && k.version == version {
			delete(t.last, k)
		}
	}
	for w, v := range t.lastVer {
		if w.keyRef == keyRef && v == version {
			delete(t.lastVer, w)
		}
	}
	t.withdrawn = append(t.withdrawn, withdrawn{keyRef, version})
}

// call is ctx with the time one store call may take.
func (t *Tracker) call(ctx context.Context) (context.Context, context.CancelFunc) {
	t.mu.Lock()
	d := t.perCall
	t.mu.Unlock()
	if d <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

type due struct {
	key    useKey
	use    store.KeyUse
	urgent bool
}

// NotWritten is a pass that left Left entries unwritten when its store call failed.
type NotWritten struct {
	Left int
	Err  error
}

func (e *NotWritten) Error() string { return e.Err.Error() }
func (e *NotWritten) Unwrap() error { return e.Err }

// Save runs one pass: drop withdrawn versions, put the uses that are due,
// and last put this server's own record. It stops at the first error, so the
// record is never newer than what is stored. Each store call has its own time.
func (t *Tracker) Save(ctx context.Context, s store.KeyUses) error {
	t.passMu.Lock()
	defer t.passMu.Unlock()
	err := t.save(ctx, s, false)
	t.mu.Lock()
	t.failed = err != nil
	t.mu.Unlock()
	return err
}

func (t *Tracker) save(ctx context.Context, s store.KeyUses, stopped bool) error {
	passAt := t.now()

	t.mu.Lock()
	drops := append([]withdrawn(nil), t.withdrawn...)
	var todo []due
	for k, e := range t.latest {
		l, ok := t.last[k]
		if ok && passAt.Sub(e.at) >= Forget && !e.at.After(l.useAt) {
			delete(t.latest, k) // unused for Forget and stored: the broker prunes the record too
			delete(t.last, k)
			if w := (who{k.device, k.keyRef, k.addr}); t.lastVer[w] == k.version {
				delete(t.lastVer, w)
			}
			continue
		}
		if ok && !e.at.After(l.useAt) {
			continue
		}
		// The stored time may lag the use by RefreshEvery, counted from the use that is stored: a use
		// stored late, after a failed spell, is not made to wait for another full refresh.
		if ok && !e.urgent && !stopped && passAt.Sub(l.useAt) < RefreshEvery {
			continue
		}
		todo = append(todo, due{k, store.KeyUse{Device: k.device, KeyRef: k.keyRef, Version: k.version,
			Server: t.server, Addr: k.addr, At: e.at, First: e.first}, e.urgent})
	}
	t.mu.Unlock()
	// What changed version goes first, then the newest use: a pass that is cut short loses the least.
	slices.SortFunc(todo, func(a, b due) int {
		if a.urgent != b.urgent {
			if a.urgent {
				return -1
			}
			return 1
		}
		return b.use.At.Compare(a.use.At)
	})

	for i, w := range drops {
		cctx, cancel := t.call(ctx)
		err := s.DropKeyVersion(cctx, w.keyRef, w.version)
		cancel()
		if err != nil {
			t.forget(drops[:i])
			return err
		}
	}
	t.forget(drops)

	for len(todo) > 0 {
		n := min(chunk, len(todo))
		batch := todo[:n]
		todo = todo[n:]
		us := make([]store.KeyUse, n)
		for i, d := range batch {
			us[i] = d.use
		}
		cctx, cancel := t.call(ctx)
		err := s.PutKeyUses(cctx, us)
		cancel()
		if err != nil {
			return &NotWritten{Left: len(todo) + n, Err: err}
		}
		t.mu.Lock()
		for _, d := range batch {
			t.last[d.key] = saved{d.use.At, passAt}
			if e, ok := t.latest[d.key]; ok && !e.at.After(d.use.At) {
				e.urgent = false
				t.latest[d.key] = e
			}
		}
		t.mu.Unlock()
	}
	cctx, cancel := t.call(ctx)
	defer cancel()
	t.mu.Lock()
	doubled := t.doubled
	t.mu.Unlock()
	prev, err := s.PutKeyReporter(cctx, store.KeyReporter{Server: t.server, At: passAt, Started: t.started, Stopped: stopped, Doubled: doubled})
	if err == nil {
		t.noteReplaced(prev, passAt)
	}
	return err
}

// forget removes drops that worked from the list still to do.
func (t *Tracker) forget(done []withdrawn) {
	if len(done) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.withdrawn = t.withdrawn[len(done):]
}

// Run saves every SaveEvery until ctx ends. Each store call of a pass gets
// timeout, so a pass of many chunks is not cut short by the time of one. say
// hears the first error of a spell of failures, the same error again every ten
// minutes while it lasts, and nil when a pass works again. A Save that failed
// before Run began is a spell the caller has said already: Run goes on from it.
func (t *Tracker) Run(ctx context.Context, s store.KeyUses, timeout time.Duration, say func(error)) {
	tick := time.NewTicker(t.every)
	defer tick.Stop()
	t.mu.Lock()
	t.perCall = timeout
	failing := t.failed
	t.mu.Unlock()
	told := t.now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		err := t.Save(ctx, s)
		if ctx.Err() != nil {
			return
		}
		switch {
		case err != nil && (!failing || t.now().Sub(told) >= RefreshEvery):
			say(err)
			failing, told = true, t.now()
		case err != nil:
		case failing:
			say(nil)
			failing = false
		}
	}
}

// Stop saves everything, then marks this server's record stopped, so a clean
// stop is not taken for a crash and does not hold an answer back. The record
// stays: it says which port49d servers there are. When the save fails the
// record is left as it was.
func (t *Tracker) Stop(ctx context.Context, s store.KeyUses) error {
	t.passMu.Lock()
	defer t.passMu.Unlock()
	if err := t.save(ctx, s, true); err != nil {
		t.mu.Lock()
		t.failed = true
		t.mu.Unlock()
		return err
	}
	return nil
}

// OnDoubled sets what is called, once, when two port49d servers are found to
// use this tracker's name.
func (t *Tracker) OnDoubled(f func(name string)) {
	t.mu.Lock()
	t.onDoubled = f
	t.mu.Unlock()
}

// noteReplaced reads the record this pass's write replaced. Two port49d with
// one name show as records with another start time that were written after
// this one started, twice in a row. A restart, a crash and a short overlap
// show that at most once.
func (t *Tracker) noteReplaced(prev *store.KeyReporter, passAt time.Time) {
	t.mu.Lock()
	if prev != nil && prev.Doubled.After(t.doubled) {
		t.doubled = prev.Doubled // carry the mark; never refresh it from here
	}
	if prev != nil && !prev.Started.Equal(t.started) && prev.At.After(t.started) {
		t.foreign++
	} else {
		t.foreign = 0
	}
	var tell func(string)
	if t.foreign >= 2 {
		t.doubled = passAt
		if !t.said {
			t.said, tell = true, t.onDoubled
		}
	}
	t.mu.Unlock()
	if tell != nil {
		tell(t.server)
	}
}
