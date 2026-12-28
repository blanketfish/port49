// Package keyuse notes which version of its shared key each device used, and writes
// it to the store in the background. A login only ever does a map write under
// a mutex here: it never waits for the store and no store error reaches it.
package keyuse

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

const (
	// SaveEvery is how often a pass runs.
	SaveEvery = 30 * time.Second
	// RefreshEvery is how often a device on an unchanged version is written.
	RefreshEvery = 10 * time.Minute

	chunk = 64 // puts in one store call
)

type seen struct {
	keyRef  string
	version int
	addr    netip.Addr
	at      time.Time
}

// saved is what the store holds for a device, as far as this process knows.
type saved struct {
	keyRef  string
	version int
	useAt   time.Time // the use that was written
	passAt  time.Time // when its pass began
}

type withdrawn struct {
	keyRef  string
	version int
}

// Tracker holds one port49d's uses until a pass writes them.
type Tracker struct {
	server  string
	now     func() time.Time
	started time.Time
	every   time.Duration // SaveEvery; a test shortens it

	passMu sync.Mutex // one pass at a time; Mark never takes it

	mu        sync.Mutex
	latest    map[string]seen
	last      map[string]saved
	withdrawn []withdrawn
	failed    bool // the last pass failed
}

// New returns a tracker for the port49d named server.
func New(server string, now func() time.Time) *Tracker {
	return &Tracker{
		server: server, now: now, started: now(), every: SaveEvery,
		latest: map[string]seen{}, last: map[string]saved{},
	}
}

// SetEvery sets how often Run saves; it is SaveEvery unless a test shortens it.
func (t *Tracker) SetEvery(d time.Duration) { t.every = d }

// Mark notes that a packet from device was opened by this key version.
func (t *Tracker) Mark(device, keyRef string, version int, addr netip.Addr) {
	at := t.now()
	t.mu.Lock()
	t.latest[device] = seen{keyRef, version, addr, at}
	t.mu.Unlock()
}

// Withdraw forgets every use of a version that left the policy, and has the
// next pass delete its records.
func (t *Tracker) Withdraw(keyRef string, version int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for d, s := range t.latest {
		if s.keyRef == keyRef && s.version == version {
			delete(t.latest, d)
		}
	}
	for d, s := range t.last {
		if s.keyRef == keyRef && s.version == version {
			delete(t.last, d)
		}
	}
	t.withdrawn = append(t.withdrawn, withdrawn{keyRef, version})
}

type due struct {
	device string
	use    store.KeyUse
}

// Save runs one pass: drop withdrawn versions, put the uses that are due,
// and last put this server's own record. It stops at the first error, so the
// record is never newer than what is stored.
func (t *Tracker) Save(ctx context.Context, s store.KeyUses) error {
	t.passMu.Lock()
	defer t.passMu.Unlock()
	err := t.save(ctx, s)
	t.mu.Lock()
	t.failed = err != nil
	t.mu.Unlock()
	return err
}

func (t *Tracker) save(ctx context.Context, s store.KeyUses) error {
	passAt := t.now()

	t.mu.Lock()
	drops := append([]withdrawn(nil), t.withdrawn...)
	var todo []due
	for d, u := range t.latest {
		l, ok := t.last[d]
		if ok && !u.at.After(l.useAt) {
			continue
		}
		if ok && l.keyRef == u.keyRef && l.version == u.version && passAt.Sub(l.passAt) < RefreshEvery {
			continue
		}
		todo = append(todo, due{d, store.KeyUse{
			Device: d, KeyRef: u.keyRef, Version: u.version, Server: t.server, Addr: u.addr, At: u.at,
		}})
	}
	t.mu.Unlock()

	for i, w := range drops {
		if err := s.DropKeyVersion(ctx, w.keyRef, w.version); err != nil {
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
		if err := s.PutKeyUses(ctx, us); err != nil {
			return err
		}
		t.mu.Lock()
		for _, d := range batch {
			t.last[d.device] = saved{d.use.KeyRef, d.use.Version, d.use.At, passAt}
		}
		t.mu.Unlock()
	}
	return s.PutKeyReporter(ctx, store.KeyReporter{Server: t.server, At: passAt, Started: t.started})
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

// Run saves every SaveEvery until ctx ends. Each pass gets timeout. say hears
// the first error of a spell of failures, the same error again every ten
// minutes while it lasts, and nil when a pass works again. A Save that failed
// before Run began is a spell the caller has said already: Run goes on from it.
func (t *Tracker) Run(ctx context.Context, s store.KeyUses, timeout time.Duration, say func(error)) {
	tick := time.NewTicker(t.every)
	defer tick.Stop()
	t.mu.Lock()
	failing := t.failed
	t.mu.Unlock()
	told := t.now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		pc, cancel := context.WithTimeout(ctx, timeout)
		err := t.Save(pc, s)
		cancel()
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

// Stop saves everything, then deletes this server's record, so a clean stop
// leaves nothing that looks like a crash. When the save fails the record stays.
func (t *Tracker) Stop(ctx context.Context, s store.KeyUses) error {
	if err := t.Save(ctx, s); err != nil {
		return err
	}
	return s.DropKeyReporter(ctx, t.server)
}
