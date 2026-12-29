package store

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Marks is the daemon's copy of the standing revocation marks (plan 7d;
// spec §13, decision 35). The store is the authority: port49d loads every
// mark from it at start, before any listener binds, and the broker adds a
// mark before its write is sent, keeping it unless the store refused the
// write, and removes one once its lift has. The
// authorizer, the enable gate and a receipt's replay read it on every
// request, so a context its principal or certificate names is denied
// whatever the record says: a record put back from before the revocation,
// or a context a revocation never reached (a start that kept it). It has
// no minted-after exception, unlike CarryRevocation: a mint reads the
// marks first and after its last write and deletes what it wrote if one
// appeared (decision 32), so no live token was minted after a standing
// mark. A nil *Marks names nothing. It is safe for concurrent use.
type Marks struct {
	mu sync.RWMutex
	m  map[[2]string]time.Time
	// origin is each mark's Origin, as its put carried it (plan 11a): Get
	// answers a mark whole, and revokedError names a CA's.
	origin map[[2]string]string
	// landed is each mark the store flagged LandedAfterLift (decision 51),
	// carried into the revocations file and the ds/m/ snapshot (R-M5).
	landed map[[2]string]bool
	// unwritten is each mark put in force before the store was known to
	// hold it (Pend): a load that lacks it keeps it (Ruling T9-b).
	unwritten map[[2]string]bool
	// unrecorded is each unwritten mark whose write failed (Unrecorded):
	// once the store is seen to hold it, the feed tells it Standing.
	unrecorded map[[2]string]bool
	// counted is told how many marks stand by kind after every change, under
	// the lock, so its calls are in the changes' order (Count).
	counted func(principal, cert int)
	// countedUnknown is told how many marks of a kind nobody knows stand (CountUnknown); onUnknown is told each one that arrives
	// (OnUnknown). Such a mark enforces nothing, and is never silent.
	countedUnknown func(n int)
	onUnknown      func(r Revocation)
	// now is the clock a failed write's memory expires by: time.Now.
	now func() time.Time
	// failed is each of this process's PutRevocation calls that failed,
	// by kind and key: the mark's At and until when it is remembered
	// (NoteFailedWrite). No lift and no Set clears it.
	failed map[[2]string][]failedWrite
	// confirmed is the floor W (ConfirmedRevision), raised by the feed alone.
	confirmed atomic.Uint64
}

// failedWrite is one write this process saw fail: the mark's time, and
// until when it is remembered.
type failedWrite struct{ at, until time.Time }

// NewMarks is an empty set: no mark stands.
func NewMarks() *Marks {
	return &Marks{m: map[[2]string]time.Time{}, origin: map[[2]string]string{}, landed: map[[2]string]bool{},
		unwritten: map[[2]string]bool{}, unrecorded: map[[2]string]bool{}, now: time.Now,
		failed: map[[2]string][]failedWrite{}}
}

// Set puts r in force, or lifts it when on is false. A mark already in
// force keeps its first time, as PutRevocation keeps it. A lift lifts an
// unwritten mark too.
func (m *Marks) Set(r Revocation, on bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := [2]string{r.Kind, r.Key}
	if !on {
		if _, ok := m.m[k]; ok {
			delete(m.m, k)
			delete(m.origin, k)
			delete(m.landed, k)
			m.count()
		}
		delete(m.unwritten, k)
		delete(m.unrecorded, k)
		return
	}
	if _, ok := m.m[k]; !ok {
		m.m[k] = r.At
		m.origin[k] = r.Origin
		m.setLanded(k, r.LandedAfterLift)
		m.count()
		if !KnownRevocationKind(r.Kind) && m.onUnknown != nil {
			m.onUnknown(r)
		}
	}
}

// KnownRevocationKind is whether kind is one a mark can have: a principal's or a certificate's.
func KnownRevocationKind(kind string) bool {
	return kind == RevocationPrincipal || kind == RevocationCert
}

// OnUnknown has fn told of each mark of a kind this port49 does not know as it arrives: one an older or newer port49 wrote. It names no
// principal and no certificate, so it enforces nothing, and an operator hears of it from fn. It is called under m's lock, so fn must not
// call back into m. Set it once, before m is shared.
func (m *Marks) OnUnknown(fn func(r Revocation)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onUnknown = fn
}

// CountUnknown has fn told how many marks of an unknown kind stand, now and after every change (see OnUnknown).
func (m *Marks) CountUnknown(fn func(n int)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.countedUnknown = fn
	m.count()
}

// setLanded records whether the mark for k is flagged; m.mu is held.
func (m *Marks) setLanded(k [2]string, on bool) {
	if on {
		m.landed[k] = true
	} else {
		delete(m.landed, k)
	}
}

// Count has fn told how many marks stand, by kind, now and after every
// change: port49_revocations_in_force's one source, the marks this process
// enforces (review M3). It is called under m's lock, so fn must not call
// back into m. Set it once, before m is shared.
func (m *Marks) Count(fn func(principal, cert int)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.counted = fn
	m.count()
}

// count tells counted; m.mu is held.
func (m *Marks) count() {
	if m.counted == nil && m.countedUnknown == nil {
		return
	}
	p, c, u := 0, 0, 0
	for k := range m.m {
		switch k[0] {
		case RevocationPrincipal:
			p++
		case RevocationCert:
			c++
		default:
			u++
		}
	}
	if m.counted != nil {
		m.counted(p, c)
	}
	if m.countedUnknown != nil {
		m.countedUnknown(u)
	}
}

// Pend puts r in force as Set does, before its store write is known to
// have landed: the broker's mark ahead of its PutRevocation, kept when
// that write fails (Revoke). Until a load or the marks feed shows the
// store holds it, or Put says so, a load that lacks it keeps it standing
// (LoadMarks; Ruling T9-b): a reload is not a lift, and a mark this
// process could not record is denied here until a lift on this process
// or its restart.
func (m *Marks) Pend(r Revocation) {
	if m == nil {
		return
	}
	m.Set(r, true)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unwritten[[2]string{r.Kind, r.Key}] = true
}

// Keep has a mark in force stand through a load that lacks it, as an
// unwritten one does (Pend), until a lift (Set false: the feed's, or this
// process's) or a load that shows the store holds it again: port49d's on
// etcd, whose role cannot put back a mark an etcd restore lost (plan 7e,
// Ruling 5). A mark not in force is not put in force. On a broker it
// marks a mark the copy holds and a reload found missing; a later put or
// Put clears it as it clears a Pended one.
func (m *Marks) Keep(r Revocation) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := [2]string{r.Kind, r.Key}
	if _, ok := m.m[k]; ok {
		m.unwritten[k] = true
	}
}

// Unrecorded says r's write failed (Revoke's "may not have been recorded"),
// after Pend: it stays unwritten, and once a load or the feed shows the
// store holds it (another process's revocation, or this write committed
// with its reply lost), the feed tells on it Standing, so this process's
// listener and held connections follow as every other process's do
// (review I1). It reports true when the store was already seen to hold
// it, the feed's put having come before the write's error: the caller
// applies it itself. A mark lifted meanwhile is neither.
func (m *Marks) Unrecorded(r Revocation) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := [2]string{r.Kind, r.Key}
	if _, ok := m.m[k]; !ok {
		return false
	}
	if !m.unwritten[k] {
		return true
	}
	m.unrecorded[k] = true
	return false
}

// stored says the store holds r, the mark for its kind and key: it is
// unwritten no longer, and a mark in force here takes the store's flag
// (task 2 review M5). It reports whether the mark stands and was
// unrecorded, which the caller tells Standing. A mark Pended and not
// Unrecorded has its Revoke still in flight, which applies it itself, and
// is told nothing.
func (m *Marks) stored(r Revocation) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := [2]string{r.Kind, r.Key}
	if _, ok := m.m[k]; ok && m.unwritten[k] {
		m.setLanded(k, r.LandedAfterLift)
	}
	delete(m.unwritten, k)
	if !m.unrecorded[k] {
		return false
	}
	delete(m.unrecorded, k)
	_, ok := m.m[k]
	return ok
}

// unwrittenHeld reports whether the mark for (kind, key) is unwritten.
func (m *Marks) unwrittenHeld(kind, key string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.unwritten[[2]string{kind, key}]
}

// Put corrects the time of a mark in force to r.At: the broker's
// correction once the store says which mark stands, so it is unwritten
// no longer. It is a correction only: a mark lifted meanwhile (the feed
// bringing another process's lift between the write and this) is not put
// back (review M2). It reports whether the mark stands.
func (m *Marks) Put(r Revocation) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := [2]string{r.Kind, r.Key}
	if _, ok := m.m[k]; !ok {
		return false
	}
	m.m[k] = r.At
	if r.Origin != "" {
		m.origin[k] = r.Origin
	}
	m.setLanded(k, r.LandedAfterLift)
	delete(m.unwritten, k)
	delete(m.unrecorded, k)
	return true
}

// remade makes the mark in force for (r.Kind, r.Key) r, when the copy holds
// it at another time and it is not unwritten: a reload found the key lifted
// and made again while the feed was away (LoadMarks). It reports whether it
// changed the mark.
func (m *Marks) remade(r Revocation) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := [2]string{r.Kind, r.Key}
	at, ok := m.m[k]
	if !ok || m.unwritten[k] || at.Equal(r.At) {
		return false
	}
	m.m[k] = r.At
	m.origin[k] = r.Origin
	m.setLanded(k, r.LandedAfterLift)
	return true
}

// gainedFlag makes the mark in force for (r.Kind, r.Key) flagged, with r's
// origin, when it stands here unflagged at r's time and the store's r is
// flagged: a runner's put-back over a lift this process missed, put back
// before its reload found the mark it already held (task 2 re-review
// RR-I1). It reports whether it changed the mark, which the caller tells
// Standing once: the mark is flagged from then on. An unwritten mark is
// its Revoke's (stored).
func (m *Marks) gainedFlag(r Revocation) bool {
	if !r.LandedAfterLift {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := [2]string{r.Kind, r.Key}
	at, ok := m.m[k]
	if !ok || m.unwritten[k] || m.landed[k] || !at.Equal(r.At) {
		return false
	}
	m.origin[k] = r.Origin
	m.setLanded(k, true)
	return true
}

// Holds reports whether a mark for (kind, key) is in force.
func (m *Marks) Holds(kind, key string) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.m[[2]string{kind, key}]
	return ok
}

// RevokedAt is when c stands revoked: the later of its own RevokedAt and
// a mark standing for its principal or its certificate (CertKey of its
// credential; a blank key names no certificate). Zero when neither.
func (m *Marks) RevokedAt(c Context) time.Time {
	return later(c.RevokedAt, m.Standing(c.Principal, CertKey(c.Credential.Issuer, c.Credential.Serial)))
}

// Standing is the later of the marks standing for principal and for
// certKey, zero when neither stands. An empty principal or a blank
// certificate key names nothing. A receipt's replay asks it of the
// credential presented, which a context need not name (plan 7d).
func (m *Marks) Standing(principal, certKey string) time.Time {
	var at time.Time
	if m == nil {
		return at
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t, ok := m.m[[2]string{RevocationPrincipal, principal}]; ok && principal != "" {
		at = later(at, t)
	}
	if !BlankCertKey(certKey) {
		if t, ok := m.m[[2]string{RevocationCert, certKey}]; ok {
			at = later(at, t)
		}
	}
	return at
}

// Len is how many marks stand.
func (m *Marks) Len() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.m)
}

// Flagged is how many marks in force are flagged LandedAfterLift: a start
// says the count, since the line each one had is not said again (R-I5).
func (m *Marks) Flagged() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.landed)
}

// ConfirmedRevision is the floor W (spec §13 decision 51, the cache): the
// highest revision up to which this process's marks feed has delivered
// every mark event, from a load's revision, each event once applied, and
// each progress notification (FollowMarks). Nothing else raises it, an
// unrelated call's header least of all: one above a lift not yet delivered
// would hide that lift from the flag. A revocation's put carries it
// (WithMarkFloor). 0 when no feed runs.
func (m *Marks) ConfirmedRevision() uint64 {
	if m == nil {
		return 0
	}
	return m.confirmed.Load()
}

// confirm raises the floor to rev; it never lowers it.
func (m *Marks) confirm(rev uint64) {
	if m == nil {
		return
	}
	for {
		cur := m.confirmed.Load()
		if rev <= cur || m.confirmed.CompareAndSwap(cur, rev) {
			return
		}
	}
}

// NoteFailedWrite records that this process's PutRevocation of r failed,
// whether or not a mark already stood (post-11b, C2): the write may still
// land when the store answers again, and when its mark comes back through
// the feed, this process says it is its own (FailedWrite). It is
// remembered for LiftTTL, and no lift or Set clears it.
func (m *Marks) NoteFailedWrite(r Revocation) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for k, ws := range m.failed {
		live := ws[:0]
		for _, w := range ws {
			if now.Before(w.until) {
				live = append(live, w)
			}
		}
		if len(live) == 0 {
			delete(m.failed, k)
		} else {
			m.failed[k] = live
		}
	}
	k := [2]string{r.Kind, r.Key}
	m.failed[k] = append(m.failed[k], failedWrite{at: r.At, until: now.Add(LiftTTL)})
}

// FailedWrite reports whether this process saw its write of the mark
// (kind, key, at) fail within LiftTTL. at is matched with Equal: the JSON
// round trip drops the monotonic reading, and an Origin does not tell two
// processes apart, so the time is what names this process's write.
func (m *Marks) FailedWrite(kind, key string, at time.Time) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := m.now()
	for _, w := range m.failed[[2]string{kind, key}] {
		if w.at.Equal(at) && now.Before(w.until) {
			return true
		}
	}
	return false
}

// Get is the mark in force for (kind, key), with the origin its put
// carried, and whether one stands. The placement router's GetRevocation
// reads it (plan 11a; decision 51), so a login's and a mint's check never
// waits on the directory store. A nil *Marks names nothing.
func (m *Marks) Get(kind, key string) (Revocation, bool) {
	if m == nil {
		return Revocation{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	k := [2]string{kind, key}
	at, ok := m.m[k]
	if !ok {
		return Revocation{}, false
	}
	return Revocation{Kind: kind, Key: key, At: at, Origin: m.origin[k], LandedAfterLift: m.landed[k]}, true
}

// All is every mark in force, sorted by kind and key.
func (m *Marks) All() []Revocation {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Revocation, 0, len(m.m))
	for k, at := range m.m {
		out = append(out, Revocation{Kind: k[0], Key: k[1], At: at, Origin: m.origin[k], LandedAfterLift: m.landed[k]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// MarkChange is one change applied to a process's marks (plan 7e, Ruling
// 5): a mark that now stands, or one lifted. Reloaded is a change a load
// found by difference, not an event the watch delivered: a mark missing
// from a load may be a lift made in a gap, or a mark an etcd restore lost
// (Ruling 12). A Standing change is told once per mark the store made: the
// watch's put that created it, or a load that found it new, and never a
// load that finds it standing as this process holds it, so a flagged
// mark's line is said once (decision 51; R-I5).
type MarkChange struct {
	Revocation
	Standing, Reloaded bool
}

// LoadMarks makes m the store's marks (plan 7e, Ruling 5): every mark feed
// holds is put in, every mark m holds that feed lacks is lifted, unless it
// is unwritten (Pend; Ruling T9-b) or kept (Keep), and on is told of each change, as
// Reloaded (nil tells nothing). An unrecorded mark the store now holds is
// told Standing too (Unrecorded), and so is a mark feed holds at another
// time than m does, unless m's is unwritten: its key was lifted and made
// again in a gap, and m takes the store's (post-11b, C2). It returns the
// revision read at, which FollowMarks follows from.
func LoadMarks(ctx context.Context, feed MarkFeed, m *Marks, on func(MarkChange)) (uint64, error) {
	rev, rs, err := feed.Revocations(ctx)
	if err != nil {
		return 0, err
	}
	stored := map[[2]string]bool{}
	for _, r := range rs {
		stored[[2]string{r.Kind, r.Key}] = true
		// Before stored: a mark this process's Revoke still has in flight
		// keeps its own time, which that Revoke corrects (Put).
		remade := m.remade(r)
		tell := m.stored(r) || remade || m.gainedFlag(r)
		if !m.Holds(r.Kind, r.Key) {
			m.Set(r, true)
			tell = true
		}
		if tell && on != nil {
			on(MarkChange{Revocation: r, Standing: true, Reloaded: true})
		}
	}
	for _, r := range m.All() {
		if !stored[[2]string{r.Kind, r.Key}] && !m.unwrittenHeld(r.Kind, r.Key) {
			m.Set(r, false)
			if on != nil {
				on(MarkChange{Revocation: r, Reloaded: true})
			}
		}
	}
	return rev, nil
}

// FollowMarks keeps m current from feed after `from` until ctx ends, and
// returns ctx's error then (plan 7e, Ruling 5). Each put and lift is
// applied to m and told to on, a put making its mark the store's (no
// longer unwritten, and told Standing if it was Unrecorded); one that
// changes nothing (a put of a mark
// standing, a lift of one that does not) tells nothing. A compacted watch
// tells rescanned, then loads the marks again (LoadMarks), telling on
// only of the difference, and goes on from the later of the load's
// revision and the last change delivered or progress told; a rescanned
// that fails is a watch that failed, and nothing is loaded. A watch that
// fails is tried
// again every second, from the last change delivered or the last progress
// the watch told (final review 7e-1 I-1): watched again from where the
// follow began, a put whose lift came after would stand again for a
// moment, and close the held connections of a principal already let back
// in. up and logf are as crypt.FollowContexts's, each stop said and the
// first delivery after one said as following the store again. A from of 0
// is a feed never read: it loads first, as after a compaction, trying again
// every second (plan 11a).
func FollowMarks(ctx context.Context, feed MarkFeed, m *Marks, from uint64, on func(MarkChange),
	up func(bool), rescanned func() error, logf func(string, ...any)) error {
	failing := false
	// The floor W (Marks.ConfirmedRevision) is raised here alone, from what
	// this feed delivered: a load of it (from, when not 0, is one), an event
	// once applied, a progress notification. Not from a LoadMarks a caller
	// ran on another feed, a snapshot's, whose revision says nothing of the
	// directory's events. An event's own revision, not its watch response's
	// header: etcd sends a watcher catching up its events in batches, each
	// under the store's current revision, so a header can be above an event
	// still to come.
	m.confirm(from)
	// delivered is a change or progress the watch told: after a stop, the
	// feed follows the store again (final review 7e-1 I-2).
	delivered := func(rev uint64) {
		from = max(from, rev)
		if failing {
			logf("store: the marks feed follows the store again")
			failing = false
		}
	}
	for from == 0 {
		err := rescanned()
		if err == nil {
			var rev uint64
			if rev, err = LoadMarks(ctx, feed, m, on); err == nil {
				m.confirm(rev)
				from = max(rev, 1)
				if failing {
					logf("store: the marks feed loaded the marks; it follows the store again")
					failing = false
				}
				break
			}
		}
		up(false)
		if !failing {
			logf("store: the marks feed cannot load the marks (%v); trying again every second", err)
			failing = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	for {
		up(true)
		err := feed.WatchRevocations(ctx, from, func(r Revocation, lifted bool, rev uint64) {
			delivered(rev)
			defer m.confirm(rev) // once applied, and told
			if !lifted && m.stored(r) {
				if on != nil {
					on(MarkChange{Revocation: r, Standing: true})
				}
				return
			}
			if !lifted && m.gainedFlag(r) {
				if on != nil {
					on(MarkChange{Revocation: r, Standing: true})
				}
				return
			}
			if m.Holds(r.Kind, r.Key) == !lifted {
				return
			}
			m.Set(r, !lifted)
			if on != nil {
				on(MarkChange{Revocation: r, Standing: !lifted})
			}
		}, func(rev uint64) { delivered(rev); m.confirm(rev) })
		up(false)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrCompacted) {
			if !failing { // once per run of failures, as the stop (re-review 2 M-11)
				logf("store: the marks feed's revision was compacted; loading the marks again")
			}
			// A hook that fails refuses the reload (re-review 1 C-2):
			// port49d's puts back the marks an etcd restore lost, and a
			// reload without them would lift each for good. It is a failed
			// watch, tried again in a second.
			if herr := rescanned(); herr != nil {
				err = herr
			} else if rev, lerr := LoadMarks(ctx, feed, m, on); lerr == nil {
				m.confirm(rev)
				from = max(from, rev)
				continue
			} else {
				err = lerr
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		if !failing {
			logf("store: the marks feed stopped (%v); trying again every second", err)
			failing = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
