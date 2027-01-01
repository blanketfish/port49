// Package limits implements the per-source listener limits of design §11.
// Limits are per source before they are global, so one device cannot deny
// service to the fleet. Nothing here ever locks an account.
package limits

import (
	"net/netip"
	"sync"
	"time"
)

type Config struct {
	MaxConnectionsPerDevice int
	MaxConnections          int // the global cap; 0 sizes it from the open-file limit at start (decision 53 ruling 8)
	IdleTimeout             time.Duration
	MalformedBackoffBase    time.Duration
	MalformedBackoffMax     time.Duration
	MalformedWindow         time.Duration // a source's malformed-strike count resets when no strike has arrived within the window
	AuthFailureDelayBase    time.Duration
	AuthFailureDelayMax     time.Duration
	AuthFailureWindow       time.Duration
}

type failure struct {
	count    int
	last     time.Time
	standing bool // the last decline was DeclineStanding's
}

// maxEntries bounds each of the three maps below: the sources with strikes,
// the sources with a decline window, and the (device, user) pairs with failed
// logins. 131,072 entries are about 12 MB a map, far above the devices of any
// fleet, so a listed device never meets the bound, and small enough that a
// flood of new addresses (an IPv6 neighbour has 2^64) costs a fixed amount of
// memory, not what the flood sends. A source past the bound takes the place of
// an old one; it is never refused for it.
const maxEntries = 1 << 17

// sweepBudget is how many entries one write looks at for an expired one; an
// eviction samples an eighth of that as well. The lock a device's new
// connection waits on is never held for more work than that, whatever the
// size of the maps.
const sweepBudget = 64

type Limiter struct {
	max      int // entries a map may hold; maxEntries unless a test sets it
	scanned  int // entries the last sweeps looked at, for the test that bounds a write's work
	cfg      Config
	now      func() time.Time
	mu       sync.Mutex
	open     map[netip.Addr]int
	bad      map[netip.Addr]failure // malformed strikes per source
	declined map[netip.Addr]failure // declines per source (Decline): not strikes, a window of their own
	auth     map[string]failure     // key: nas + "\x00" + username
	// strangers is the strikes of sources the inventory does not name, in a
	// table of its own so that a flood of new addresses fills only it:
	// maxStrangers addresses, and at most maxPerNet in one IPv6 /64 (nets
	// counts them). swept is when a full table was last swept by time.
	strangers map[netip.Addr]failure
	nets      map[netip.Addr]int
	swept     time.Time
	sweeps    int // sweeps of the stranger table, for the test that bounds how often
	writes    int // incremented on every Malformed/Decline/AuthFailure; only a test reads it
}

func New(c Config, now func() time.Time) *Limiter {
	return &Limiter{max: maxEntries, cfg: c, now: now, open: map[netip.Addr]int{}, bad: map[netip.Addr]failure{},
		declined: map[netip.Addr]failure{}, auth: map[string]failure{},
		strangers: map[netip.Addr]failure{}, nets: map[netip.Addr]int{}}
}

// Acquire takes a connection slot for src. ok is false when the per-NAS cap is
// reached; the caller refuses only that connection.
func (l *Limiter) Acquire(src netip.Addr) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[src] >= l.cfg.MaxConnectionsPerDevice {
		return nil, false
	}
	l.open[src]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.open[src]--
			if l.open[src] == 0 {
				delete(l.open, src)
			}
			l.mu.Unlock()
		})
	}, true
}

// Malformed records a malformed packet from src and returns how long to hold
// the connection before closing it: base * 2^(strikes-1), capped. Counts reset
// after MalformedWindow elapses with no new strikes.
func (l *Limiter) Malformed(src netip.Addr) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return backoff(l.cfg.MalformedBackoffBase, l.cfg.MalformedBackoffMax, l.countLocked(l.bad, src))
}

// MalformedWindow is how long a strike is kept.
func (l *Limiter) MalformedWindow() time.Duration { return l.cfg.MalformedWindow }

// Holding reports whether src is inside the backoff its last strike earned:
// port49d refuses such a source at Accept, at once, rather than hold one of
// its connections silent (L28 branch H).
func (l *Limiter) Holding(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inWindowLocked(l.bad, src) || l.inWindowLocked(l.strangers, src)
}

// Decline records that port49d declined a packet from src through no fault
// of the source's: admission refuses its device, the device is quarantined,
// or a reload refused or removed it. It opens a window, on the strike's
// schedule, in which the source's next connections are refused at Accept
// before the device writes (spec §10, "A declined source is refused at
// Accept"; §15 L31). It is not a strike: Holding and Malformed never see it.
func (l *Limiter) Decline(src netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.countLocked(l.declined, src)
	f := l.declined[src]
	f.standing = false
	l.declined[src] = f
}

// DeclineStanding is Decline for a refusal on the RFC 9887 listener that
// nothing at Accept can see has ended: a certificate status that could not
// be established, or a server name not in server_names (spec §13 decision 50
// rulings 8 and 10). The same window on the same schedule, marked, so the
// listener keeps it in force at the next Accept, before any TLS byte, rather
// than dropping it because the device is still admitted. Only the handshake
// the window exists to spare could tell, so each device costs at most one
// full handshake per window.
func (l *Limiter) DeclineStanding(src netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.countLocked(l.declined, src)
	f := l.declined[src]
	f.standing = true
	l.declined[src] = f
}

// DeclinedStanding reports whether src is inside a window DeclineStanding
// opened last.
func (l *Limiter) DeclinedStanding(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inWindowLocked(l.declined, src) && l.declined[src].standing
}

// Declined reports whether src is inside the window its last decline opened.
// The caller refuses the connection only while port49d still declines src,
// and otherwise calls Undecline: a window never outlasts its reason.
func (l *Limiter) Declined(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inWindowLocked(l.declined, src)
}

// Undecline drops src's decline window and count, for a source port49d no
// longer declines: a reload admitted it again, or its quarantine ended.
func (l *Limiter) Undecline(src netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.declined, src)
}

// countLocked counts one more event from src in m and returns the count,
// which starts over once MalformedWindow has passed with none. A write looks
// at a bounded number of entries for an expired one, and at a full map makes
// room by replacing an old entry, so it never takes longer than that and the
// map never outgrows maxEntries.
func (l *Limiter) countLocked(m map[netip.Addr]failure, src netip.Addr) int {
	now := l.now()
	l.sweepAddrs(m, now)
	f, have := m[src]
	if !have {
		l.makeRoomLocked(m)
	}
	if l.cfg.MalformedWindow > 0 && now.Sub(f.last) > l.cfg.MalformedWindow {
		f.count = 0
	}
	f.count++
	f.last = now
	m[src] = f
	l.writes++
	return f.count
}

// makeRoomLocked, before a new key is added to a map that is full, drops the
// oldest of a few entries it samples.
func (l *Limiter) makeRoomLocked(m map[netip.Addr]failure) {
	if len(m) < l.max {
		return
	}
	var oldest netip.Addr
	var at time.Time
	n := 0
	for k, f := range m {
		l.scanned++
		if n == 0 || f.last.Before(at) {
			oldest, at = k, f.last
		}
		if n++; n >= sweepBudget/8 {
			break
		}
	}
	delete(m, oldest)
}

// inWindowLocked reports whether src's last event in m is younger than the
// backoff its count earns.
func (l *Limiter) inWindowLocked(m map[netip.Addr]failure, src netip.Addr) bool {
	f, ok := m[src]
	if !ok || f.count == 0 {
		return false
	}
	return l.now().Before(f.last.Add(backoff(l.cfg.MalformedBackoffBase, l.cfg.MalformedBackoffMax, f.count)))
}

// AuthFailure records a failed authentication for (nas, username) and returns
// the delay to apply before the FAIL reply. Counts reset after the window.
func (l *Limiter) AuthFailure(nas, username string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := nas + "\x00" + username
	now := l.now()
	l.sweepAuth(now)
	f, have := l.auth[k]
	if !have {
		if len(l.auth) >= l.max {
			// No room for a key that is new: the longest delay, never kept.
			// That is the safe side for a guess, and a key already kept goes
			// on counting.
			return l.cfg.AuthFailureDelayMax
		}
	}
	if l.cfg.AuthFailureWindow > 0 && now.Sub(f.last) > l.cfg.AuthFailureWindow {
		f.count = 0
	}
	f.count++
	f.last = now
	l.auth[k] = f
	l.writes++
	return backoff(l.cfg.AuthFailureDelayBase, l.cfg.AuthFailureDelayMax, f.count)
}

// sweepLocked looks at a bounded number of entries of each map and deletes
// the expired ones. Only tests call it: a write sweeps the map it wrote with
// sweepAddrs or sweepAuth, so every write clears some, and none holds the
// lock for long.
func (l *Limiter) sweepLocked(now time.Time) {
	l.sweepAddrs(l.bad, now)
	l.sweepAddrs(l.declined, now)
	l.sweepAuth(now)
}

// sweepAddrs deletes the expired entries among the first sweepBudget a range
// over m yields; a range starts at a random place, so successive calls cover
// the whole map.
func (l *Limiter) sweepAddrs(m map[netip.Addr]failure, now time.Time) {
	if l.cfg.MalformedWindow <= 0 {
		return
	}
	n := 0
	for k, f := range m {
		if n++; n > sweepBudget {
			break
		}
		l.scanned++
		if now.Sub(f.last) > l.cfg.MalformedWindow {
			delete(m, k)
		}
	}
}

func (l *Limiter) sweepAuth(now time.Time) {
	if l.cfg.AuthFailureWindow <= 0 {
		return
	}
	n := 0
	for k, f := range l.auth {
		if n++; n > sweepBudget {
			break
		}
		l.scanned++
		if now.Sub(f.last) > l.cfg.AuthFailureWindow {
			delete(l.auth, k)
		}
	}
}

func backoff(base, max time.Duration, n int) time.Duration {
	d := base
	for i := 1; i < n; i++ {
		d *= 2
		if d >= max {
			return max
		}
	}
	if d > max {
		return max
	}
	return d
}

const (
	// maxStrangers is how many addresses the inventory does not name the
	// limiter keeps a strike for, and maxPerNet how many of them may share one
	// IPv6 /64 (a share: the /64 is never the key, so one noisy new device does
	// not hide the other new devices of its network). An IPv6 neighbour has 2^64
	// addresses; an address that does not fit is reset at Accept without a
	// record, so a flood costs a fixed amount of memory and of log.
	maxStrangers = 16384
	maxPerNet    = 256
	// strangerSweepEvery is the least time between two sweeps of a full table.
	strangerSweepEvery = 10 * time.Second
)

// Strike is what Stranger did.
type Strike int

const (
	// StrikeNew: a strike was counted; the caller writes the record.
	StrikeNew Strike = iota
	// StrikeAgain: the address is inside the back-off of its last strike, so
	// this connection, open before that strike, adds none and no record.
	StrikeAgain
	// StrikeFull: the table has no room for the address; nothing was counted.
	StrikeFull
)

func net64(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() || a.Is4In6() {
		return a, false
	}
	p, err := a.WithZone("").Prefix(64)
	if err != nil {
		return a, false
	}
	return p.Addr(), true
}

func (l *Limiter) strangerFitsLocked(src netip.Addr) bool {
	if _, ok := l.strangers[src]; ok {
		return true
	}
	if len(l.strangers) >= maxStrangers {
		return false
	}
	n, v6 := net64(src)
	return !v6 || l.nets[n] < maxPerNet
}

// StrangerFits reports whether a source the inventory does not name can be
// counted: it is already, or there is room. A full table is swept by time
// here, at most every 10 s, because a table that refuses at Accept gets no
// strike to sweep it and would stay full for ever.
func (l *Limiter) StrangerFits(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.strangerFitsLocked(src) {
		return true
	}
	if now := l.now(); now.Sub(l.swept) >= strangerSweepEvery || now.Before(l.swept) {
		l.sweepStrangersLocked(now)
	}
	return l.strangerFitsLocked(src)
}

// Stranger strikes a source the inventory does not name.
func (l *Limiter) Stranger(src netip.Addr) Strike {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inWindowLocked(l.strangers, src) {
		return StrikeAgain
	}
	now := l.now()
	f, have := l.strangers[src]
	if !have {
		if !l.strangerFitsLocked(src) {
			return StrikeFull
		}
		if n, v6 := net64(src); v6 {
			l.nets[n]++
		}
	}
	if l.cfg.MalformedWindow > 0 && now.Sub(f.last) > l.cfg.MalformedWindow {
		f.count = 0
	}
	f.count++
	f.last = now
	l.strangers[src] = f
	return StrikeNew
}

// sweepStrangersLocked deletes every expired entry of the table, which holds
// at most maxStrangers: a bounded amount of work, done at most every 10 s.
func (l *Limiter) sweepStrangersLocked(now time.Time) {
	l.swept = now
	l.sweeps++
	if l.cfg.MalformedWindow <= 0 {
		return
	}
	for src, f := range l.strangers {
		if now.Sub(f.last) > l.cfg.MalformedWindow {
			delete(l.strangers, src)
			if n, v6 := net64(src); v6 {
				if l.nets[n]--; l.nets[n] <= 0 {
					delete(l.nets, n)
				}
			}
		}
	}
}
