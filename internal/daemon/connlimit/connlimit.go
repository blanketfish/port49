// Package connlimit bounds the connections a plain listener holds, for the
// ports that answer probes and people on the same address as an attacker:
// the metrics ports of port49d and port49-broker, and port49-inventory's.
//
// Each address may hold PerAddr connections, and the listener Total in all.
// When the total is full, a connection from an address that holds fewer than
// the busiest address takes the place of that address's oldest silent one,
// so many addresses cannot keep out an address that holds nothing. An address
// at its share, or holding as many as the busiest, gives up its own oldest
// silent connection for its new one, and nobody else's: a probe from a node
// that also holds a scrape's idle connection is answered, and one address
// cannot push another's connections out.
package connlimit

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/panicsafe"
)

// Limits are the bounds of one listener.
type Limits struct {
	PerAddr int
	Total   int
}

// Metrics are the bounds of a metrics port: 16 connections per address and
// 256 in all. A scraper holds one or two.
var Metrics = Limits{PerAddr: 16, Total: 256}

// Reason says why a connection was closed by the limits.
type Reason int

const (
	// PerAddress: the address held PerAddr connections, or as many as the
	// busiest with the total full, and its oldest silent connection was
	// closed for its new one.
	PerAddress Reason = iota
	// Evicted: the total was full, and this connection was the busiest
	// address's oldest silent one, closed to make room for a new address.
	Evicted
	// Full: the total was full and nothing could be closed for the new
	// connection, so it was refused.
	Full
)

func (r Reason) String() string {
	switch r {
	case PerAddress:
		return "per_address"
	case Evicted:
		return "evicted"
	}
	return "full"
}

// Listener is a net.Listener that holds the limits.
type Listener struct {
	net.Listener
	lim      Limits
	onRefuse func(Reason)

	seq atomic.Uint64 // the order of reads, to tell the oldest silent connection

	mu    sync.Mutex
	conns map[*conn]struct{}
	per   map[netip.Addr]int
}

// New limits ln. onRefuse, when set, is told of every connection the limits
// close, from the accept loop; it must not block.
func New(ln net.Listener, l Limits, onRefuse func(Reason)) *Listener {
	return &Listener{Listener: ln, lim: l, onRefuse: onRefuse, conns: map[*conn]struct{}{}, per: map[netip.Addr]int{}}
}

// Held is how many connections the listener holds now.
func (l *Listener) Held() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.conns)
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		wc, victim, why, ok := l.admit(c)
		if victim != nil {
			victim.Conn.Close()
			l.say(why)
		}
		if ok {
			return wc, nil
		}
		c.Close()
		l.say(why)
	}
}

func (l *Listener) say(r Reason) {
	if l.onRefuse != nil {
		l.onRefuse(r)
	}
}

// admit takes c in, or says why not. A connection it removed to make room is
// returned, to be closed outside the lock, with the reason it was closed: the
// newcomer's address held its share, or as many as the busiest address, and
// gave up its own oldest silent connection (PerAddress), or the busiest
// address's oldest was closed for a newcomer who holds fewer (Evicted). No
// connection is closed for another address's newcomer unless that address
// holds more.
func (l *Listener) admit(c net.Conn) (*conn, *conn, Reason, bool) {
	src := addrOf(c)
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.per[src]
	var victim *conn
	why := Evicted
	if full := len(l.conns) >= l.lim.Total; full || n >= l.lim.PerAddr {
		if full {
			victim = l.oldestOfBusiest()
		}
		// The new connection would leave src with n+1 and the victim's
		// address with one less: that is fair only if src holds fewer.
		if n >= l.lim.PerAddr || victim == nil || l.per[victim.src] <= n {
			// src has its share, or as many as the busiest: it gives up
			// its own oldest silent connection, and nobody else's.
			why = PerAddress
			if victim = l.oldestOf(src); victim == nil {
				return nil, nil, Full, false
			}
		}
		l.removeLocked(victim)
	}
	wc := &conn{Conn: c, src: src, l: l}
	wc.stamp.Store(l.seq.Add(1))
	l.conns[wc] = struct{}{}
	l.per[src]++
	return wc, victim, why, true
}

func (l *Listener) oldestOf(src netip.Addr) *conn {
	var best *conn
	for c := range l.conns {
		if c.src == src && (best == nil || c.before(best)) {
			best = c
		}
	}
	return best
}

// oldestOfBusiest is the connection, of the address holding most, that was
// last read longest ago. The table has at most Total entries.
func (l *Listener) oldestOfBusiest() *conn {
	var best *conn
	for c := range l.conns {
		switch {
		case best == nil,
			l.per[c.src] > l.per[best.src],
			l.per[c.src] == l.per[best.src] && c.before(best):
			best = c
		}
	}
	return best
}

func (l *Listener) removeLocked(c *conn) {
	if _, ok := l.conns[c]; !ok {
		return
	}
	delete(l.conns, c)
	if l.per[c.src]--; l.per[c.src] <= 0 {
		delete(l.per, c.src)
	}
}

func addrOf(c net.Conn) netip.Addr {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Addr{} // not an IP peer: all such share one count
	}
	return ap.Addr().Unmap()
}

type conn struct {
	net.Conn
	src   netip.Addr
	l     *Listener
	stamp atomic.Uint64
	busy  atomic.Bool // a request on it is being answered (Server's ConnState)
}

// before reports whether c is closed before o: one that waits before one that
// is being answered, then the one read longest ago.
func (c *conn) before(o *conn) bool {
	if cb, ob := c.busy.Load(), o.busy.Load(); cb != ob {
		return ob
	}
	return c.stamp.Load() < o.stamp.Load()
}

func (c *conn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.stamp.Store(c.l.seq.Add(1))
	}
	return n, err
}

// NetConn is the connection underneath, as net/http and crypto/tls ask.
func (c *conn) NetConn() net.Conn { return c.Conn }

func (c *conn) Close() error {
	c.l.mu.Lock()
	c.l.removeLocked(c)
	c.l.mu.Unlock()
	return c.Conn.Close()
}

// NewRefusals is port49_connections_refused_total{listener,reason}:
// the connections a listener's limits closed. The listener is the port
// (metrics, inventory_api, inventory_webhook), never an address
// or a device.
func NewRefusals() *prometheus.CounterVec {
	return prometheus.NewCounterVec(prometheus.CounterOpts{Name: "port49_connections_refused_total",
		Help: "Connections closed because a listener's limits were reached, by listener and reason: per_address (an address held its share: on a metrics port its oldest silent connection was closed for its new one, on the inventory's listeners the new connection was closed), evicted (the busiest address's oldest silent connection, closed for a new address) or full (nothing could be closed for the new connection)."},
		[]string{"listener", "reason"})
}

// Count is the onRefuse of a listener that counts into v, with its series
// there from the start.
func Count(v *prometheus.CounterVec, listener string) func(Reason) {
	for _, r := range []Reason{PerAddress, Evicted, Full} {
		v.WithLabelValues(listener, r.String())
	}
	return func(r Reason) { v.WithLabelValues(listener, r.String()).Inc() }
}

// What a server on such a port sets beside the limits: a client that has not
// finished its request line and headers in HeaderTimeout is closed, and a
// connection that has answered and is idle for IdleTimeout is closed.
const (
	HeaderTimeout = 10 * time.Second
	IdleTimeout   = 60 * time.Second
)

// Server is the http.Server of a metrics port: h behind those two timeouts,
// and behind panicsafe.Wrap, so a panic in one request never ends the program
// (no caller can forget it). Serve it on New(ln, Metrics, ...).
func Server(h http.Handler, errLog *log.Logger) *http.Server {
	return &http.Server{Handler: panicsafe.Wrap(h, errLog), ReadHeaderTimeout: HeaderTimeout, IdleTimeout: IdleTimeout, ErrorLog: errLog,
		ConnState: func(c net.Conn, s http.ConnState) {
			if lc, ok := c.(*conn); ok {
				lc.busy.Store(s == http.StateActive)
			}
		}}
}

// OpenFiles is RLIMIT_NOFILE's soft limit, which the Go runtime raises to the
// hard limit at start; 0 when it cannot be read.
func OpenFiles() uint64 {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0
	}
	return uint64(rl.Cur)
}

// MetricsFor is the limits of a metrics port under nofile open files: 16 per
// address, and a sixteenth of the files in all, between 64 and 256.
func MetricsFor(nofile uint64) Limits {
	if nofile == 0 {
		return Metrics
	}
	return Limits{PerAddr: Metrics.PerAddr, Total: int(min(max(nofile/16, 64), uint64(Metrics.Total)))}
}
