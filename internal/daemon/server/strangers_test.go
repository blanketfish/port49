package server

import (
	"context"
	"io"
	stdlog "log"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/daemon/limits"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// The pool for sources the inventory does not admit is a sixteenth of the
// cap, and never fewer than 32.
func TestTheStrangerPoolIsASixteenthOfTheCapAtLeast32(t *testing.T) {
	for _, c := range []struct{ cap, want int }{{1, 32}, {64, 32}, {512, 32}, {1024, 64}, {64512, 4032}} {
		if got := StrangerSlots(c.cap); got != c.want {
			t.Errorf("StrangerSlots(%d) = %d, want %d", c.cap, got, c.want)
		}
		if got := NewSlots(c.cap, time.Now).StrangerCap(); got != c.want {
			t.Errorf("NewSlots(%d).StrangerCap() = %d, want %d", c.cap, got, c.want)
		}
	}
}

// A stranger's slot is taken in its own pool and leaves the shared one
// alone, and releasing it twice frees one.
func TestAStrangerTakesNoSharedSlot(t *testing.T) {
	s := NewSlots(2, time.Now)
	a := netip.MustParseAddr("192.0.2.1")
	rel, ok := s.TryAcquireStranger(a)
	if !ok || s.InUse() != 0 || s.StrangersInUse() != 1 {
		t.Fatalf("ok %v, shared %d, strangers %d", ok, s.InUse(), s.StrangersInUse())
	}
	rel()
	rel()
	if s.StrangersInUse() != 0 {
		t.Fatalf("%d strangers held after a double release", s.StrangersInUse())
	}
	var none *Slots
	if r, ok := none.TryAcquireStranger(a); !ok {
		t.Fatal("a nil Slots is no cap")
	} else {
		r()
	}
}

// A full stranger pool says no and counts nothing as a strike: the shed line
// is said at once with the number and the busiest address, then once a minute.
func TestTheStrangerShedLineNamesTheNumberAndTheBusiestAddress(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := NewSlots(1, func() time.Time { return now })
	s.sc = make(chan struct{}, 5) // a small pool, for the test
	busy, other := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.1")
	for _, a := range []netip.Addr{busy, busy, busy, other, other} {
		if _, ok := s.TryAcquireStranger(a); !ok {
			t.Fatal("the pool was full too early")
		}
	}
	if _, ok := s.TryAcquireStranger(other); ok {
		t.Fatal("a full stranger pool gave a slot")
	}
	line := s.ShedStranger()
	for _, want := range []string{"192.0.2.9", "3 of them", "all 5 places", "not in the inventory"} {
		if !strings.Contains(line, want) {
			t.Fatalf("the first line lacks %q: %q", want, line)
		}
	}
	now = now.Add(30 * time.Second)
	if l := s.ShedStranger(); l != "" {
		t.Fatalf("a second line inside the minute: %q", l)
	}
	now = now.Add(31 * time.Second)
	if l := s.ShedStranger(); !strings.Contains(l, "2 connections") || !strings.Contains(l, "192.0.2.9") {
		t.Fatalf("the minute's line: %q", l)
	}
}

func strangerDialer(last byte) *net.Dialer {
	return &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, last)}, Timeout: 5 * time.Second}
}

// Sources the inventory does not admit hold a pool of their own. When it is
// full the next one is reset at Accept under an event of its own, with no
// record and no strike; the listed device is served throughout, on the
// shared pool, and a connection that only connects stays quiet.
func TestStrangersFillTheirOwnPoolAndNeverTheDevices(t *testing.T) {
	var log syncBuffer
	var said syncBuffer
	defer func(w io.Writer) { stdlog.SetOutput(w) }(stdlog.Writer())
	stdlog.SetOutput(&said)
	st := memory.New(time.Now)
	if _, err := st.PutToken(context.Background(), store.TokenKey{NAS: "leaf-01", Username: "alice"},
		store.Token{ID: "e2e", Secret: []byte("p49_e2e"), Kind: store.KindLogin, Principal: "user:alice@example.com",
			ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	slots := NewSlots(1, time.Now) // one shared slot: the device's alone
	slots.sc = make(chan struct{}, 3)
	ts := newTestServerWith(t, &log, st, nil, func(d *Deps) { d.Slots = slots; d.Limits = slowBackoff() })
	var held []net.Conn
	for i := byte(2); i < 5; i++ { // three addresses the inventory does not name, silent
		c, err := strangerDialer(i).Dial("tcp", ts.addr)
		if err != nil {
			t.Skipf("cannot source from 127.0.0.%d on this host: %v", i, err)
		}
		t.Cleanup(func() { c.Close() })
		held = append(held, c)
	}
	if !waitFor(t, func() bool { return slots.StrangersInUse() == 3 }) {
		t.Fatalf("%d strangers hold a slot, want 3", slots.StrangersInUse())
	}
	if slots.InUse() != 0 {
		t.Fatalf("strangers hold %d shared slots", slots.InUse())
	}
	// The pool is full: the next stranger is reset at Accept.
	refusedAtAccept(t, strangerDialer(5), ts.addr)
	if got := testutil.ToFloat64(ts.metrics.ConnectionEvents.WithLabelValues("unadmitted_shed")); got != 1 {
		t.Fatalf("unadmitted_shed = %v, want 1", got)
	}
	if got := testutil.ToFloat64(ts.metrics.ConnectionsShed.WithLabelValues("global_cap")); got != 0 {
		t.Fatalf("a stranger counted as global_cap shed: %v", got)
	}
	if !strings.Contains(said.String(), "127.0.0.") || !strings.Contains(said.String(), "not in the inventory") {
		t.Fatalf("no line naming the busiest address:\n%s", said.String())
	}
	// No record, no strike: the shed address connects again once there is room.
	if log.contains("unadmitted_source") {
		t.Fatalf("a shed or a silent connection left a record:\n%s", log.String())
	}
	if ts.limits.Holding(netip.MustParseAddr("127.0.0.5")) {
		t.Fatal("a shed connection was a strike")
	}
	// The listed device logs in while the stranger pool is full.
	dev := dial(t, ts.addr, []byte("k2"))
	dev.send(t, wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
		Service: wire.AuthenServiceLogin, User: []byte("alice"), Data: []byte("p49_e2e")}.Encode(), 0)
	dev.recv(t)
	// A stranger that only connects and goes leaves nothing behind.
	held[0].Close()
	if !waitFor(t, func() bool { return slots.StrangersInUse() == 2 }) {
		t.Fatal("a closed stranger kept its slot")
	}
	c, err := strangerDialer(5).Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if !waitFor(t, func() bool { return slots.StrangersInUse() == 2 }) {
		t.Fatalf("a health check kept a slot: %d", slots.StrangersInUse())
	}
	if log.contains("unadmitted_source") || ts.limits.Holding(netip.MustParseAddr("127.0.0.5")) {
		t.Fatalf("a connection that sent nothing left a record or a strike:\n%s", log.String())
	}
}

// Both listeners use the pool in Deps: a stranger on each fills one pool.
func TestTwoListenersShareTheStrangerPool(t *testing.T) {
	var log syncBuffer
	slots := NewSlots(4, time.Now)
	slots.sc = make(chan struct{}, 2)
	var deps Deps
	ts := newTestServerWith(t, &log, memory.New(time.Now), nil, func(d *Deps) { d.Slots = slots; deps = *d })
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() { defer close(served); Serve(ctx, ln2, deps) }()
	t.Cleanup(func() { cancel(); <-served })
	for i, addr := range []string{ts.addr, ln2.Addr().String()} {
		c, err := strangerDialer(byte(2+i)).Dial("tcp", addr)
		if err != nil {
			t.Skipf("cannot source from 127.0.0.%d: %v", 2+i, err)
		}
		t.Cleanup(func() { c.Close() })
	}
	if !waitFor(t, func() bool { return slots.StrangersInUse() == 2 }) {
		t.Fatalf("%d strangers hold a slot across two listeners", slots.StrangersInUse())
	}
	refusedAtAccept(t, strangerDialer(4), ts.addr)
	refusedAtAccept(t, strangerDialer(4), ln2.Addr().String())
}

// On the TLS listener an address the inventory does not name takes a place
// from the same pool. With the pool full it is reset at Accept as a stranger
// is on port 49: counted, with no record and no strike; with room, it gets
// the record and the strike it has always got.
func TestTheTLSListenerUsesTheStrangerPool(t *testing.T) {
	slots := NewSlots(4, time.Now)
	slots.sc = make(chan struct{}, 1)
	log := &syncBuffer{}
	f := newTLSFixture(t, log, func(d *Deps, _ *tlsFixture) { d.Limits = slowBackoff(); d.Slots = slots })
	f.admit.swap(t) // 127.0.0.1 is not in the inventory
	release, ok := slots.TryAcquireStranger(netip.MustParseAddr("192.0.2.1"))
	if !ok {
		t.Fatal("no place in a pool of one")
	}
	acceptRefused(t, f.ts.addr)
	if !waitFor(t, func() bool {
		return testutil.ToFloat64(f.ts.metrics.ConnectionEvents.WithLabelValues("unadmitted_shed")) == 1
	}) {
		t.Fatal("the full pool did not shed the stranger on the TLS listener")
	}
	if log.contains("unadmitted_source") || f.ts.limits.Holding(loopback) {
		t.Fatalf("a shed stranger left a record or a strike: %s", log.String())
	}
	release()
	acceptRefused(t, f.ts.addr)
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"unadmitted_source"`) }) {
		t.Fatalf("with room the stranger got no record: %s", log.String())
	}
	if !f.ts.limits.Holding(loopback) {
		t.Fatal("with room the stranger was not struck")
	}
}

// fillStrangerTable puts a full table of addresses the inventory does not name
// in l, from 2001:db8 addresses that no test dials from.
func fillStrangerTable(t *testing.T, l interface {
	StrangerFits(netip.Addr) bool
	Stranger(netip.Addr) limits.Strike
}) {
	t.Helper()
	for i := uint64(0); ; i++ {
		var b [16]byte
		b[0], b[1], b[2], b[3] = 0x20, 0x01, 0x0d, 0xb8
		b[4], b[5], b[6], b[7] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i) // a /64 of its own each
		a := netip.AddrFrom16(b)
		if !l.StrangerFits(a) {
			return
		}
		l.Stranger(a)
		if i > 100_000 {
			t.Fatal("the table never filled")
		}
	}
}

// When the table of strikes for addresses the inventory does not name is
// full, a new such address is reset at Accept, counted, with no record and no
// strike, and one line says so in plain words. The listed device is served.
func TestAFullStrangerTableResetsAtAcceptWithoutARecord(t *testing.T) {
	var log, said syncBuffer
	defer func(w io.Writer) { stdlog.SetOutput(w) }(stdlog.Writer())
	stdlog.SetOutput(&said)
	st := memory.New(time.Now)
	if _, err := st.PutToken(context.Background(), store.TokenKey{NAS: "leaf-01", Username: "alice"},
		store.Token{ID: "e2e", Secret: []byte("p49_e2e"), Kind: store.KindLogin, Principal: "user:alice@example.com",
			ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	lim := slowBackoff()
	fillStrangerTable(t, lim)
	ts := newTestServerWith(t, &log, st, nil, func(d *Deps) { d.Limits = lim; d.Slots = NewSlots(100, time.Now) })
	c, err := strangerDialer(2).Dial("tcp", ts.addr)
	if err != nil {
		t.Skipf("cannot source from 127.0.0.2 on this host: %v", err)
	}
	c.Close()
	refusedAtAccept(t, strangerDialer(2), ts.addr)
	if !waitFor(t, func() bool {
		return testutil.ToFloat64(ts.metrics.ConnectionEvents.WithLabelValues("unadmitted_shed")) >= 1
	}) {
		t.Fatal("the full table did not reset the new address, or did not count it")
	}
	if log.contains("unadmitted_source") {
		t.Fatalf("an address that did not fit wrote a record: %s", log.String())
	}
	if lim.Holding(netip.MustParseAddr("127.0.0.2")) {
		t.Fatal("an address that did not fit was struck")
	}
	if !waitFor(t, func() bool { return said.contains("without a record") }) {
		t.Fatalf("no line said:\n%s", said.String())
	}
	for _, want := range []string{"without a record", "inventory", "read", "device"} {
		if !strings.Contains(said.String(), want) {
			t.Fatalf("the line lacks %q:\n%s", want, said.String())
		}
	}
	dev := dial(t, ts.addr, []byte("k2"))
	dev.send(t, wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
		Service: wire.AuthenServiceLogin, User: []byte("alice"), Data: []byte("p49_e2e")}.Encode(), 0)
	dev.recv(t)
}

// Two connections from one address that are both open when it is struck give
// one record: the second is reset with none.
func TestOneRecordPerBackoffForAnUnlistedAddress(t *testing.T) {
	var log syncBuffer
	ts := newTestServerWith(t, &log, memory.New(time.Now), nil, func(d *Deps) { d.Limits = slowBackoff() })
	var cs []*client
	for i := 0; i < 2; i++ {
		conn, err := strangerDialer(2).Dial("tcp", ts.addr)
		if err != nil {
			t.Skipf("cannot source from 127.0.0.2 on this host: %v", err)
		}
		t.Cleanup(func() { conn.Close() })
		cs = append(cs, &client{conn: conn, key: []byte("k2"), sid: 7, seq: 1})
	}
	for _, c := range cs {
		c.send(t, wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
			Service: wire.AuthenServiceLogin, User: []byte("alice"), Data: []byte("p49_e2e")}.Encode(), 0)
	}
	for _, c := range cs {
		c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		c.conn.Read(make([]byte, 1)) // reset: the server is done with it
	}
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"unadmitted_source"`) }) {
		t.Fatalf("no record: %s", log.String())
	}
	if n := strings.Count(log.String(), `"diagnosis":"unadmitted_source"`); n != 1 {
		t.Fatalf("%d records for one back-off, want 1:\n%s", n, log.String())
	}
}

// A device that is listed but refused (no key) is not a stranger: it keeps
// the shared pool and today's records, so a flood of strangers never costs it
// its record.
func TestAListedDeviceWithNoKeyKeepsTheSharedPool(t *testing.T) {
	slots := NewSlots(4, time.Now)
	slots.sc = make(chan struct{}, 1)
	log := &syncBuffer{}
	f := newTLSFixture(t, log, func(d *Deps, _ *tlsFixture) { d.Limits = slowBackoff(); d.Slots = slots })
	f.admit.swap(t, admission.Resolved{Device: admission.Device{Name: "leaf-01", Transport: "udp",
		Addresses: []netip.Addr{loopback}}, Refused: `has transport "udp"`, Refusal: admission.RefusedTransport})
	if _, ok := slots.TryAcquireStranger(netip.MustParseAddr("192.0.2.1")); !ok {
		t.Fatal("no place in a pool of one")
	}
	fillStrangerTable(t, f.ts.limits)
	acceptRefused(t, f.ts.addr)
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"admission_refused"`) }) {
		t.Fatalf("a refused device lost its record while the stranger pool and table were full: %s", log.String())
	}
	if got := testutil.ToFloat64(f.ts.metrics.ConnectionEvents.WithLabelValues("unadmitted_shed")); got != 0 {
		t.Fatalf("a listed device was shed as a stranger: %v", got)
	}
}

// The line for addresses that did not fit is said when it begins and then
// once a minute, with the number since.
func TestTheStrangerTableLineIsSaidOncePerMinute(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := NewSlots(1, func() time.Time { return now })
	first := s.ShedStrangerTable(10 * time.Minute)
	for _, want := range []string{"1 connection(s)", "without a record", "not in the inventory", "on the device", "10m0s (limits.malformed_window)", "Devices in the inventory are not affected"} {
		if !strings.Contains(first, want) {
			t.Fatalf("the first line lacks %q: %q", want, first)
		}
	}
	now = now.Add(20 * time.Second)
	if l := s.ShedStrangerTable(10 * time.Minute); l != "" {
		t.Fatalf("a line inside the minute: %q", l)
	}
	now = now.Add(45 * time.Second)
	if l := s.ShedStrangerTable(10 * time.Minute); !strings.Contains(l, "2 connection(s)") {
		t.Fatalf("the minute's line: %q", l)
	}
}

// Connections from addresses the inventory does not name are counted in
// port49_connections_unlisted and not in port49_connections, which the
// near-limit alert and the autoscaler read against the cap they do not use.
func TestUnlistedConnectionsAreNotCountedAgainstTheCap(t *testing.T) {
	var log syncBuffer
	slots := NewSlots(64, time.Now)
	ts := newTestServerWith(t, &log, memory.New(time.Now), nil, func(d *Deps) { d.Slots = slots; d.IdleTimeout = 20 * time.Second })
	for i := 0; i < 8; i++ {
		c, err := strangerDialer(byte(2+i)).Dial("tcp", ts.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
	}
	if !waitFor(t, func() bool { return slots.StrangersInUse() == 8 }) {
		t.Fatalf("%d", slots.StrangersInUse())
	}
	if got := testutil.ToFloat64(ts.metrics.ConnectionsUnlisted); got != 8 {
		t.Errorf("port49_connections_unlisted = %v, want 8", got)
	}
	if got := testutil.ToFloat64(ts.metrics.Connections.WithLabelValues("open")); got != 0 {
		t.Errorf("port49_connections{state=open} = %v, want 0: the cap holds none of them", got)
	}
}

// The last holder of a place can let go between the refusal and the line: the
// line then names no address.
func TestTheStrangerLineNamesNoAddressWhenNoneHoldsAPlace(t *testing.T) {
	s := NewSlots(1, time.Now)
	s.sc = make(chan struct{}, 1)
	rel, _ := s.TryAcquireStranger(netip.MustParseAddr("192.0.2.1"))
	if _, ok := s.TryAcquireStranger(netip.MustParseAddr("192.0.2.2")); ok {
		t.Fatal("not full")
	}
	rel()
	line := s.ShedStranger()
	if strings.Contains(line, "invalid") || strings.Contains(line, " 0 of them") || !strings.Contains(line, "all 1 places") {
		t.Fatalf("the line names an address that holds nothing: %q", line)
	}
}
