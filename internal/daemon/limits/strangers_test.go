package limits

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// v6 is host in the /64 numbered net.
func v6(net, host uint64) netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], 0x20010db8<<32|net)
	binary.BigEndian.PutUint64(b[8:], host)
	return netip.AddrFrom16(b)
}

func strangerLimiter(now *time.Time) *Limiter {
	return New(Config{MalformedBackoffBase: 100 * time.Millisecond, MalformedBackoffMax: 5 * time.Second,
		MalformedWindow: 10 * time.Minute}, func() time.Time { return *now })
}

// strike is Fits and then Stranger, as the server asks them.
func strike(l *Limiter, a netip.Addr) Strike {
	if !l.StrangerFits(a) {
		return StrikeFull
	}
	return l.Stranger(a)
}

// The table for addresses the inventory does not name holds 16,384, and at
// most 256 in one IPv6 /64, which is a share and never the key: other
// addresses of the /64, and other /64s, are counted one by one.
func TestTheStrangerTableHoldsItsBounds(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := strangerLimiter(&now)
	for i := uint64(0); i < 1000; i++ {
		strike(l, v6(1, i))
	}
	if len(l.strangers) != maxPerNet {
		t.Fatalf("one /64 holds %d addresses, want %d", len(l.strangers), maxPerNet)
	}
	if l.StrangerFits(v6(1, 5000)) {
		t.Fatal("a 257th address of one /64 fits")
	}
	if !l.StrangerFits(v6(1, 3)) {
		t.Fatal("an address already held does not fit")
	}
	if !l.StrangerFits(v6(2, 1)) {
		t.Fatal("another /64 is held to the first one's share")
	}
	for i := uint64(0); i < 100_000; i++ {
		strike(l, v6(10+i/200, i))
	}
	if len(l.strangers) != maxStrangers {
		t.Fatalf("the table holds %d, want %d", len(l.strangers), maxStrangers)
	}
	if l.StrangerFits(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("a full table takes another address")
	}
}

// An address that does not fit is never struck, even when it is asked after
// the table filled between the two calls.
func TestAStrangerThatDoesNotFitIsNotStruck(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := strangerLimiter(&now)
	for i := uint64(0); i < maxPerNet; i++ {
		l.Stranger(v6(1, i))
	}
	if got := l.Stranger(v6(1, 9999)); got != StrikeFull {
		t.Fatalf("Stranger of an address past its /64's share = %v, want StrikeFull", got)
	}
	if l.Holding(v6(1, 9999)) || len(l.strangers) != maxPerNet {
		t.Fatal("an address that did not fit was kept")
	}
}

// One strike, and so one record, per back-off: a connection that was open
// when its address was struck adds none, and the next window gives one.
func TestOneStrikePerBackoff(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := strangerLimiter(&now)
	a := netip.MustParseAddr("192.0.2.7")
	if got := strike(l, a); got != StrikeNew {
		t.Fatalf("first strike = %v", got)
	}
	if !l.Holding(a) {
		t.Fatal("a struck stranger is not held")
	}
	for i := 0; i < 5; i++ {
		if got := strike(l, a); got != StrikeAgain {
			t.Fatalf("a second connection inside the back-off = %v, want StrikeAgain", got)
		}
	}
	now = now.Add(time.Second) // past the first back-off of 100 ms
	if l.Holding(a) {
		t.Fatal("the back-off did not end")
	}
	if got := strike(l, a); got != StrikeNew {
		t.Fatalf("a strike after the back-off = %v, want StrikeNew", got)
	}
}

// A full table gives no strike, so no strike sweeps it: the ask for room does,
// at most every 10 s, and the table empties once its entries are old.
func TestAFullStrangerTableIsSweptByTimeAtMostEveryTenSeconds(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := strangerLimiter(&now)
	for i := uint64(0); i < 100_000; i++ {
		strike(l, v6(10+i/200, i))
	}
	v4 := netip.MustParseAddr("192.0.2.1")
	if l.StrangerFits(v4) {
		t.Fatal("a full table has room")
	}
	if l.sweeps != 1 {
		t.Fatalf("%d sweeps, want 1 for the first ask of a full table", l.sweeps)
	}
	for i := 0; i < 1000; i++ { // a flood of asks inside ten seconds
		now = now.Add(5 * time.Millisecond)
		l.StrangerFits(v4)
	}
	if l.sweeps != 1 {
		t.Fatalf("%d sweeps inside 10 s, want 1", l.sweeps)
	}
	now = now.Add(11 * time.Second)
	l.StrangerFits(v4)
	if l.sweeps != 2 {
		t.Fatalf("%d sweeps after 10 s, want 2", l.sweeps)
	}
	if len(l.strangers) != maxStrangers {
		t.Fatalf("a sweep deleted entries that were not old: %d left", len(l.strangers))
	}
	now = now.Add(11 * time.Minute) // the window is 10 minutes
	if !l.StrangerFits(v4) {
		t.Fatal("the table stayed full for ever")
	}
	if len(l.strangers) != 0 || len(l.nets) != 0 {
		t.Fatalf("the sweep left %d addresses and %d /64s", len(l.strangers), len(l.nets))
	}
}

// Strikes of listed sources and of strangers are kept apart: a stranger's
// table never fills the listed one, and a listed device keeps its strikes.
func TestStrangersDoNotShareATableWithListedSources(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := strangerLimiter(&now)
	for i := uint64(0); i < 100_000; i++ {
		strike(l, v6(10+i/200, i))
	}
	dev := netip.MustParseAddr("10.0.0.1")
	l.Malformed(dev)
	if !l.Holding(dev) || len(l.bad) != 1 {
		t.Fatalf("a listed source's strike: holding %v, %d in the listed table", l.Holding(dev), len(l.bad))
	}
}
