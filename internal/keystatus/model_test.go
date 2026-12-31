package keystatus

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/keyuse"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

// A model of a fleet, to hold the rule of decision 83 to its two properties
// whatever order things happen in. Each device has one key for each port49d
// server and address; a change replaces them one at a time. Clocks are off by
// up to 110 seconds; servers stop and crash with uses not yet written; the store
// fails for a minute or for most of an hour; the broker's inventory may lack an
// address. Passes run every 30 seconds while time passes, as in port49d.
//
// Safety: never "can go" while the model's truth says some (device, address,
// server) still has the old key. Truth includes uses that a crash lost, which the
// store never held. The cases that decision 83 accepts are the only exceptions,
// and each is written out in `accepted`.
// Liveness: once every one is changed, has been used once at each server, and a
// day has passed, the answer is "can go".

type flaky struct {
	*memory.Store
	mu   sync.Mutex
	fail bool
}

var errFlaky = errors.New("the store is down")

func (f *flaky) set(v bool) { f.mu.Lock(); f.fail = v; f.mu.Unlock() }
func (f *flaky) down() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.fail }

func (f *flaky) PutKeyUses(ctx context.Context, us []store.KeyUse) error {
	if f.down() {
		return errFlaky
	}
	return f.Store.PutKeyUses(ctx, us)
}

func (f *flaky) PutKeyReporter(ctx context.Context, r store.KeyReporter) (*store.KeyReporter, error) {
	if f.down() {
		return nil, errFlaky
	}
	return f.Store.PutKeyReporter(ctx, r)
}

type mkey struct{ dev, addr, srv int } // a device's address at one server

type mark struct {
	k   mkey
	new bool
	at  time.Time
}

type fleet struct {
	t       *testing.T
	rnd     *rand.Rand
	now     time.Time
	srvName []string
	off     []time.Duration
	up      []bool
	trk     []*keyuse.Tracker
	mem     *flaky
	devs    []Device
	isNew   map[mkey]bool // the key that (device, address, server) has now
	lacks   map[[2]int]bool
	outage  time.Time // the store is down until then

	pending [][]mark // marks made since a server's last good pass
	lastOK  []time.Time
	started []time.Time // when each server last started, in true time
	crashed []time.Time // when each server last crashed

	// the truth: every use, including those a crash lost
	tOld, tNewLast, tNewFirst map[mkey]time.Time
	tFirst                    map[[2]int]time.Time // first new use of (device, address), any server
	tSeen                     map[[2]int]bool

	// what the accepted cases excuse
	lostOld        map[mkey]time.Time   // the latest old use that a crash lost
	storedOld      map[mkey]time.Time   // the latest old use of the key that a pass stored, in true time
	storedNew      map[mkey]time.Time   // and the latest new use
	storedFirstNew map[[2]int]time.Time // the first new use of (device, address) that a pass stored
	firstLost      map[[2]int]bool      // the first new use of (device, address) was lost in a crash

	lost, lostLong int
	unheldUsed     int    // how often the lost-use excuse decided a check
	unheldBad      string // an excuse for a case that an older stored old use less than a day old should hold
	trace          []string
	busy           bool // short steps and many packets, so a stored time lags the truth
}

func newFleet(t *testing.T, seed int64) *fleet {
	f := &fleet{t: t, rnd: rand.New(rand.NewSource(seed)), now: cNow,
		srvName: []string{"aaa-1", "aaa-2", "aaa-3"}, isNew: map[mkey]bool{}, lacks: map[[2]int]bool{},
		tOld: map[mkey]time.Time{}, tNewLast: map[mkey]time.Time{}, tNewFirst: map[mkey]time.Time{},
		tFirst: map[[2]int]time.Time{}, tSeen: map[[2]int]bool{},
		lostOld: map[mkey]time.Time{}, storedOld: map[mkey]time.Time{}, storedNew: map[mkey]time.Time{}, storedFirstNew: map[[2]int]time.Time{}, firstLost: map[[2]int]bool{},
		mem: &flaky{Store: memory.New(func() time.Time { return cNow })}}
	n := len(f.srvName)
	f.off, f.up, f.trk, f.pending = make([]time.Duration, n), make([]bool, n), make([]*keyuse.Tracker, n), make([][]mark, n)
	f.started, f.lastOK, f.crashed = make([]time.Time, n), make([]time.Time, n), make([]time.Time, n)
	for i := range n {
		f.off[i] = time.Duration(f.rnd.Intn(160)-110) * time.Second
		f.start(i)
	}
	addr := 1
	for d := range 1 + f.rnd.Intn(3) {
		dev := Device{Name: fmt.Sprintf("dev-%d", d), KeyRef: "prod"}
		for range 1 + f.rnd.Intn(2) {
			dev.Addresses = append(dev.Addresses, ipOf(addr))
			addr++
		}
		f.devs = append(f.devs, dev)
	}
	return f
}

func (f *fleet) say(format string, a ...any) { f.trace = append(f.trace, fmt.Sprintf(format, a...)) }

func (f *fleet) clock(srv int) func() time.Time {
	return func() time.Time { return f.now.Add(f.off[srv]) }
}

func (f *fleet) start(srv int) {
	f.trk[srv] = keyuse.New(f.srvName[srv], f.clock(srv))
	f.up[srv] = true
	f.started[srv] = f.now
	if f.lastOK[srv].IsZero() {
		f.lastOK[srv] = f.now
	}
	// port49d does one pass before it serves; with the store down it says so and goes on
	_ = f.pass(srv, f.now.Before(f.outage))
}

// stored is what a pass or a clean stop of server i has written: all it was told.
func (f *fleet) stored(i int) {
	for _, m := range f.pending[i] {
		if !m.new && m.at.After(f.storedOld[m.k]) {
			f.storedOld[m.k] = m.at
		}
		if m.new && m.at.After(f.storedNew[m.k]) {
			f.storedNew[m.k] = m.at
		}
		if da := [2]int{m.k.dev, m.k.addr}; m.new {
			if first, ok := f.storedFirstNew[da]; !ok || m.at.Before(first) {
				f.storedFirstNew[da] = m.at
			}
		}
	}
	f.lastOK[i], f.pending[i] = f.now, nil
}

// pass is one pass of server i against a store that works or not.
func (f *fleet) pass(i int, fails bool) error {
	f.mem.set(fails)
	err := f.trk[i].Save(context.Background(), f.mem)
	f.mem.set(false)
	if err == nil {
		f.stored(i)
	}
	return err
}

// flush is the pass that every server that is up runs; the store may be down.
func (f *fleet) flush() {
	down := f.now.Before(f.outage)
	for i := range f.trk {
		if f.up[i] {
			_ = f.pass(i, down)
		}
	}
}

// lose is what a crash, or a stop that failed, takes: the marks no pass stored.
func (f *fleet) lose(s int) {
	long := f.now.Sub(f.lastOK[s]) > Lag
	for _, m := range f.pending[s] {
		f.lost++
		if long {
			f.lostLong++
		}
		if !m.new && m.at.After(f.lostOld[m.k]) {
			f.lostOld[m.k] = m.at
		}
		if da := [2]int{m.k.dev, m.k.addr}; m.new && m.at.Equal(f.tFirst[da]) {
			f.firstLost[da] = true
		}
	}
	f.pending[s], f.up[s], f.crashed[s] = nil, false, f.now
}

// pendingNone is whether every server that is up has stored all it was told, and no
// server crashed in the last Silent: until then its record still says it is
// reporting, and nothing can be told of what it lost.
func (f *fleet) pendingNone() bool {
	for i := range f.trk {
		if !f.up[i] && f.now.Sub(f.crashed[i]) <= Silent+Ahead && !f.crashed[i].IsZero() {
			return false
		}
	}
	for i := range f.trk {
		if f.up[i] && len(f.pending[i]) > 0 {
			return false
		}
	}
	return true
}

func (f *fleet) packet(k mkey) {
	if !f.up[k.srv] {
		return
	}
	f.now = f.now.Add(time.Millisecond) // two packets are never at the same instant
	v := 2
	if f.isNew[k] {
		v = 3
	}
	f.trk[k.srv].Mark(f.devs[k.dev].Name, "prod", v, f.devs[k.dev].Addresses[k.addr])
	f.pending[k.srv] = append(f.pending[k.srv], mark{k, v == 3, f.now})
	da := [2]int{k.dev, k.addr}
	f.tSeen[da] = true
	if v == 3 {
		f.tNewLast[k] = f.now
		if _, ok := f.tNewFirst[k]; !ok {
			f.tNewFirst[k] = f.now
		}
		if first, ok := f.tFirst[da]; !ok || f.now.Before(first) {
			f.tFirst[da] = f.now
		}
		return
	}
	f.tOld[k] = f.now
}

func (f *fleet) randKey() mkey {
	d := f.rnd.Intn(len(f.devs))
	return mkey{d, f.rnd.Intn(len(f.devs[d].Addresses)), f.rnd.Intn(len(f.srvName))}
}

// count is the answer for version 2, from what the store holds and what the broker's inventory has.
func (f *fleet) count() (answer string, in Input) {
	us, rs, _ := f.mem.KeyUses(context.Background())
	devs := make([]Device, len(f.devs))
	for d, dev := range f.devs {
		devs[d] = Device{Name: dev.Name, KeyRef: dev.KeyRef}
		for a, ad := range dev.Addresses {
			if !f.lacks[[2]int{d, a}] {
				devs[d].Addresses = append(devs[d].Addresses, ad)
			}
		}
	}
	in = Input{Devices: devs, Keys: []Key{{Ref: "prod", Versions: []Version{{Number: 3, State: "current"},
		{Number: 2, State: "accept", RetireAt: cNow.Add(1000 * 24 * time.Hour)}}}}, Uses: us, Reporters: rs, Now: f.now}
	s := Count(in)
	return cVersion(f.t, s, "prod", 2).Answer, in
}

// wrong is why a "can go" now is wrong, or "". An old use matters when the device
// had not moved on at that port49d afterwards: old is its latest use there and came
// after the first new use anywhere, or it went back after its first new use there
// (and a day has not passed); or the broker's inventory lacks the address and the
// old use is under a day old. A device that used the old key at one port49d, then the
// new one there later, has only changed its keys one port49d after the other.
func (f *fleet) wrong() string {
	for d, dev := range f.devs {
		for a := range dev.Addresses {
			da := [2]int{d, a}
			if !f.tSeen[da] {
				continue
			}
			first, hasNew := f.tFirst[da]
			for s := range f.srvName {
				k := mkey{d, a, s}
				at, usedOld := f.tOld[k]
				last, movedOn := f.tNewLast[k]
				movedOn = movedOn && last.After(at)
				if f.lacks[da] {
					// what the store holds: for a use that a crash lost, an older one, or none
					stamp, seen := at, true
					if lost, ok := f.lostOld[k]; ok && lost.Equal(at) {
						stamp, seen = f.storedOld[k], !f.storedOld[k].IsZero()
					}
					if usedOld && seen && !movedOn && f.now.Sub(stamp) < 24*time.Hour {
						return fmt.Sprintf("%s used the old key from %v at %s at %v, and the broker's inventory lacks that address", dev.Name, dev.Addresses[a], f.srvName[s], at)
					}
					continue
				}
				if !hasNew && usedOld && !f.lostUnheld(k, first) {
					return fmt.Sprintf("%s from %v used a key and never a new one, and still has the old key at %s", dev.Name, dev.Addresses[a], f.srvName[s])
				}
				if !usedOld || f.accepted(k, at, first) {
					continue
				}
				switch {
				case !movedOn:
					if at.After(first) {
						return fmt.Sprintf("%s from %v used the old key at %s at %v, after its first new use at %v", dev.Name, dev.Addresses[a], f.srvName[s], at, first)
					}
				case at.After(f.tNewFirst[k]) && f.now.Sub(at) < 24*time.Hour && !f.lostOld[k].Equal(at):
					return fmt.Sprintf("%s from %v went back to the old key at %s at %v, after using the new one there at %v", dev.Name, dev.Addresses[a], f.srvName[s], at, f.tNewFirst[k])
				}
			}
		}
	}
	return ""
}

// lostUnheld is an old use that a crash lost, which rule 3c can't hold: the one
// stored before it is older than Lag before the first new use (or there is none).
// A margin for the clocks keeps the cases at the edge for the rule to answer.
func (f *fleet) lostUnheld(k mkey, first time.Time) bool {
	if lost, ok := f.lostOld[k]; !ok || !lost.Equal(f.tOld[k]) {
		return false
	}
	stored, ok := f.storedOld[k]
	excused := !ok || !stored.Add(Lag+200*time.Second).After(first.Add(-Skew-200*time.Second))
	if excused {
		f.unheldUsed++
		if ok && f.now.Sub(stored) < 24*time.Hour && stored.Add(Lag).After(first.Add(-Skew)) && f.unheldBad == "" {
			f.unheldBad = fmt.Sprintf("an old use at %s was lost and one at %v is stored and under a day old, and 3c holds it (first new use %v, now %v)",
				f.srvName[k.srv], stored, first, f.now)
		}
	}
	return excused
}

// lostAfterNew is an old use that a crash lost, when the same port49d has stored a new use
// since the old one it holds: rule 2 takes the later new use for proof (the third accepted case).
func (f *fleet) lostAfterNew(k mkey) bool {
	if lost, ok := f.lostOld[k]; !ok || !lost.Equal(f.tOld[k]) {
		return false
	}
	stored, ok := f.storedNew[k]
	return ok && stored.After(f.storedOld[k])
}

// firstLostHides is the first new use of the address lost in a crash, when the first
// new use that is stored is later than this old use: the old use then looks like one
// from before the change.
func (f *fleet) firstLostHides(k mkey, old time.Time) bool {
	da := [2]int{k.dev, k.addr}
	if !f.firstLost[da] {
		return false
	}
	first, ok := f.storedFirstNew[da]
	return ok && first.After(old)
}

// accepted is the cases that decision 83 names and does not block: uses that never
// reached the store (the lost-use family, in lostUnheld, lostAfterNew and
// firstLostHides); and, after a day, an old use within the clocks'
// difference of the first new one, or at a port49d that restarted since close
// before it. The clocks of two servers are off by up to 160 seconds.
func (f *fleet) accepted(k mkey, old, first time.Time) bool {
	if f.lostUnheld(k, first) || f.lostAfterNew(k) || f.firstLostHides(k, old) {
		return true
	}
	// when the first new use was lost, the first one that is stored is the one the rule compares with
	if da := [2]int{k.dev, k.addr}; f.firstLost[da] {
		if stored, ok := f.storedFirstNew[da]; ok {
			first = stored
		}
	}
	// the day runs from the old use that is stored, which for a use that a crash lost is an older one
	stamp := old
	if lost, ok := f.lostOld[k]; ok && lost.Equal(old) {
		if stored, ok := f.storedOld[k]; ok {
			stamp = stored
		}
	}
	if f.now.Sub(stamp) < 24*time.Hour {
		return false
	}
	old = stamp // the rule compares the old use that is stored
	near := Skew + 160*time.Second
	if d := old.Sub(first); d >= -near && d <= near {
		return true
	}
	return f.started[k.srv].After(old) && !old.Before(first.Add(-(Skew + Lag + 160*time.Second)))
}

func laterOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// advance moves the time on, with the passes that run meanwhile: one every
// keyuse.SaveEvery, as in port49d, while the store is down and for RefreshEvery
// after it is up; then nothing more can be due, so the rest of a long wait is
// one jump and a last pass.
func (f *fleet) advance(d time.Duration) {
	from := f.now
	for d > 0 {
		slice := min(d, keyuse.SaveEvery)
		if !f.now.Before(f.outage) && f.now.Sub(laterOf(from, f.outage)) >= keyuse.RefreshEvery+keyuse.SaveEvery {
			slice = d
		}
		f.now = f.now.Add(slice)
		d -= slice
		f.flush()
	}
}

func (f *fleet) step() {
	r := f.rnd.Intn(100)
	if f.busy && r < 40 { // a busy fleet: most steps are a packet, and a version goes back and forth
		k := f.randKey()
		if f.rnd.Intn(6) == 0 {
			f.isNew[k] = !f.isNew[k]
		}
		f.say("packet %v new=%v", k, f.isNew[k])
		f.packet(k)
		return
	}
	switch {
	case r < 45:
		k := f.randKey()
		f.say("packet %v new=%v", k, f.isNew[k])
		f.packet(k)
	case r < 55:
		k := f.randKey()
		f.say("change %v", k)
		f.isNew[k] = true
	case r < 65: // a pass that may fail
		s := f.rnd.Intn(len(f.srvName))
		if f.up[s] {
			err := f.pass(s, f.rnd.Intn(2) == 0)
			f.say("pass at %d fails=%v", s, err != nil)
		}
	case r < 68: // the store is down for a minute, or for most of an hour
		d := time.Duration(1+f.rnd.Intn(3)) * time.Minute
		if f.rnd.Intn(2) == 0 {
			d = time.Duration(20+f.rnd.Intn(40)) * time.Minute
		}
		f.outage = f.now.Add(d)
		f.say("the store is down for %v", d)
	case r < 72: // the broker's inventory gets an address, or loses it
		d := f.rnd.Intn(len(f.devs))
		if len(f.devs[d].Addresses) > 1 {
			da := [2]int{d, 1}
			f.lacks[da] = !f.lacks[da]
			f.say("the broker lacks %v: %v", da, f.lacks[da])
		}
	case r < 76: // a clean stop
		s := f.rnd.Intn(len(f.srvName))
		if f.up[s] {
			f.mem.set(f.rnd.Intn(4) == 0 || f.now.Before(f.outage))
			err := f.trk[s].Stop(context.Background(), f.mem)
			f.mem.set(false)
			f.say("stop %d fails=%v", s, err != nil)
			if err == nil {
				f.stored(s)
				f.up[s] = false
			} else {
				f.lose(s)
			}
		}
	case r < 82: // a crash
		s := f.rnd.Intn(len(f.srvName))
		if f.up[s] {
			f.say("crash %d (%d uses not stored)", s, len(f.pending[s]))
			f.lose(s)
		}
	case r < 88: // a server comes back
		s := f.rnd.Intn(len(f.srvName))
		if !f.up[s] {
			f.say("start %d", s)
			f.start(s)
		}
	default:
		d := time.Duration(f.rnd.Intn(30*60)) * time.Second
		if f.busy {
			d = time.Duration(1+f.rnd.Intn(150)) * time.Second
		}
		if f.rnd.Intn(8) == 0 {
			d = time.Duration(f.rnd.Intn(30*3600)) * time.Second
		}
		f.say("advance %v", d)
		f.advance(d)
	}
}

func TestTheRuleNeverSaysCanGoWhileTheOldKeyIsStillUsedAndAlwaysEventually(t *testing.T) {
	seeds, steps := 1500, 300
	if testing.Short() {
		seeds = 150
	}
	canGoChecks, lost, lostLong, unheld := 0, 0, 0, 0
	// seed 5290 is the first fleet that rule 3c decides; it is always run
	all := make([]int64, 0, seeds+1)
	for i := range int64(seeds) {
		all = append(all, i)
	}
	if seeds <= 5290 {
		all = append(all, 5290)
	}
	for _, seed := range all {
		f := newFleet(t, seed)
		f.busy = seed%2 == 1
		for i := range steps {
			f.step()
			if !f.pendingNone() { // a use made since the last pass can't be in the answer yet
				continue
			}
			answer, _ := f.count()
			if answer == "can_go" {
				canGoChecks++
				if why := f.wrong(); why != "" {
					t.Fatalf("seed %d step %d: version 2 can go, and %s\nlast steps:\n%s", seed, i, why,
						strings.Join(f.trace[max(0, len(f.trace)-30):], "\n"))
				}
			}
		}
		lost += f.lost
		lostLong += f.lostLong
		unheld += f.unheldUsed
		if f.unheldBad != "" {
			t.Fatalf("seed %d: %s", seed, f.unheldBad)
		}
		// every server back, the store up, the inventory right, every device and address changed and used once at each server, a day later
		f.outage = time.Time{}
		clear(f.lacks)
		for s := range f.srvName {
			if !f.up[s] {
				f.start(s)
			}
		}
		f.now = f.now.Add(time.Second)
		for d, dev := range f.devs {
			for a := range dev.Addresses {
				for s := range f.srvName {
					k := mkey{d, a, s}
					f.isNew[k] = true
					f.packet(k)
				}
			}
		}
		f.flush()
		f.now = f.now.Add(25 * time.Hour)
		f.flush()
		if answer, in := f.count(); answer != "can_go" {
			t.Fatalf("seed %d: everything changed, used at every server, a day gone, and the answer is %s\n%+v\nlast steps:\n%s",
				seed, answer, Count(in).Keys[0].Versions[1].Why, strings.Join(f.trace[max(0, len(f.trace)-12):], "\n"))
		}
	}
	t.Logf("%d checks of a \"can go\" answer in %d fleets; %d uses lost in crashes, %d of them with the store down for longer than Lag", canGoChecks, seeds, lost, lostLong)
	t.Logf("the lost-use excuse decided %d checks", unheld)
	if unheld == 0 {
		t.Fatal("the model never reached the case that decision 83 accepts for uses that never reached the store")
	}
	if lost == 0 || lostLong == 0 {
		t.Fatalf("the model must lose uses in crashes, and some after a long failure: %d and %d", lost, lostLong)
	}
}
