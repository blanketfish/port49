package keystatus

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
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
// up to 50 seconds; servers stop, crash and come back; passes fail.
//
// Safety: never "can go" while some (device, address, server) still has the
// old key and used it after the device's first new use from that address, or
// the device has not used a new key from that address at all.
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

func (f *flaky) PutKeyReporter(ctx context.Context, r store.KeyReporter) error {
	if f.down() {
		return errFlaky
	}
	return f.Store.PutKeyReporter(ctx, r)
}

type mkey struct{ dev, addr, srv int } // a device's address at one server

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

	// what the model knows to be stored: marks of a pass that worked
	pending  [][]mark // by server, since its last good pass
	oldAt    map[mkey]time.Time
	newLast  map[mkey]time.Time   // the last new use at each device, address and server
	newFirst map[mkey]time.Time   // and the first
	newAt    map[[2]int]time.Time // first new use of (device, address), any server
	seenAt   map[[2]int]bool      // (device, address) has used anything
	trace    []string
	started  []time.Time // when each server last started, in true time
	busy     bool        // short steps and many packets, so a stored time lags the truth
}

type mark struct {
	k   mkey
	new bool
	at  time.Time
}

func newFleet(t *testing.T, seed int64) *fleet {
	f := &fleet{t: t, rnd: rand.New(rand.NewSource(seed)), now: cNow,
		srvName: []string{"aaa-1", "aaa-2", "aaa-3"}, isNew: map[mkey]bool{},
		oldAt: map[mkey]time.Time{}, newLast: map[mkey]time.Time{}, newFirst: map[mkey]time.Time{}, newAt: map[[2]int]time.Time{}, seenAt: map[[2]int]bool{},
		mem: &flaky{Store: memory.New(func() time.Time { return cNow })}}
	n := len(f.srvName)
	f.off, f.up, f.trk, f.pending = make([]time.Duration, n), make([]bool, n), make([]*keyuse.Tracker, n), make([][]mark, n)
	f.started = make([]time.Time, n)
	for i := range n {
		f.off[i] = time.Duration(f.rnd.Intn(100)-50) * time.Second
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
}

// flush is a pass that works on every server that is up; what each held is then stored.
func (f *fleet) flush() {
	f.mem.set(false)
	for i, tr := range f.trk {
		if !f.up[i] {
			continue
		}
		if err := tr.Save(context.Background(), f.mem); err != nil {
			f.t.Fatal(err)
		}
		for _, m := range f.pending[i] {
			f.learn(m)
		}
		f.pending[i] = nil
	}
}

func (f *fleet) learn(m mark) {
	da := [2]int{m.k.dev, m.k.addr}
	f.seenAt[da] = true
	if m.new {
		if m.at.After(f.newLast[m.k]) {
			f.newLast[m.k] = m.at
		}
		if first, ok := f.newFirst[m.k]; !ok || m.at.Before(first) {
			f.newFirst[m.k] = m.at
		}
		if first, ok := f.newAt[da]; !ok || m.at.Before(first) {
			f.newAt[da] = m.at
		}
		return
	}
	if m.at.After(f.oldAt[m.k]) {
		f.oldAt[m.k] = m.at
	}
}

func (f *fleet) packet(k mkey) {
	if !f.up[k.srv] {
		return
	}
	v := 2
	if f.isNew[k] {
		v = 3
	}
	f.trk[k.srv].Mark(f.devs[k.dev].Name, "prod", v, f.devs[k.dev].Addresses[k.addr])
	f.pending[k.srv] = append(f.pending[k.srv], mark{k, v == 3, f.now})
}

func (f *fleet) randKey() mkey {
	d := f.rnd.Intn(len(f.devs))
	return mkey{d, f.rnd.Intn(len(f.devs[d].Addresses)), f.rnd.Intn(len(f.srvName))}
}

func (f *fleet) count() (answer string, in Input) {
	us, rs, _ := f.mem.KeyUses(context.Background())
	in = Input{Devices: f.devs, Keys: []Key{{Ref: "prod", Versions: []Version{{Number: 3, State: "current"},
		{Number: 2, State: "accept", RetireAt: cNow.Add(1000 * 24 * time.Hour)}}}}, Uses: us, Reporters: rs, Now: f.now}
	s := Count(in)
	return cVersion(f.t, s, "prod", 2).Answer, in
}

// wrong is why a "can go" now is wrong, or "". An old use matters when the
// device had not moved on at that port49d afterwards: old is its latest use
// there and came after the first new use anywhere, or it went back after its first
// new use there (and a day has not passed). A device that used the old key at one
// port49d, then the new one there later, has only changed its keys one port49d
// after the other.
func (f *fleet) wrong() string {
	for d, dev := range f.devs {
		for a := range dev.Addresses {
			da := [2]int{d, a}
			if !f.seenAt[da] {
				continue
			}
			first, hasNew := f.newAt[da]
			for s := range f.srvName {
				k := mkey{d, a, s}
				at, usedOld := f.oldAt[k]
				if !hasNew && !f.isNew[k] {
					return fmt.Sprintf("%s from %v used a key and never a new one, and still has the old key at %s", dev.Name, dev.Addresses[a], f.srvName[s])
				}
				if !usedOld || f.excused(k, at, first) {
					continue
				}
				last, movedOn := f.newLast[k]
				switch {
				case !movedOn || last.Before(at):
					if at.After(first) {
						return fmt.Sprintf("%s from %v used the old key at %s at %v, after its first new use at %v", dev.Name, dev.Addresses[a], f.srvName[s], at, first)
					}
				case at.After(f.newFirst[k]) && f.now.Sub(at) < 24*time.Hour:
					return fmt.Sprintf("%s from %v went back to the old key at %s at %v, after using the new one there at %v", dev.Name, dev.Addresses[a], f.srvName[s], at, f.newFirst[k])
				}
			}
		}
	}
	return ""
}

// excused is the cases that decision 83 accepts after a day: a later new use at
// the same port49d (rule 2), an old use
// within the clocks' difference of the first new one, and an old use at a port49d
// that has restarted since, close before the first new one (it may have lost a later
// use). The clocks are off by up to 100 seconds between two servers.
func (f *fleet) excused(k mkey, old, first time.Time) bool {
	srv := k.srv
	if f.now.Sub(old) < 24*time.Hour {
		return false
	}
	near := Skew + 100*time.Second
	if d := old.Sub(first); d >= -near && d <= near {
		return true
	}
	return f.started[srv].After(old) && !old.Before(first.Add(-(Skew + Lag + 100*time.Second)))
}

// advance moves the time on, with the passes that run meanwhile: one every
// keyuse.SaveEvery, as in port49d. After RefreshEvery of that nothing more can be
// due, so the rest of a long wait is one jump and a last pass.
func (f *fleet) advance(d time.Duration) {
	for waited := time.Duration(0); d > 0; {
		slice := min(d, keyuse.SaveEvery)
		if waited >= keyuse.RefreshEvery+keyuse.SaveEvery {
			slice = d
		}
		f.now = f.now.Add(slice)
		d -= slice
		waited += slice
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
	case r < 70: // a pass that may fail
		s := f.rnd.Intn(len(f.srvName))
		f.mem.set(f.rnd.Intn(2) == 0)
		if f.up[s] {
			err := f.trk[s].Save(context.Background(), f.mem)
			f.say("pass at %d fails=%v", s, err != nil)
			// a pass that worked stored what was held when it began; what it holds now
			// is stored only by the flush, so the model learns at the flush
		}
		f.mem.set(false)
	case r < 75: // a clean stop
		s := f.rnd.Intn(len(f.srvName))
		if f.up[s] {
			f.mem.set(f.rnd.Intn(4) == 0)
			err := f.trk[s].Stop(context.Background(), f.mem)
			f.mem.set(false)
			f.say("stop %d fails=%v", s, err != nil)
			if err == nil {
				for _, m := range f.pending[s] {
					f.learn(m)
				}
			}
			f.pending[s] = nil
			f.up[s] = false
		}
	case r < 80: // a crash
		s := f.rnd.Intn(len(f.srvName))
		if f.up[s] {
			f.say("crash %d", s)
			f.pending[s], f.up[s] = nil, false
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
	canGoChecks := 0
	for seed := range int64(seeds) {
		f := newFleet(t, seed)
		f.busy = seed%2 == 1
		for i := range steps {
			f.step()
			// a stop that failed, or a crash, leaves a pass to learn at the flush; the model
			// learns only what a working pass of an up server stored
			f.flush()
			answer, _ := f.count()
			if answer == "can_go" {
				canGoChecks++
				if why := f.wrong(); why != "" {
					us, rs, _ := f.mem.KeyUses(context.Background())
					for _, u := range us {
						t.Logf("stored %s v%d %v at %v first %v", u.Server, u.Version, u.Addr, u.At, u.First)
					}
					for _, r := range rs {
						t.Logf("reporter %+v", r)
					}
					t.Logf("now %v", f.now)
					t.Fatalf("seed %d step %d: version 2 can go, and %s\nlast steps:\n%s", seed, i, why,
						strings.Join(f.trace[max(0, len(f.trace)-30):], "\n"))
				}
			}
		}
		// every server back, every device and address changed and used once at each server, a day later
		f.mem.set(false)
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
				seed, answer, Count(in).Keys[0].Versions[1].Why, strings.Join(f.trace[max(0, len(f.trace)-30):], "\n"))
		}
	}
	t.Logf("%d checks of a \"can go\" answer in %d fleets", canGoChecks, seeds)
}

var _ = netip.Addr{}
