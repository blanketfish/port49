package keystatus

import (
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/plainwords"
	"github.com/blanketfish/port49/internal/store"
)

var cNow = time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)

func ipOf(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}) }

func cKeys() []Key {
	return []Key{{Ref: "prod", Versions: []Version{
		{Number: 3, State: "current"},
		{Number: 2, State: "accept", RetireAt: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)},
	}}, {Ref: "lab", Versions: []Version{{Number: 1, State: "current"}}}}
}

// cUse is a use of prod, ago before cNow, from the device numbered i.
func cUse(name string, i int, version int, server string, ago time.Duration) store.KeyUse {
	return store.KeyUse{Device: name, KeyRef: "prod", Version: version, Server: server, Addr: ipOf(i), At: cNow.Add(-ago)}
}

func cDev(name string, i int) Device {
	return Device{Name: name, KeyRef: "prod", Addresses: []netip.Addr{ipOf(i)}}
}

func cRep(name string, ago time.Duration) store.KeyReporter {
	return store.KeyReporter{Server: name, At: cNow.Add(-ago), Started: cNow.Add(-time.Hour)}
}

// cIn is two devices that used version 3 a minute ago, two servers reporting.
func cIn() Input {
	return Input{
		Devices: []Device{cDev("leaf-01", 1), cDev("leaf-02", 2)},
		Keys:    cKeys(),
		Uses: []store.KeyUse{
			cUse("leaf-01", 1, 3, "aaa-1", time.Minute),
			cUse("leaf-02", 2, 3, "aaa-2", time.Minute),
		},
		Reporters: []store.KeyReporter{cRep("aaa-1", 30*time.Second), cRep("aaa-2", 30*time.Second)},
		Now:       cNow,
	}
}

func cVersion(t *testing.T, s api.KeyStatus, ref string, n int) api.KeyVersion {
	t.Helper()
	for _, k := range s.Keys {
		if k.KeyRef != ref {
			continue
		}
		for _, v := range k.Versions {
			if v.Version == n {
				return v
			}
		}
	}
	t.Fatalf("no version %d of %s in %+v", n, ref, s.Keys)
	return api.KeyVersion{}
}

func cDevice(t *testing.T, s api.KeyStatus, name string) api.KeyDevice {
	t.Helper()
	for _, d := range s.Devices {
		if d.Device == name {
			return d
		}
	}
	t.Fatalf("no device %s in %+v", name, s.Devices)
	return api.KeyDevice{}
}

func wantAnswer(t *testing.T, s api.KeyStatus, want string) {
	t.Helper()
	if got := cVersion(t, s, "prod", 2).Answer; got != want {
		t.Fatalf("answer for version 2: want %s, got %s\n%+v", want, got, cVersion(t, s, "prod", 2))
	}
}

func TestEveryoneOnTheNewVersionIsCanGo(t *testing.T) {
	s := Count(cIn())
	wantAnswer(t, s, "can_go")
	v := cVersion(t, s, "prod", 2)
	if v.State != "old" || v.Devices != 0 || v.LastDay != "2027-01-31" {
		t.Fatalf("%+v", v)
	}
	want := "Version 2 can go: every device has used version 3 (the current one) or a later one, from every address port49 has seen it use, and these port49d servers are reporting: aaa-1 and aaa-2. " +
		"A server that a device has not used since the change can't be seen, so check that each device has version 3 for every " +
		"port49d server it knows, and at every address. Then take version 2 out of `accept` in the policy, put the policy in place, and delete its key file."
	if v.Why[0] != want {
		t.Fatalf("got %q", v.Why[0])
	}
	if c := cVersion(t, s, "prod", 3); c.State != "current" || c.Devices != 2 || c.Answer != "" {
		t.Fatalf("%+v", c)
	}
}

func TestADeviceNeverSeenIsNeverDone(t *testing.T) {
	in := cIn()
	in.Uses = in.Uses[:1]
	s := Count(in)
	wantAnswer(t, s, "not_sure")
	if d := cDevice(t, s, "leaf-02"); d.State != "not_seen" {
		t.Fatalf("%+v", d)
	}
	if s.Keys[1].NotSeen+s.Keys[0].NotSeen != 1 {
		t.Fatalf("%+v", s.Keys)
	}
	if !strings.Contains(strings.Join(cVersion(t, s, "prod", 2).Why, "\n"), "port49 hasn't seen 1 device use any key yet") {
		t.Fatalf("%v", cVersion(t, s, "prod", 2).Why)
	}
}

func TestARefusedDeviceBlocks(t *testing.T) {
	in := cIn()
	in.Devices[1].Refused = "has no platform in the inventory"
	s := Count(in)
	wantAnswer(t, s, "not_sure")
	d := cDevice(t, s, "leaf-02")
	if d.State != "refused" || d.Version != 3 || d.Reason != "has no platform in the inventory" {
		t.Fatalf("%+v", d)
	}
	if !strings.Contains(strings.Join(cVersion(t, s, "prod", 2).Why, "\n"), "port49d refuses 1 device, so nobody can log in there to find out") {
		t.Fatalf("%v", cVersion(t, s, "prod", 2).Why)
	}
}

func TestADeviceMovedToAnotherKeyIsNotSeenThere(t *testing.T) {
	in := cIn()
	in.Devices[1].KeyRef = "lab" // the records are for prod
	s := Count(in)
	if d := cDevice(t, s, "leaf-02"); d.State != "not_seen" || d.KeyRef != "lab" {
		t.Fatalf("%+v", d)
	}
	if cVersion(t, s, "prod", 3).Devices != 1 {
		t.Fatalf("%+v", s.Keys)
	}
}

func TestASilentServerBlocks(t *testing.T) {
	in := cIn()
	in.Reporters[1] = cRep("aaa-2", 2*time.Minute)
	wantAnswer(t, Count(in), "can_go") // exactly two minutes still reports
	in.Reporters[1] = cRep("aaa-2", 2*time.Minute+time.Second)
	s := Count(in)
	wantAnswer(t, s, "not_sure")
	if s.Servers[1].Name != "aaa-2" || s.Servers[1].State != "silent" {
		t.Fatalf("%+v", s.Servers)
	}
	if len(s.Problems) != 1 || !strings.HasPrefix(s.Problems[0], "port49d on aaa-2 last reported 2 minutes ago.") {
		t.Fatalf("%q", s.Problems)
	}
}

func TestNoServerBlocks(t *testing.T) {
	in := cIn()
	in.Reporters = nil
	s := Count(in)
	wantAnswer(t, s, "not_sure")
	if len(s.Problems) != 1 || s.Problems[0] != "No port49d has reported yet. port49d's log says why." {
		t.Fatalf("%q", s.Problems)
	}
}

func TestAllServersSilentNamesTheLastReport(t *testing.T) {
	in := cIn()
	in.Reporters = []store.KeyReporter{cRep("aaa-1", 3*time.Hour), cRep("aaa-2", 4*time.Hour)}
	s := Count(in)
	wantAnswer(t, s, "not_sure")
	want := "No port49d is reporting. The last report came from aaa-1, 3 hours ago. port49d's log says why."
	var found bool
	for _, p := range s.Problems {
		found = found || p == want
	}
	if !found {
		t.Fatalf("%q", s.Problems)
	}
}

func TestAServerSilentForAWeekIsForgotten(t *testing.T) {
	in := cIn()
	in.Reporters[1] = cRep("aaa-2", KeepReporters-time.Second)
	wantAnswer(t, Count(in), "not_sure")
	in.Reporters[1] = cRep("aaa-2", KeepReporters+time.Second)
	in.Uses[1].Server = "aaa-1" // and nothing it stored in the last week
	s := Count(in)
	wantAnswer(t, s, "can_go")
	if len(s.Servers) != 1 {
		t.Fatalf("%+v", s.Servers)
	}
}

func TestAClockAheadBlocks(t *testing.T) {
	in := cIn()
	in.Reporters[1] = store.KeyReporter{Server: "aaa-2", At: cNow.Add(Ahead), Started: cNow}
	wantAnswer(t, Count(in), "can_go") // one minute ahead is no fault
	in.Reporters[1] = store.KeyReporter{Server: "aaa-2", At: cNow.Add(14 * time.Minute), Started: cNow}
	s := Count(in)
	wantAnswer(t, s, "not_sure")
	if s.Servers[1].State != "clock_ahead" || len(s.Problems) != 1 ||
		s.Problems[0] != "port49d on aaa-2 has a clock that is 14 minutes ahead. Set it right." {
		t.Fatalf("%+v %q", s.Servers, s.Problems)
	}
}

func TestAUseFromTheFutureDoesNotCount(t *testing.T) {
	in := cIn()
	in.Uses[1] = cUse("leaf-02", 2, 3, "aaa-2", -5*time.Minute)
	s := Count(in)
	if d := cDevice(t, s, "leaf-02"); d.State != "not_seen" {
		t.Fatalf("%+v", d)
	}
}

// The rule of decision 83, one case at a time. The device leaf-01 has one
// address. O is the old use at aaa-2; F the first new use from the address, at
// aaa-1 or at aaa-2; the lines name the rule's own number.
func TestWhatBlocksAnOldVersion(t *testing.T) {
	m, h := time.Minute, time.Hour
	use := func(version int, server string, ago, first time.Duration) store.KeyUse {
		u := cUse("leaf-01", 1, version, server, ago)
		u.First = cNow.Add(-first)
		return u
	}
	old := func(ago time.Duration) store.KeyUse { return use(2, "aaa-2", ago, 400*h) }
	for _, c := range []struct {
		name    string
		uses    []store.KeyUse
		started time.Duration // aaa-2 started this long ago; 1 hour if zero
		block   bool
	}{
		{"1: no newer use from the address", []store.KeyUse{old(25 * h)}, 0, true},
		{"2: the same port49d saw the new key later, an ordinary change", []store.KeyUse{old(10 * m), use(3, "aaa-2", m, 5*m)}, 0, false},
		{"2: it saw the old key after its first new one", []store.KeyUse{old(2 * m), use(3, "aaa-2", m, 10*m)}, 0, true},
		{"2: the first new one was elsewhere and long before", []store.KeyUse{old(20 * m), use(3, "aaa-1", m, h), use(3, "aaa-2", m, 5*m)}, 0, true},
		{"2: the same, over a day old", []store.KeyUse{old(30 * h), use(3, "aaa-1", 29*h, 40*h), use(3, "aaa-2", 28*h, 29*h)}, 0, false},
		{"3a: after the first new use by more than the skew, nobody here saw a new one", []store.KeyUse{old(20 * m), use(3, "aaa-1", m, h)}, 0, true},
		{"3a: and it stays when a day old", []store.KeyUse{old(25 * h), use(3, "aaa-1", m, 26*h)}, 0, true},
		{"3b: under the lag, the port49d may hold a later use", []store.KeyUse{old(5 * m), use(3, "aaa-1", m, 2*m)}, 0, true},
		{"3c: the port49d restarted since and may have lost a later use (the old use within the lag and the skew before the first new one)", []store.KeyUse{old(20 * h), use(3, "aaa-1", m, 19*h+50*m)}, 10 * h, true},
		{"3c: over a day old", []store.KeyUse{old(25 * h), use(3, "aaa-1", m, 24*h+50*m)}, 10 * h, false},
		{"3c: it started before the old use", []store.KeyUse{old(20 * h), use(3, "aaa-1", m, 19*h+50*m)}, 21 * h, false},
		{"3d: within the clocks of the first new one", []store.KeyUse{old(20 * h), use(3, "aaa-1", m, 20*h-m)}, 21 * h, true},
		{"3d: over a day old", []store.KeyUse{old(30 * h), use(3, "aaa-1", m, 30*h-m)}, 31 * h, false},
		{"3e: an ordinary leftover from before the change", []store.KeyUse{old(3 * 24 * h), use(3, "aaa-1", m, 24*h)}, 0, false},
	} {
		in := cIn()
		in.Devices = in.Devices[:1]
		in.Uses = c.uses
		if c.started != 0 {
			in.Reporters[1].Started = cNow.Add(-c.started)
		}
		s := Count(in)
		if want := map[bool]string{true: "keep", false: "can_go"}[c.block]; cVersion(t, s, "prod", 2).Answer != want {
			t.Errorf("%s: %+v", c.name, cVersion(t, s, "prod", 2))
		}
	}
}

// The line says who, which address if there are several, where and how long ago.
func TestTheBlockingLineNamesDeviceAddressServerAndTime(t *testing.T) {
	in := cIn()
	in.Devices = []Device{{Name: "fw", KeyRef: "prod", Addresses: []netip.Addr{ipOf(1), ipOf(2)}}}
	u1, u2 := cUse("fw", 1, 2, "aaa-2", 12*time.Minute), cUse("fw", 2, 3, "aaa-1", time.Minute)
	in.Uses = []store.KeyUse{u1, u2}
	d := cDevice(t, Count(in), "fw")
	want := "fw used version 2 from 192.0.2.1 at aaa-2 12 minutes ago, and hasn't used version 3 from that address yet. " +
		"If it no longer sends from that address, take the address out of the inventory. Otherwise give it version 3 and log in to it once from that address."
	if d.Reason != want {
		t.Fatalf("got %q", d.Reason)
	}
	in.Devices = in.Devices[:0]
	in.Devices = []Device{cDev("leaf-01", 1)}
	in.Uses = []store.KeyUse{cUse("leaf-01", 1, 2, "aaa-2", 12*time.Minute)}
	want = "leaf-01 used version 2 at aaa-2 12 minutes ago, and hasn't used version 3 yet. Give it version 3, then log in to it once through aaa-2."
	if d := cDevice(t, Count(in), "leaf-01"); d.Reason != want {
		t.Fatalf("got %q", d.Reason)
	}
}

func TestAnEqualTimeIsTheOldVersion(t *testing.T) {
	in := cIn()
	in.Devices = in.Devices[:1]
	in.Uses = []store.KeyUse{cUse("leaf-01", 1, 2, "aaa-2", time.Minute), cUse("leaf-01", 1, 3, "aaa-1", time.Minute)}
	// the old use at the same instant blocks; the device has changed, so it waits and shows under version 3
	wantAnswer(t, Count(in), "keep")
	if d := cDevice(t, Count(in), "leaf-01"); d.State != "current" || d.Version != 3 || d.Reason == "" {
		t.Fatalf("%+v", d)
	}
}

func TestAVersionNotYetCurrentIsNotOld(t *testing.T) {
	in := cIn()
	in.Keys[0].Versions = append(in.Keys[0].Versions, Version{Number: 4, State: "accept"})
	in.Uses[1] = cUse("leaf-02", 2, 4, "aaa-2", time.Minute)
	s := Count(in)
	if d := cDevice(t, s, "leaf-02"); d.State != "next" || d.Version != 4 {
		t.Fatalf("%+v", d)
	}
	if v := cVersion(t, s, "prod", 4); v.State != "next" || v.Answer != "" || v.Devices != 1 {
		t.Fatalf("%+v", v)
	}
	wantAnswer(t, s, "can_go")
}

func TestAnAddressTheDeviceNoLongerHasDoesNotCount(t *testing.T) {
	in := cIn()
	in.Uses[1].Addr = ipOf(99)
	if d := cDevice(t, Count(in), "leaf-02"); d.State != "not_seen" {
		t.Fatalf("%+v", d)
	}
}

func TestAnUnknownDeviceOnTheOldKeyBlocksForADay(t *testing.T) {
	in := cIn()
	in.Uses = append(in.Uses, cUse("leaf-99", 50, 2, "aaa-1", 23*time.Hour))
	s := Count(in)
	wantAnswer(t, s, "keep")
	if d := cDevice(t, s, "leaf-99"); d.State != "not_in_inventory" || d.Version != 2 {
		t.Fatalf("%+v", d)
	}
	if !strings.Contains(strings.Join(cVersion(t, s, "prod", 2).Why, "\n"), "leaf-99 used version 2 at aaa-1 23 hours ago, and this broker's inventory has no such device with this key. If the device is new, wait until the broker has it. If it was set to TLS, this ends at 2026-12-27 10:00 UTC, a day after that use.") {
		t.Fatalf("%v", cVersion(t, s, "prod", 2).Why)
	}
	in.Uses[2] = cUse("leaf-99", 50, 2, "aaa-1", 25*time.Hour)
	wantAnswer(t, Count(in), "can_go")
	in.Uses[2] = cUse("leaf-99", 50, 3, "aaa-1", time.Hour) // on the current version
	wantAnswer(t, Count(in), "can_go")
}

func TestOneRegionNeverSaysCanGo(t *testing.T) {
	in := cIn()
	in.OneRegion = true
	s := Count(in)
	wantAnswer(t, s, "not_sure")
	if !s.OneRegion || len(s.Problems) != 1 || !strings.HasPrefix(s.Problems[0], "This broker sees only its own region.") {
		t.Fatalf("%q", s.Problems)
	}
}

func TestInMemorySaysSinceWhen(t *testing.T) {
	in := cIn()
	in.InMemory = true
	in.Reporters = in.Reporters[:1]
	s := Count(in)
	if !s.InMemory || len(s.Servers) != 1 || !s.Servers[0].Started.Equal(cNow.Add(-time.Hour)) {
		t.Fatalf("%+v", s)
	}
}

func TestAnOldVersionThatIsRetiredSaysSo(t *testing.T) {
	in := cIn()
	in.Keys[0].Versions[1] = Version{Number: 2, State: "retired", RetireAt: cNow.Add(-time.Hour)}
	in.Uses[1] = cUse("leaf-02", 2, 2, "aaa-2", time.Minute)
	s := Count(in)
	v := cVersion(t, s, "prod", 2)
	if v.State != "old" || !strings.HasPrefix(v.Why[0], "port49d already refuses version 2") {
		t.Fatalf("%+v", v)
	}
}

func TestEachDeviceIsCountedOnce(t *testing.T) {
	in := cIn()
	in.Devices = append(in.Devices, cDev("leaf-03", 3), cDev("leaf-04", 4), cDev("leaf-05", 5))
	in.Devices[3].Refused = "no platform"
	in.Uses = append(in.Uses,
		cUse("leaf-04", 4, 2, "aaa-1", time.Minute),
		cUse("leaf-03", 3, 2, "aaa-1", 20*time.Minute), cUse("leaf-03", 3, 3, "aaa-1", time.Minute))
	in.TLS = 4
	s := Count(in)
	k := s.Keys[1] // lab sorts before prod
	if s.Keys[0].KeyRef != "lab" {
		k = s.Keys[0]
	}
	for _, k := range s.Keys {
		n := k.NotSeen + k.Refused
		for _, v := range k.Versions {
			n += v.Devices
		}
		if n != k.Devices {
			t.Fatalf("%s: rows add up to %d, not %d: %+v", k.KeyRef, n, k.Devices, k)
		}
	}
	_ = k
	if s.TLSDevices != 4 {
		t.Fatal(s.TLSDevices)
	}
}

// Take away the record that proves a device left the old version, or silence
// a server, and the answer is no longer can_go.
func TestNoProofNoCanGo(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for round := range 300 {
		n := 1 + rng.Intn(8)
		in := Input{Keys: cKeys(), Now: cNow}
		servers := 1 + rng.Intn(3)
		for s := range servers {
			in.Reporters = append(in.Reporters, cRep(fmt.Sprintf("aaa-%d", s), time.Duration(rng.Intn(100))*time.Second))
		}
		for i := range n {
			name := fmt.Sprintf("dev-%d", i)
			in.Devices = append(in.Devices, cDev(name, i+1))
			srv := fmt.Sprintf("aaa-%d", rng.Intn(servers))
			// the one current use; maybe an older stale use of version 2 before it
			in.Uses = append(in.Uses, cUse(name, i+1, 3, srv, time.Duration(1+rng.Intn(3000))*time.Minute))
			if rng.Intn(2) == 0 {
				in.Uses = append(in.Uses, cUse(name, i+1, 2, srv, 3100*time.Minute+time.Duration(rng.Intn(100))*time.Minute))
			}
		}
		if got := cVersion(t, Count(in), "prod", 2).Answer; got != "can_go" {
			t.Fatalf("round %d: the starting input must be can_go, got %s", round, got)
		}
		for i := range in.Uses {
			if in.Uses[i].Version != 3 {
				continue
			}
			cut := in
			cut.Uses = append(append([]store.KeyUse(nil), in.Uses[:i]...), in.Uses[i+1:]...)
			if got := cVersion(t, Count(cut), "prod", 2).Answer; got == "can_go" {
				t.Fatalf("round %d: can_go after taking away the proof for %s", round, in.Uses[i].Device)
			}
		}
		for s := range in.Reporters {
			cut := in
			cut.Reporters = append([]store.KeyReporter(nil), in.Reporters...)
			cut.Reporters[s].At = cNow.Add(-Silent - time.Second)
			if got := cVersion(t, Count(cut), "prod", 2).Answer; got == "can_go" {
				t.Fatalf("round %d: can_go with %s silent", round, in.Reporters[s].Server)
			}
		}
	}
}

func TestSentencesArePlainAndAgreeInNumber(t *testing.T) {
	in := cIn()
	in.Devices = append(in.Devices, cDev("leaf-03", 3), cDev("leaf-04", 4))
	in.Devices[3].Refused = "no platform"
	in.Uses = append(in.Uses, cUse("leaf-03", 3, 2, "aaa-1", time.Minute), cUse("leaf-99", 50, 2, "aaa-1", time.Hour))
	in.Reporters[1] = cRep("aaa-2", 3*time.Hour)
	var all []string
	for _, s := range []api.KeyStatus{Count(in), Count(cIn())} {
		all = append(all, s.Problems...)
		for _, k := range s.Keys {
			for _, v := range k.Versions {
				all = append(all, v.Why...)
			}
		}
	}
	for _, sentence := range all {
		if w := plainwords.Find(sentence); len(w) > 0 {
			t.Errorf("%q has %v", sentence, w)
		}
	}
	s := Count(in)
	if got := cVersion(t, s, "prod", 2).Why[0]; !strings.HasPrefix(got, "Keep version 2: 2 devices still use it") {
		t.Fatalf("%q", got)
	}
	in2 := cIn()
	in2.Uses[1] = cUse("leaf-02", 2, 2, "aaa-2", time.Minute)
	if got := cVersion(t, Count(in2), "prod", 2).Why[0]; got != "Keep version 2: 1 device still uses it." {
		t.Fatalf("%q", got)
	}
}

func TestTwoPort49dWithOneNameMakeTheAnswerNotSure(t *testing.T) {
	in := cIn()
	in.Reporters[1].Doubled = cNow.Add(-23 * time.Hour)
	s := Count(in)
	wantAnswer(t, s, "not_sure")
	want := "Two port49d servers use the name aaa-2, so port49 can't tell them apart. Give each its own hostname, then restart them after checking that the store is reachable, because a start waits for it. port49 is sure again a day after that."
	if len(s.Problems) != 1 || s.Problems[0] != want {
		t.Fatalf("%q", s.Problems)
	}
	in.Reporters[1].Doubled = cNow.Add(-24*time.Hour - time.Second)
	s = Count(in)
	wantAnswer(t, s, "can_go")
	if len(s.Problems) != 0 {
		t.Fatalf("%q", s.Problems)
	}
}
