package keystatus

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/keyuse"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

// The four ways to a wrong answer that the review of this feature found, each as
// the real trackers and a store produce it.

func oneDevice(uses []store.KeyUse, rs []store.KeyReporter, now time.Time) Input {
	in := cIn()
	in.Devices = in.Devices[:1]
	in.Uses, in.Reporters, in.Now = uses, rs, now
	return in
}

// Probe 1: a device with a key for each port49d, changed at aaa-1 and not at
// aaa-2, uses both. The old key is in use, whatever the time.
func TestADeviceWithAKeyForEachServerIsNotDoneWhileOneHasTheOldOne(t *testing.T) {
	now := cNow
	clk := func() time.Time { return now }
	mem := memory.New(clk)
	a, b := keyuse.New("aaa-1", clk), keyuse.New("aaa-2", clk)
	ctx := context.Background()
	for i := range 24 * 60 * 2 { // a day, a pass every 30 seconds
		if i%60 == 0 { // every half hour: the old key at aaa-2, a second later the new one at aaa-1
			b.Mark("leaf-01", "prod", 2, ipOf(1))
			now = now.Add(time.Second)
			a.Mark("leaf-01", "prod", 3, ipOf(1))
		}
		now = now.Add(30 * time.Second)
		_ = a.Save(ctx, mem)
		_ = b.Save(ctx, mem)
		us, rs, _ := mem.KeyUses(ctx)
		if got := cVersion(t, Count(oneDevice(us, rs, now)), "prod", 2).Answer; got == "can_go" {
			t.Fatalf("pass %d: version 2 can go while the device still uses it at aaa-2", i)
		}
	}
}

// Probe 2: one inventory device with two addresses (a pair), one member on the
// old key and one on the new, both to one port49d.
func TestAPairWithOneMemberOnTheOldKeyIsNotDone(t *testing.T) {
	now := cNow
	clk := func() time.Time { return now }
	mem := memory.New(clk)
	tr := keyuse.New("aaa-1", clk)
	ctx := context.Background()
	for range 60 {
		tr.Mark("fw", "prod", 2, ipOf(1))
		now = now.Add(time.Second)
		tr.Mark("fw", "prod", 3, ipOf(2))
		now = now.Add(29 * time.Second)
		_ = tr.Save(ctx, mem)
	}
	us, rs, _ := mem.KeyUses(ctx)
	in := Input{Devices: []Device{{Name: "fw", KeyRef: "prod", Addresses: []netip.Addr{ipOf(1), ipOf(2)}}},
		Keys: cKeys(), Uses: us, Reporters: rs, Now: now}
	s := Count(in)
	if v := cVersion(t, s, "prod", 2); v.Answer != "keep" {
		t.Fatalf("version 2: %+v", v)
	}
	if d := cDevice(t, s, "fw"); d.State != "old" || !strings.Contains(d.Reason, ipOf(1).String()) {
		t.Fatalf("the device and its address: %+v", d)
	}
}

// Probe 3: the broker's inventory has the device under another key_ref than
// the one it just used.
func TestAUseOfAnOldVersionByADeviceUnderAnotherKeyBlocks(t *testing.T) {
	in := cIn()
	in.Devices[1].KeyRef = "lab"
	in.Uses[1] = cUse("leaf-02", 2, 2, "aaa-2", time.Minute)
	s := Count(in)
	v := cVersion(t, s, "prod", 2)
	if v.Answer != "keep" || !strings.Contains(strings.Join(v.Why, "\n"), "leaf-02") {
		t.Fatalf("%+v", v)
	}
}

// Probe 4: back from version 3 to 2 after a leak: 3 is accepted with a last
// day, and is old, whatever its number.
func TestAVersionWithALastDayAboveTheCurrentOneIsOld(t *testing.T) {
	in := cIn()
	in.Keys[0].Versions = []Version{{Number: 2, State: "current"},
		{Number: 3, State: "accept", RetireAt: cNow.Add(24 * time.Hour)}}
	s := Count(in) // both devices used 3 a minute ago
	v3 := cVersion(t, s, "prod", 3)
	if v3.State != "old" || v3.Answer != "keep" {
		t.Fatalf("version 3: %+v", v3)
	}
	if d := cDevice(t, s, "leaf-01"); d.State != "old" || d.Version != 3 {
		t.Fatalf("%+v", d)
	}
}

func why(t *testing.T, s api.KeyStatus, version int) string {
	t.Helper()
	return strings.Join(cVersion(t, s, "prod", version).Why, "\n")
}

// A clean stop leaves a record that says stopped: it is no problem, and it is
// no server that reports.
func TestAStoppedServerIsNoProblemAndNotReporting(t *testing.T) {
	in := cIn()
	in.Reporters[1].Stopped = true
	in.Uses[1].Server = "aaa-1"
	s := Count(in)
	wantAnswer(t, s, "can_go")
	if len(s.Problems) != 0 || s.Servers[1].State != "stopped" {
		t.Fatalf("%q %+v", s.Problems, s.Servers)
	}
	if got := why(t, s, 2); !strings.Contains(got, "port49d on aaa-1 is reporting") || strings.Contains(got, "aaa-2") {
		t.Fatalf("the sentence names the servers that report: %s", got)
	}
	in.Reporters[0].Stopped = true // none is running
	s = Count(in)
	wantAnswer(t, s, "not_sure")
	if len(s.Problems) != 1 || !strings.HasPrefix(s.Problems[0], "No port49d is reporting. The last one to report") {
		t.Fatalf("%q", s.Problems)
	}
}

// A port49d that stored uses and has no record of its own (an older one, or
// one that can't report) is named, and holds the answer back.
func TestAServerWithUsesAndNoRecordIsNamed(t *testing.T) {
	in := cIn()
	in.Reporters = in.Reporters[:1] // only aaa-1 reports; aaa-2's use is in the store
	s := Count(in)
	wantAnswer(t, s, "not_sure")
	if len(s.Problems) != 1 || !strings.Contains(s.Problems[0], "port49d on aaa-2 has stored uses and no record of its own") {
		t.Fatalf("%q", s.Problems)
	}
	in.Uses[1].At = cNow.Add(-KeepReporters - time.Hour) // not in the last 7 days: forgotten
	in.Uses[1].First = in.Uses[1].At
	if len(Count(in).Problems) != 0 {
		t.Fatal("a use older than a week still names a server")
	}
}

// With no device in the inventory under a key, its old version never goes.
func TestAKeyNoDeviceHasNeverCanGo(t *testing.T) {
	in := cIn()
	in.Devices, in.Uses = nil, []store.KeyUse{cUse("leaf-02", 2, 2, "aaa-2", 25*time.Hour)}
	s := Count(in)
	v := cVersion(t, s, "prod", 2)
	if v.Answer == "can_go" || !strings.Contains(why(t, s, 2), "No device in this broker's inventory has this key.") {
		t.Fatalf("%+v", v)
	}
}

// When nothing reports, the servers come first and nobody is asked to log in.
func TestWhileNothingReportsTheServerProblemComesFirstAndNobodyIsToLogIn(t *testing.T) {
	in := cIn()
	in.Reporters = nil
	in.Uses = in.Uses[:1] // leaf-02 not seen
	s := Count(in)
	v := cVersion(t, s, "prod", 2)
	if len(v.Why) < 2 || !strings.HasPrefix(v.Why[1], "No port49d has reported yet.") {
		t.Fatalf("%q", v.Why)
	}
	if strings.Contains(why(t, s, 2), "Log in to each") {
		t.Fatalf("%q", v.Why)
	}
	in.Reporters = []store.KeyReporter{cRep("aaa-1", time.Second)}
	if !strings.Contains(why(t, Count(in), 2), "Log in to each once") {
		t.Fatal("with a server reporting, the advice is to log in")
	}
}

// An old version is retired: it says so, and when nobody uses it, that it can be taken out.
func TestARetiredVersionNobodyUsesSaysItCanBeTakenOut(t *testing.T) {
	in := cIn()
	in.Keys[0].Versions = []Version{{Number: 3, State: "current"},
		{Number: 2, State: "retired"}}
	s := Count(in)
	v := cVersion(t, s, "prod", 2)
	if v.Answer != "can_go" || v.LastDay != "" ||
		v.Why[0] != "port49d already refuses version 2. No device is known to use it, so you can take it out of the policy and delete its key file." {
		t.Fatalf("%+v", v)
	}
	in.Keys[0].Versions = []Version{{Number: 3, State: "current"}, {Number: 2, State: "accept", RetireAt: cNow.Add(-24 * time.Hour)}}
	if v := cVersion(t, Count(in), "prod", 2); v.LastDay != "" {
		t.Fatalf("a day that is past: %+v", v)
	}
}

// A version above the current one that is accepted with no last day is next,
// and has a line when devices use it.
func TestANextVersionDevicesUseHasALine(t *testing.T) {
	in := cIn()
	in.Keys[0].Versions = append(in.Keys[0].Versions, Version{Number: 4, State: "accept"})
	in.Uses[1] = cUse("leaf-02", 2, 4, "aaa-2", time.Minute)
	v := cVersion(t, Count(in), "prod", 4)
	if v.State != "next" || len(v.Why) != 1 || v.Why[0] != "Version 4 is not current yet, and 1 device already uses it." {
		t.Fatalf("%+v", v)
	}
}

// Many devices on the old key: five are named and the rest counted.
func TestOnlyFiveBlockersAreNamed(t *testing.T) {
	in := cIn()
	in.Devices, in.Uses = nil, nil
	for i := 1; i <= 8; i++ {
		name := string(rune('a'+i)) + "-sw"
		in.Devices = append(in.Devices, cDev(name, i))
		in.Uses = append(in.Uses, cUse(name, i, 2, "aaa-1", time.Minute))
	}
	s := Count(in)
	got := cVersion(t, s, "prod", 2).Why
	if len(got) != 1+5+1 || got[len(got)-1] != "And 3 more." || got[0] != "Keep version 2: 8 devices still use it." {
		t.Fatalf("%q", got)
	}
}

// An old use is written again only every ten minutes, so the stored time can
// be ten minutes behind the truth. The device here uses the old key at aaa-2
// all the time, and the new one at aaa-1 from the fifth minute: stored, the old
// use is from minute 0, before the first new one, and still blocks.
func TestAnOldUseStoredTenMinutesBehindStillBlocks(t *testing.T) {
	now := cNow
	clk := func() time.Time { return now }
	mem := memory.New(clk)
	a, b := keyuse.New("aaa-1", clk), keyuse.New("aaa-2", clk)
	ctx := context.Background()
	for minute := range 9 {
		now = cNow.Add(time.Duration(minute) * time.Minute)
		b.Mark("leaf-01", "prod", 2, ipOf(1)) // every minute
		if minute >= 5 {
			a.Mark("leaf-01", "prod", 3, ipOf(1))
		}
		_ = a.Save(ctx, mem)
		_ = b.Save(ctx, mem)
		us, rs, _ := mem.KeyUses(ctx)
		if got := cVersion(t, Count(oneDevice(us, rs, now)), "prod", 2).Answer; got == "can_go" {
			t.Fatalf("minute %d: version 2 can go while the device uses it at aaa-2 (stored: %+v)", minute, us)
		}
	}
}

// The everyday case: a thousand devices that a poller visits every five minutes
// at each port49d, changed one after the other (a device gets its new key for
// every port49d at once). "Can go" comes no later than 15 minutes after the last
// device's first use of the new key, not a day.
func TestAPolledFleetCanGoWithinFifteenMinutesOfTheLastChange(t *testing.T) {
	for _, servers := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d port49d", servers), func(t *testing.T) {
			const n = 1000
			now := cNow
			clk := func() time.Time { return now }
			mem := memory.New(clk)
			trs := make([]*keyuse.Tracker, servers)
			for i := range trs {
				trs[i] = keyuse.New(fmt.Sprintf("aaa-%d", i+1), clk)
			}
			ctx := context.Background()
			in := Input{Keys: cKeys(), Now: now}
			for i := range n {
				in.Devices = append(in.Devices, Device{Name: fmt.Sprintf("dev-%d", i), KeyRef: "prod", Addresses: []netip.Addr{netip.AddrFrom4([4]byte{10, 0, byte(i / 250), byte(i%250 + 1)})}})
			}
			changeAt := func(i int) time.Duration { return time.Hour + time.Duration(i)*3*time.Second }
			var lastNew, canGo time.Time
			for step := 0; step < 2*60*4; step++ { // four hours in half minutes
				since := now.Sub(cNow)
				for i := range n {
					if (step*30)%300 != (i%10)*30 { // polled every five minutes, spread over ten half minutes
						continue
					}
					v := 2
					if since >= changeAt(i) {
						v = 3
						if i == n-1 && lastNew.IsZero() {
							lastNew = now
						}
					}
					for _, tr := range trs {
						tr.Mark(in.Devices[i].Name, "prod", v, in.Devices[i].Addresses[0])
					}
				}
				for _, tr := range trs {
					if err := tr.Save(ctx, mem); err != nil {
						t.Fatal(err)
					}
				}
				in.Uses, in.Reporters, _ = mem.KeyUses(ctx)
				in.Now = now
				if !lastNew.IsZero() && canGo.IsZero() && cVersion(t, Count(in), "prod", 2).Answer == "can_go" {
					canGo = now
				}
				now = now.Add(30 * time.Second)
			}
			if lastNew.IsZero() || canGo.IsZero() || canGo.Sub(lastNew) > 15*time.Minute {
				t.Fatalf("the last device's first new use at %v, can go at %v", lastNew, canGo)
			}
			// port49d restarts two hours after the changes: every use of the new key is later than
			// the old ones at the same port49d, so the answer stays "can go" (3c needs no later new use).
			for i := range in.Reporters {
				in.Reporters[i].Started = in.Now.Add(-2 * time.Hour)
			}
			if got := cVersion(t, Count(in), "prod", 2).Answer; got != "can_go" {
				t.Fatalf("after a late restart of every port49d the answer is %s", got)
			}
			t.Logf("%d port49d: the last device changed at %v, can go %v later", servers, lastNew.Sub(cNow), canGo.Sub(lastNew))
		})
	}
}
