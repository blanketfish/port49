package keystatus

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/keyuse"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

// Item 1 of the second review: port49d admits only the addresses its own
// inventory has, so an old use from an address this broker doesn't give the
// device shows the broker is behind.
func TestAnOldUseFromAnAddressTheBrokerLacksBlocks(t *testing.T) {
	in := cIn()
	in.Uses = append(in.Uses, cUse("leaf-01", 77, 2, "aaa-1", time.Minute))
	s := Count(in)
	v := cVersion(t, s, "prod", 2)
	if v.Answer != "keep" {
		t.Fatalf("an old use from an address the inventory lacks must block: %+v", v)
	}
	all := strings.Join(v.Why, "\n")
	for _, want := range []string{"leaf-01", "192.0.2.77", "aaa-1", "inventory"} {
		if !strings.Contains(all, want) {
			t.Errorf("the sentence must name %q:\n%s", want, all)
		}
	}
}

// After a day the old use from that address no longer blocks.
func TestAnOldUseFromAnAddressTheBrokerLacksEndsAfterADay(t *testing.T) {
	in := cIn()
	in.Uses = append(in.Uses, cUse("leaf-01", 77, 2, "aaa-1", 25*time.Hour))
	wantAnswer(t, Count(in), "can_go")
}

// Item 3: the old key is used at aaa-2 every 30 seconds, aaa-2's clock is 85
// seconds behind, and the passes vary by a microsecond. Never "can go".
func TestAClockThatIsBehindDoesNotMakeAnOldUseLookOldEnough(t *testing.T) {
	behind := 85 * time.Second
	now := cNow
	mem := memory.New(func() time.Time { return now })
	var early time.Duration
	a := keyuse.New("aaa-1", func() time.Time { return now })
	b := keyuse.New("aaa-2", func() time.Time { return now.Add(-behind - early) })
	for s := 0; s < 3600; s++ {
		now = cNow.Add(time.Duration(s) * time.Second)
		if s%30 == 1 {
			b.Mark("leaf-01", "prod", 2, ipOf(1))
			if s > 360 {
				a.Mark("leaf-01", "prod", 3, ipOf(1))
			}
		}
		if s%30 == 0 {
			_ = a.Save(context.Background(), mem)
			early += time.Microsecond
			_ = b.Save(context.Background(), mem)
		}
		if s > 400 {
			us, rs, _ := mem.KeyUses(context.Background())
			if got := cVersion(t, Count(oneDevice(us, rs, now)), "prod", 2).Answer; got == "can_go" {
				t.Fatalf("second %d: can go while the old key is used every 30 seconds at aaa-2", s)
			}
		}
	}
}

// Item 2: two devices behind one address; one has the new key and logs in
// daily, the other used the old key 25 hours ago at the same port49d. After a
// day "can go" says whom to check first, and every such device is on its own line.
func TestAnOldUseLetGoAfterADayIsNamedInCanGo(t *testing.T) {
	in := cIn()
	in.Devices = in.Devices[:1]
	n := cUse("leaf-01", 1, 3, "aaa-1", time.Minute)
	n.First = cNow.Add(-10 * 24 * time.Hour)
	in.Uses = []store.KeyUse{n, cUse("leaf-01", 1, 2, "aaa-1", 23*time.Hour)}
	v := cVersion(t, Count(in), "prod", 2)
	if v.Answer != "keep" || !strings.Contains(strings.Join(v.Why, "\n"), "It counts until 2026-12-27 10:00 UTC") {
		t.Fatalf("at 23 hours it counts and says until when: %+v", v)
	}
	in.Uses[1] = cUse("leaf-01", 1, 2, "aaa-1", 25*time.Hour)
	s := Count(in)
	v = cVersion(t, s, "prod", 2)
	want := "Check leaf-01 first: it used version 2 at aaa-1 25 hours ago, after it had used version 3."
	if v.Answer != "can_go" || len(v.Why) != 2 || v.Why[1] != want {
		t.Fatalf("at 25 hours: %+v", v)
	}
	if d := cDevice(t, s, "leaf-01"); d.Reason != want {
		t.Fatalf("--devices must say it too: %q", d.Reason)
	}
}

func TestSixDevicesToCheckAreFiveAndAMore(t *testing.T) {
	in := cIn()
	in.Devices, in.Uses = nil, nil
	for i := 1; i <= 6; i++ {
		name := fmt.Sprintf("leaf-%02d", i)
		in.Devices = append(in.Devices, cDev(name, i))
		n := cUse(name, i, 3, "aaa-1", time.Minute)
		n.First = cNow.Add(-10 * 24 * time.Hour)
		in.Uses = append(in.Uses, n, cUse(name, i, 2, "aaa-1", 25*time.Hour))
	}
	v := cVersion(t, Count(in), "prod", 2)
	if v.Answer != "can_go" || len(v.Why) != 7 || v.Why[6] != "And 1 more." {
		t.Fatalf("%q", v.Why)
	}
}

// Item 4: an address that has never sent anything does not block, and is said.
func TestAnAddressNeverSeenIsSaidInCanGo(t *testing.T) {
	in := cIn()
	in.Devices = []Device{{Name: "fw-1", KeyRef: "prod", Addresses: []netip.Addr{ipOf(21), ipOf(22)}}}
	in.Uses = []store.KeyUse{cUse("fw-1", 21, 3, "aaa-1", time.Minute)}
	v := cVersion(t, Count(in), "prod", 2)
	if v.Answer != "can_go" || len(v.Why) != 2 || v.Why[1] != "port49 has never seen fw-1 use 192.0.2.22." {
		t.Fatalf("%+v", v)
	}
	if strings.Contains(v.Why[0], "from every address it has") || !strings.Contains(v.Why[0], "from every address port49 has seen it use") {
		t.Fatalf("the sentence must not claim an address that was never seen: %q", v.Why[0])
	}
}

// Item 5: a device that has changed is not said to "still use" the version, and
// each reason says what ends it.
func TestEachBlockingReasonSaysWhatEndsIt(t *testing.T) {
	changed := func(oldAgo time.Duration, firstAgo time.Duration, oldServer string) Input {
		in := cIn()
		in.Devices = in.Devices[:1]
		n := cUse("leaf-01", 1, 3, "aaa-1", time.Minute)
		n.First = cNow.Add(-firstAgo)
		in.Uses = []store.KeyUse{n, cUse("leaf-01", 1, 2, oldServer, oldAgo)}
		return in
	}
	for _, c := range []struct {
		name string
		in   Input
		want []string
		not  []string
	}{
		{"went back (rule 2)", changed(3*time.Hour, 10*24*time.Hour, "aaa-1"),
			[]string{"has changed and is waiting for port49 to be sure", "It counts until 2026-12-28 06:00 UTC, in case another device behind the same address still has the old key."},
			[]string{"still uses"}},
		{"a server the device hasn't used with the new key (3a)", changed(3*time.Hour, 5*time.Hour, "aaa-2"),
			[]string{"1 device still uses it", "Give it version 3 for aaa-2, then log in to it once through that server. This ends when it uses version 3 there."}, nil},
		{"under the lag (3b)", changed(8*time.Minute, 2*time.Minute, "aaa-2"),
			[]string{"has changed and is waiting", "Ask again in 5 minutes."}, []string{"still uses"}},
	} {
		v := cVersion(t, Count(c.in), "prod", 2)
		all := strings.Join(v.Why, "\n")
		for _, w := range c.want {
			if !strings.Contains(all, w) {
				t.Errorf("%s: missing %q in\n%s", c.name, w, all)
			}
		}
		for _, w := range c.not {
			if strings.Contains(all, w) {
				t.Errorf("%s: must not say %q in\n%s", c.name, w, all)
			}
		}
	}
}

// Third review, 2: an old use from an address the broker still lacks, a day old, is named in "can go".
func TestAnOldUseFromAnAddressTheBrokerLacksIsCheckedFirstAfterADay(t *testing.T) {
	in := cIn()
	in.Uses = append(in.Uses, cUse("leaf-01", 77, 2, "aaa-1", 25*time.Hour))
	v := cVersion(t, Count(in), "prod", 2)
	want := "Check leaf-01 first: it used version 2 from 192.0.2.77 at aaa-1 25 hours ago, and this broker's inventory doesn't have that address for it."
	if v.Answer != "can_go" || len(v.Why) != 2 || v.Why[1] != want {
		t.Fatalf("%+v", v)
	}
}

// Later 1: a device with a block that means "still uses it" and one that only waits shows the first.
func TestADeviceThatStillUsesItIsShownBeforeOneThatOnlyWaits(t *testing.T) {
	in := cIn()
	in.Devices = in.Devices[:1]
	n := cUse("leaf-01", 1, 3, "aaa-1", time.Minute)
	n.First = cNow.Add(-10 * 24 * time.Hour)
	// aaa-2: old key three days ago (never saw the new one: still uses); aaa-1: went back three hours ago (waits)
	in.Uses = []store.KeyUse{n, cUse("leaf-01", 1, 2, "aaa-2", 3*24*time.Hour), cUse("leaf-01", 1, 2, "aaa-1", 3*time.Hour)}
	s := Count(in)
	if r := cDevice(t, s, "leaf-01").Reason; !strings.Contains(r, "Give it version 3 for aaa-2") {
		t.Fatalf("the block that still uses it must come first: %q", r)
	}
}

// Later 2: a device that has changed and only waits is counted under the version it uses now.
func TestADeviceThatHasChangedAndWaitsIsCountedUnderTheVersionItUsesNow(t *testing.T) {
	in := cIn()
	in.Devices = in.Devices[:1]
	n := cUse("leaf-01", 1, 3, "aaa-1", time.Minute)
	n.First = cNow.Add(-10 * 24 * time.Hour)
	in.Uses = []store.KeyUse{n, cUse("leaf-01", 1, 2, "aaa-1", 3*time.Hour)}
	s := Count(in)
	if v := cVersion(t, s, "prod", 3); v.Devices != 1 {
		t.Fatalf("version 3 must count the device: %+v", v)
	}
	v := cVersion(t, s, "prod", 2)
	if v.Devices != 0 || v.Answer != "keep" || !strings.Contains(v.Why[0], "has changed and is waiting") {
		t.Fatalf("version 2 must not count it, and the sentence names it: %+v", v)
	}
}

// Later 3: after a day, rule 2's second clause alone (the device never went back at that port49d) is not on the list.
func TestAnOldUseNotAfterTheFirstNewUseHereIsNotOnTheCheckList(t *testing.T) {
	in := cIn()
	in.Devices = in.Devices[:1]
	// first new use at aaa-2 is 26 h ago; the old use at aaa-2 is 25 h ago, after it? no: before F_S, but more than Skew after F (at aaa-1, 40 h ago)
	f1 := cUse("leaf-01", 1, 3, "aaa-1", time.Minute)
	f1.First = cNow.Add(-40 * time.Hour)
	f2 := cUse("leaf-01", 1, 3, "aaa-2", time.Minute)
	f2.First = cNow.Add(-24 * time.Hour)
	in.Uses = []store.KeyUse{f1, f2, cUse("leaf-01", 1, 2, "aaa-2", 25*time.Hour)}
	v := cVersion(t, Count(in), "prod", 2)
	if v.Answer != "can_go" || len(v.Why) != 1 {
		t.Fatalf("a staggered change must not be on the list after a day: %+v", v)
	}
}

// Later 5: a server called port49d is "port49d", not "port49d on port49d".
func TestAServerNamedPort49dIsNotSaidTwice(t *testing.T) {
	in := cIn()
	in.Reporters = []store.KeyReporter{cRep("port49d", 30*time.Second)}
	for i := range in.Uses {
		in.Uses[i].Server = "port49d"
	}
	v := cVersion(t, Count(in), "prod", 2)
	if strings.Contains(v.Why[0], "port49d on port49d") || !strings.Contains(v.Why[0], "and port49d is reporting.") {
		t.Fatalf("%q", v.Why[0])
	}
}
