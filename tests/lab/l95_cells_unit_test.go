//go:build lab

package lab

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestL95PlansCoverEveryOffsetAndRotate(t *testing.T) {
	ps := l95Plans("cmd")
	if len(ps) != 21 {
		t.Fatalf("%d cmd plans, want 21", len(ps))
	}
	count := map[time.Duration]int{}
	users := 0
	for _, p := range ps {
		count[p.Offset]++
		if p.Kind != "cmd" {
			t.Fatalf("kind %q", p.Kind)
		}
		if p.Boundary == "show users" {
			users++
		}
	}
	if len(count) != 7 || users != 14 {
		t.Fatalf("offsets %v, show users %d", count, users)
	}
	for off, n := range count {
		if n != 3 {
			t.Errorf("offset %v appears %d times", off, n)
		}
	}
	order := func(r int) []time.Duration {
		var o []time.Duration
		for _, p := range ps[r*7 : r*7+7] {
			o = append(o, p.Offset)
		}
		return o
	}
	for a := 0; a < 3; a++ {
		for b := a + 1; b < 3; b++ {
			if slices.Equal(order(a), order(b)) {
				t.Errorf("repetitions %d and %d run in the same order", a, b)
			}
		}
	}
	if ps[0].Offset != -500*time.Millisecond || ps[7].Boundary != "show version" || ps[0].Boundary != "show users" || ps[14].Boundary != "show users" {
		t.Errorf("first plan or boundaries wrong: %+v %+v", ps[0], ps[7])
	}
	ex := l95Plans("exit")
	if len(ex) != 6 {
		t.Fatalf("%d exit plans", len(ex))
	}
	for _, p := range ex {
		if p.Kind != "exit" || p.Boundary != "exit" {
			t.Errorf("%+v", p)
		}
	}
	if ex[0].Offset != 250*time.Millisecond || ex[2].Offset != 750*time.Millisecond || ex[3].Offset != 250*time.Millisecond {
		t.Errorf("exit offsets %+v", ex)
	}
}

func TestL95DueIsTheLastRecordPlusIdle(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	evs := []l94Event{{TS: at}, {TS: at.Add(300 * time.Millisecond)}}
	due, ok := l95Due(evs, 30*time.Second)
	if !ok || !due.Equal(at.Add(30*time.Second+300*time.Millisecond)) {
		t.Fatal(due, ok)
	}
	if _, ok := l95Due(nil, 30*time.Second); ok {
		t.Fatal("no records must not give a due time")
	}
}

func TestL95ClosedPicksTheFINNearDue(t *testing.T) {
	due := time.Unix(1_800_000_030, 0)
	conns := []l73Conn{
		{DevicePort: 1, ServerFINAt: due.Add(3 * time.Second), End: "server-fin"},
		{DevicePort: 2, DeviceFINAt: due.Add(-time.Second), End: "device-fin"},
		{DevicePort: 3, DeviceFINAt: due.Add(-time.Second), ServerFINAt: due.Add(10 * time.Millisecond), End: "device-fin"},
	}
	if c := l95Closed(conns, due); c != nil {
		t.Fatalf("got port %d", c.DevicePort)
	}
	conns = append(conns, l73Conn{DevicePort: 4, ServerFINAt: due.Add(5 * time.Millisecond), End: "server-fin"})
	if c := l95Closed(conns, due); c == nil || c.DevicePort != 4 {
		t.Fatalf("%+v", c)
	}
}

func TestL95MarksCountsInsideTheWindowOnly(t *testing.T) {
	kept := strings.Join([]string{
		"RP/0/RP0/CPU0:Dec  6 12:45:42.620 UTC: tacacsd[1139]: Sending error message to client - 'TACACS' detected the 'fatal' condition 'No server available to send the request'",
		"RP/0/RP0/CPU0:Dec  6 12:45:45.092 UTC: tacacsd[1139]: %<LONG> : Connection to TACACS+ server 172.100.100.1/300 failed [server-private: No], SSL Error:System call error.",
		"RP/0/RP0/CPU0:Dec  6 12:45:46.000 UTC: tacacsd[1139]: Server 172.100.100.1 marked dead",
		"RP/0/RP0/CPU0:Dec  6 12:45:46.500 UTC: tacacsd[1139]: falling back to local",
		"RP/0/RP0/CPU0:Dec  6 12:45:55.310 UTC: tacacsd[1139]: Sending error message to client - 'TACACS' detected the 'fatal' condition 'No server available to send the request'",
		"RP/0/RP0/CPU0:Dec  6 12:45:56.000 UTC: tacacsd[1139]: [tacacs_server_probe] 172.100.100.1/300: Probe attempt 4",
	}, "\n")
	from := time.Date(2026, 12, 6, 12, 45, 42, 0, time.UTC)
	m := l95Marks(kept, from, from.Add(5*time.Second), 2026)
	if m["no_server"] != 1 || m["ssl_error"] != 1 || m["dead"] != 1 || m["fallback"] != 1 || m["probe_failed"] != 0 || m["marked_up"] != 0 {
		t.Fatalf("%v", m)
	}
	if m := l95Marks(kept, from.Add(12*time.Second), from.Add(20*time.Second), 2026); m["no_server"] != 1 || len(m) != 1 {
		t.Fatalf("%v", m)
	}
}

func TestL95GradeVerdicts(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	fin := at.Add(30 * time.Second)
	closed := func(wrote, rst bool) *l73Conn {
		c := &l73Conn{DevicePort: 1, ServerFINAt: fin, End: "server-fin"}
		if wrote {
			c.DeviceWroteAfterServerFINAt = fin.Add(400 * time.Millisecond)
		}
		if rst {
			c.ServerRSTAt = fin.Add(401 * time.Millisecond)
		}
		return c
	}
	newer := l73Conn{DevicePort: 2, SYNAt: fin.Add(500 * time.Millisecond)}
	rec := func(after time.Duration) *l94Event {
		return &l94Event{TS: fin.Add(after), Event: "authorize_command"}
	}
	typedAt := func(cmd string, after time.Duration, denied bool) l80Typed {
		return l80Typed{Command: cmd, At: fin.Add(after), Denied: denied}
	}
	cases := []struct {
		name   string
		plan   l95Plan
		x      l80Typed
		rec    *l94Event
		closed *l73Conn
		conns  []l73Conn
		want   string
	}{
		{"held", l95Plan{"cmd", -500 * time.Millisecond, "show version"}, typedAt("show version", -500*time.Millisecond, false), rec(-450 * time.Millisecond), nil, nil, "held"},
		{"resent", l95Plan{"cmd", 500 * time.Millisecond, "show users"}, typedAt("show users", 300*time.Millisecond, true), rec(550 * time.Millisecond), closed(true, true), []l73Conn{newer}, "resent"},
		{"reconnected", l95Plan{"cmd", 700 * time.Millisecond, "show users"}, typedAt("show users", 700*time.Millisecond, true), rec(900 * time.Millisecond), closed(false, false), []l73Conn{newer}, "reconnected"},
		{"delayed", l95Plan{"cmd", 500 * time.Millisecond, "show version"}, typedAt("show version", 500*time.Millisecond, false), rec(1700 * time.Millisecond), closed(true, true), []l73Conn{newer}, "delayed"},
		{"lost cmd error", l95Plan{"cmd", 500 * time.Millisecond, "show version"}, l80Typed{Command: "show version", At: fin.Add(500 * time.Millisecond), Err: true}, nil, closed(true, true), nil, "lost"},
		{"lost cmd refused", l95Plan{"cmd", 500 * time.Millisecond, "show version"}, typedAt("show version", 500*time.Millisecond, true), nil, closed(false, false), nil, "lost"},
		{"lost exit", l95Plan{"exit", 500 * time.Millisecond, "exit"}, typedAt("exit", 500*time.Millisecond, false), nil, closed(true, true), nil, "lost"},
		{"local denied ran", l95Plan{"cmd", 500 * time.Millisecond, "show users"}, typedAt("show users", 500*time.Millisecond, false), rec(520 * time.Millisecond), closed(false, false), []l73Conn{newer}, "local"},
		{"local no record", l95Plan{"cmd", 500 * time.Millisecond, "show version"}, typedAt("show version", 500*time.Millisecond, false), nil, closed(false, false), nil, "local"},
		{"unmeasured", l95Plan{"cmd", 500 * time.Millisecond, "show version"}, typedAt("show version", 500*time.Millisecond, false), rec(520 * time.Millisecond), nil, nil, "unmeasured"},
		{"lost exit with no FIN", l95Plan{"exit", 500 * time.Millisecond, "exit"}, typedAt("exit", 500*time.Millisecond, false), nil, nil, nil, "lost"},
		{"local with no FIN", l95Plan{"cmd", 500 * time.Millisecond, "show users"}, typedAt("show users", 500*time.Millisecond, false), rec(520 * time.Millisecond), nil, nil, "local"},
		{"lost cmd with no FIN", l95Plan{"cmd", 500 * time.Millisecond, "show version"}, typedAt("show version", 500*time.Millisecond, true), nil, nil, nil, "lost"},
		{"exit reconnected", l95Plan{"exit", 500 * time.Millisecond, "exit"}, typedAt("exit", 500*time.Millisecond, false), rec(600 * time.Millisecond), closed(false, false), []l73Conn{newer}, "reconnected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := l95Cycle{Plan: tc.plan, Due: fin}
			l95Grade(&c, tc.x, tc.rec, tc.closed, tc.conns)
			if c.Verdict != tc.want {
				t.Fatalf("verdict %q, want %q: %+v", c.Verdict, tc.want, c)
			}
		})
	}
	c := l95Cycle{Plan: l95Plan{"cmd", 500 * time.Millisecond, "show users"}}
	l95Grade(&c, typedAt("show users", 300*time.Millisecond, true), rec(550*time.Millisecond), closed(true, true), []l73Conn{newer})
	if !c.Measured || !c.Asked || !c.ResetWrite || !c.NewConn || c.Offset < 0.29 || c.Offset > 0.31 || c.LatencyS < 0.24 || c.LatencyS > 0.26 {
		t.Fatalf("%+v", c)
	}
}

func TestL95GradeKeepsAWriteAfterTheFINWithNoRST(t *testing.T) {
	fin := time.Unix(1_800_000_030, 0)
	cn := &l73Conn{ServerFINAt: fin, DeviceWroteAfterServerFINAt: fin.Add(300 * time.Millisecond)}
	c := l95Cycle{Plan: l95Plan{"cmd", 500 * time.Millisecond, "show version"}, Due: fin}
	x := l80Typed{Command: "show version", At: fin.Add(500 * time.Millisecond)}
	l95Grade(&c, x, &l94Event{TS: fin.Add(600 * time.Millisecond)}, cn, nil)
	if !c.WroteAfterFIN || c.ResetWrite {
		t.Fatalf("%+v", c)
	}
}

func TestL95ExitStopIgnoresCommandAccounting(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	typed := []l80Typed{{Command: "show version"}}
	evs := []l94Event{
		{TS: at.Add(-time.Second), Event: "account", Flags: "stop"},
		{TS: at.Add(time.Second), Event: "account", Flags: "stop", Vector: "show version | no-more <cr>"},
		{TS: at.Add(2 * time.Second), Event: "account", Flags: "start"},
		{TS: at.Add(3 * time.Second), Event: "account", Flags: "stop"},
	}
	got := l95ExitStop(evs, at, typed)
	if got == nil || !got.TS.Equal(at.Add(3*time.Second)) {
		t.Fatalf("%+v", got)
	}
	if l95ExitStop(evs[:3], at, typed) != nil {
		t.Fatal("a command's STOP, a START and an earlier STOP are not the exec STOP")
	}
}

func TestL95StopsOnLocalLostAndMarks(t *testing.T) {
	ok := l95Cycle{Plan: l95Plan{Kind: "cmd"}, Verdict: "reconnected"}
	if got := l95Stops([]l95Cycle{ok}, nil, nil); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	cycles := []l95Cycle{
		{Plan: l95Plan{Kind: "cmd"}, Verdict: "local"},
		{Plan: l95Plan{Kind: "cmd"}, Verdict: "lost"},
		{Plan: l95Plan{Kind: "cmd"}, Verdict: "resent", Marks: map[string]int{"no_server": 1}},
		{Plan: l95Plan{Kind: "cmd"}, Verdict: "resent", Marks: map[string]int{"dead": 1, "fallback": 2}},
		{Plan: l95Plan{Kind: "cmd"}, Verdict: "resent", Marks: map[string]int{"ssl_error": 3}},
	}
	got := strings.Join(l95Stops(cycles, nil, nil), "\n")
	for _, want := range []string{"local", "lost", "no_server", "dead", "fallback"} {
		if !strings.Contains(got, want) {
			t.Errorf("no STOP names %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "ssl_error") {
		t.Errorf("ssl_error alone is no stop:\n%s", got)
	}
	// A show version that ran with no accounting record.
	typed := []l80Typed{{Command: "show version"}, {Command: "show version"}}
	evs := []l94Event{{Event: "account", Flags: "stop", Vector: "show version | no-more <cr>"}}
	got = strings.Join(l95Stops([]l95Cycle{ok}, typed, evs), "\n")
	if !strings.Contains(got, "accounting") {
		t.Errorf("an unaccounted show version is no STOP:\n%s", got)
	}
	evs = append(evs, l94Event{Event: "account", Flags: "stop", Vector: "show version | no-more <cr>"})
	if got := l95Stops([]l95Cycle{ok}, typed, evs); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// XR's start-stop accounting sends a START and a STOP per command: a START
// is no STOP, and one STOP cannot answer two commands.
func TestL95AccountingNeedsEachCommandsOwnSTOP(t *testing.T) {
	ok := []l95Cycle{{Plan: l95Plan{Kind: "cmd"}, Verdict: "reconnected"}}
	at := time.Unix(1_800_000_000, 0)
	typed := []l80Typed{{Command: "show version", At: at}, {Command: "show version", At: at.Add(40 * time.Second)}}
	v := "show version | no-more <cr>"
	starts := []l94Event{
		{TS: at.Add(time.Second), Event: "account", Flags: "start", Vector: v},
		{TS: at.Add(41 * time.Second), Event: "account", Flags: "start", Vector: v},
		{TS: at.Add(2 * time.Second), Event: "account", Flags: "stop", Vector: v},
	}
	if got := l95Stops(ok, typed, starts); len(got) == 0 {
		t.Error("two STARTs and one STOP hide a missing STOP")
	}
	both := append(slices.Clone(starts), l94Event{TS: at.Add(42 * time.Second), Event: "account", Flags: "stop", Vector: v})
	if got := l95Stops(ok, typed, both); len(got) != 0 {
		t.Errorf("%v", got)
	}
	// Both STOPs near the first command answer only one of them.
	late := []l94Event{
		{TS: at.Add(time.Second), Event: "account", Flags: "stop", Vector: v},
		{TS: at.Add(2 * time.Second), Event: "account", Flags: "stop", Vector: v},
	}
	if got := l95Stops(ok, typed, late); len(got) == 0 {
		t.Error("a STOP 40 s before the second command is not its record")
	}
}

func TestL95FindingsNameDelaysBinsAndALateReset(t *testing.T) {
	cycles := []l95Cycle{
		{Plan: l95Plan{Kind: "cmd", Offset: 500 * time.Millisecond}, Measured: true, Offset: 0.5, Verdict: "resent"},
		{Plan: l95Plan{Kind: "cmd", Offset: 500 * time.Millisecond}, Measured: true, Offset: 0.55, Verdict: "reconnected"},
		{Plan: l95Plan{Kind: "cmd", Offset: 5 * time.Second}, Measured: true, Offset: 5, Verdict: "resent", ResetWrite: true},
		{Plan: l95Plan{Kind: "cmd", Offset: 300 * time.Millisecond}, Measured: true, Offset: 0.3, Verdict: "delayed", LatencyS: 1.4},
	}
	got := strings.Join(l95Findings(cycles), "\n")
	for _, want := range []string{"delayed", "1.40", "[0.4,0.6): resent=1 reconnected=1", "reset at +5"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
}

func TestL95InvalidWhenTheWindowIsMissed(t *testing.T) {
	mk := func(n int) []l95Cycle {
		var cs []l95Cycle
		for i := 0; i < n; i++ {
			cs = append(cs, l95Cycle{Measured: true, Offset: 0.5})
		}
		return cs
	}
	if l95Invalid("cmd", mk(5)) == "" {
		t.Error("5 cmd cycles in [0, 1] s must be INVALID")
	}
	if got := l95Invalid("cmd", mk(6)); got != "" {
		t.Error(got)
	}
	if l95Invalid("exit", mk(2)) == "" || l95Invalid("exit", mk(3)) != "" {
		t.Error("exit needs 3")
	}
	unm := mk(5)
	for i := 0; i < 3; i++ {
		unm = append(unm, l95Cycle{Measured: true, Offset: 0.5, Verdict: "unmeasured"})
	}
	if l95Invalid("cmd", unm) == "" {
		t.Error("an unmeasured cycle is no window hit")
	}
	cs := mk(10)
	for i := 0; i < 4; i++ {
		cs = append(cs, l95Cycle{Verdict: "unmeasured"})
	}
	if l95Invalid("cmd", cs) == "" {
		t.Error("4 unmeasured must be INVALID")
	}
	if l95Invalid("cmd", cs[:13]) != "" {
		t.Error("3 unmeasured is allowed")
	}
}

func TestL94NoDebugMessageNamesTheCell(t *testing.T) {
	got := l94NoDebugMessage("c3", errors.New("boom"))
	if got != "INVALID: device debug would not go on for c3 (boom)" {
		t.Fatal(got)
	}
}
