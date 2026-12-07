//go:build lab

package lab

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var l93T0 = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

// l93Att is a graded attempt that port49 saw answer ERROR.
func l93Att(loggedIn bool, redeems ...string) l93Attempt {
	a := l93Attempt{
		At:       l93T0,
		Took:     3 * time.Second,
		LoggedIn: loggedIn,
		Redeems:  redeems,
		Wire:     "1 connection to 172.100.100.1:49",
		Debug:    []string{"RP/0/RP0/CPU0:Dec  7 10:00:01.000 UTC: tacacsd[1139]: Enter enque function"},
		Marks:    map[string]int{"fallback": 1},
	}
	if !loggedIn {
		a.Err = "ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain"
	}
	return a
}

var l93Deny = "deny store_unavailable"

func l93Run3(in ...bool) l93Run {
	r := l93Run{ControlOK: true}
	for _, li := range in {
		r.Attempts = append(r.Attempts, l93Att(li, l93Deny))
	}
	return r
}

func TestGradeL93FinalNeedsAnSSHRefusalError(t *testing.T) {
	r := l93Run3(false, false, false)
	for i := range r.Attempts {
		r.Attempts[i].Err = "ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain"
	}
	if g := gradeL93(r); g.Answer != "final" {
		t.Fatalf("got %+v", g)
	}
}

func TestGradeL93Final(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  l93Run
	}{{"refused three times", l93Run3(false, false, false)}} {
		t.Run(tc.name, func(t *testing.T) {
			g := gradeL93(tc.run)
			if g.Answer != "final" || g.Verdict != "PASS" || g.Invalid != "" || len(g.Rows) != 3 {
				t.Fatalf("got %+v", g)
			}
		})
	}
}

func TestGradeL93FallsThrough(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  l93Run
	}{{"logged in three times", l93Run3(true, true, true)}} {
		t.Run(tc.name, func(t *testing.T) {
			g := gradeL93(tc.run)
			if g.Answer != "falls_through" || g.Verdict != "OBSERVED" || g.Invalid != "" || len(g.Rows) != 3 {
				t.Fatalf("got %+v", g)
			}
		})
	}
}

func TestGradeL93Mixed(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  l93Run
	}{
		{"two refused one in", l93Run3(false, true, false)},
		{"one refused two in", l93Run3(true, false, true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gradeL93(tc.run)
			if g.Answer != "mixed" || g.Verdict != "OBSERVED" || g.Invalid != "" {
				t.Fatalf("got %+v", g)
			}
		})
	}
}

func TestGradeL93InvalidCauses(t *testing.T) {
	noControl := l93Run3(false, false, false)
	noControl.ControlOK = false
	twoOnly := l93Run3(false, false)
	permit := l93Run3(false, false, false)
	permit.Attempts[1].Redeems = []string{l93Deny, "permit token_redeemed"}
	notFound := l93Run3(false, false, false)
	notFound.Attempts[2].Redeems = []string{"deny token_not_found"}
	noRedeems := l93Run3(false, false, false)
	noRedeems.Attempts[0].Redeems = nil
	noDebug := l93Run3(false, false, false)
	noDebug.Attempts[1].Debug = nil
	timeout := l93Run3(false, false, false)
	timeout.Attempts[1].Err = "dial tcp 172.100.100.61:22: i/o timeout"
	handshake := l93Run3(false, false, false)
	handshake.Attempts[2].Err = "ssh: handshake failed: EOF"
	noErr := l93Run3(false, false, false)
	noErr.Attempts[1].Err = ""
	flap := l93Run3(false, false, false)
	flap.Attempts[0].Redeems = []string{l93Deny, "deny token_not_found"}
	for _, tc := range []struct {
		name string
		run  l93Run
		want string
	}{
		{"6 a timeout is not a refusal", timeout, "not an authentication refusal"},
		{"6 a broken handshake is not a refusal", handshake, "not an authentication refusal"},
		{"6 refused with no error recorded", noErr, "no error recorded"},
		{"7 a flapping fault", flap, "flapped"},
		{"1 control failed", noControl, "control"},
		{"2 fewer than three attempts", twoOnly, "fewer than 3"},
		{"3 a permit", permit, "permit"},
		{"4 deny token_not_found", notFound, "store_unavailable"},
		{"4 no redeems", noRedeems, "store_unavailable"},
		{"5 no debug line", noDebug, "debug"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gradeL93(tc.run)
			if g.Answer != "" || g.Verdict != "INVALID" || !strings.Contains(g.Invalid, tc.want) {
				t.Fatalf("got %+v, want INVALID naming %q", g, tc.want)
			}
		})
	}
}

func TestGradeL93RowsShowRedeemsAndUnseen(t *testing.T) {
	r := l93Run3(false, false, false)
	r.Attempts[0].Redeems = []string{l93Deny, l93Deny}
	r.Attempts[0].Unseen = 2
	r.Attempts[0].UnseenIn = 1
	r.Attempts[0].Wire = "2 connections, one to 172.100.100.2:49"
	g := gradeL93(r)
	if len(g.Rows) != 3 {
		t.Fatalf("rows %v", g.Rows)
	}
	for _, want := range []string{"redeems 2", "2 unseen before it (1 logged in locally)", "wire: 2 connections, one to 172.100.100.2:49"} {
		if !strings.Contains(g.Rows[0], want) {
			t.Errorf("row %q lacks %q", g.Rows[0], want)
		}
	}
}

func TestL93DebugWindowDropsCredentialWordsAndHex(t *testing.T) {
	const p = "RP/0/RP0/CPU0:Dec  7 10:00:"
	keep := p + "10.500 UTC: tacacsd[1139]: Enter enque function"
	debug := strings.Join([]string{
		keep,
		p + "09.000 UTC: tacacsd[1139]: one second before the window",
		p + "12.001 UTC: tacacsd[1139]: one second after the window",
		p + "11.000 UTC: tacacsd[1139]: the password is read here",
		p + "11.100 UTC: tacacsd[1139]: payload follows",
		p + "11.200 UTC: tacacsd[1139]: 0a1b2c3d 4e5f6071 8293a4b5 c6d7e8f9",
		"tacacsd[1139]: a line with no clock",
		keep,
		p + "11.300 UTC: tacacsd[1139]: Server marked down",
	}, "\n")
	from := l93T0.Add(10 * time.Second)
	to := l93T0.Add(12 * time.Second)
	got := l93DebugWindow(debug, from, to, 2026)
	want := []string{keep, p + "11.300 UTC: tacacsd[1139]: Server marked down"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestGradeL93EOFIsARefusalOnlyWithXRsFailureLine(t *testing.T) {
	const eof = "ssh: handshake failed: EOF"
	const reset = "read tcp 172.100.100.1:41000->172.100.100.61:22: read: connection reset by peer"
	run := func(err string, marks map[string]int) l93Run {
		r := l93Run3(false, false, false)
		for i := range r.Attempts {
			r.Attempts[i].Err = err
			r.Attempts[i].Marks = marks
		}
		return r
	}
	for _, tc := range []struct {
		name  string
		err   string
		marks map[string]int
		want  string // "" is a refusal, graded final
	}{
		{"EOF with XR's failure line", eof, map[string]int{"auth_failed": 1}, ""},
		{"EOF without one", eof, map[string]int{"fallback": 1}, "not an authentication refusal"},
		{"EOF with no marks", eof, nil, "not an authentication refusal"},
		{"a reset with the line", reset, map[string]int{"auth_failed": 1}, "not an authentication refusal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gradeL93(run(tc.err, tc.marks))
			if tc.want == "" {
				if g.Answer != "final" || g.Invalid != "" {
					t.Fatalf("got %+v", g)
				}
				return
			}
			if g.Verdict != "INVALID" || !strings.Contains(g.Invalid, tc.want) {
				t.Fatalf("got %+v", g)
			}
		})
	}
}

func TestL93DebugSpanSaysWhatTheReadHeld(t *testing.T) {
	const p = "RP/0/RP0/CPU0:Dec  7 13:"
	debug := strings.Join([]string{
		"`show logging | include tacacs`:",
		p + "55:01.100 UTC: tacacsd[1139]: Message type : 3",
		"a line with no clock",
		p + "56:30.250 UTC: tacacsd[1139]: Enter enque function",
	}, "\n")
	got := l93DebugSpan(debug, 2026)
	for _, want := range []string{"4 lines", "2 with a clock", "first 2026-12-07T13:55:01Z", "last 2026-12-07T13:56:30Z"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q lacks %q", got, want)
		}
	}
	if got := l93DebugSpan("", 2026); !strings.Contains(got, "0 lines") || !strings.Contains(got, "none with an XR clock") {
		t.Errorf("empty read: %q", got)
	}
}

func TestL93DebugAppendixShowsWhatTheWindowFiltersDropped(t *testing.T) {
	const p = "RP/0/RP0/CPU0:Dec  7 10:00:"
	w := [][2]time.Time{{l93T0.Add(30 * time.Second), l93T0.Add(33 * time.Second)}}
	inWin := p + "31.000 UTC: tacacsd[1139]: the password is read here"
	before := p + "20.000 UTC: tacacsd[1139]: Message type : 3"
	debug := strings.Join([]string{
		p + "10.000 UTC: tacacsd[1139]: too early (more than 14 s before)",
		before,
		inWin,
		p + "31.500 UTC: tacacsd[1139]: 0a1b2c3d 4e5f6071 8293a4b5 c6d7e8f9",
		p + "32.000 UTC: tacacsd[1139]: Enter enque function",
		p + "32.000 UTC: tacacsd[1139]: Enter enque function",
		p + "42.000 UTC: tacacsd[1139]: ten seconds after, kept",
		p + "44.000 UTC: tacacsd[1139]: too late",
		"a line with no clock",
	}, "\n")
	if n := l93RawInWindow(debug, w[0][0], w[0][1], 2026); n != 4 {
		t.Errorf("raw lines in the window %d, want 4", n)
	}
	if got := l93DebugWindow(debug, w[0][0], w[0][1], 2026); len(got) != 1 {
		t.Errorf("window kept %q, want one line", got)
	}
	got := l93DebugAppendix(debug, w, 2026)
	want := []string{before, p + "32.000 UTC: tacacsd[1139]: Enter enque function", p + "32.000 UTC: tacacsd[1139]: Enter enque function", p + "42.000 UTC: tacacsd[1139]: ten seconds after, kept"}
	if !slices.Equal(got, want) {
		t.Errorf("appendix %q, want %q", got, want)
	}
	for _, ln := range got {
		if ln == inWin {
			t.Error("the credential-word line reached the appendix")
		}
	}
}

func TestL93DebugAppendixWithNoLinesAndTheCap(t *testing.T) {
	w := [][2]time.Time{{l93T0, l93T0.Add(3 * time.Second)}}
	if got := l93DebugAppendix("no clock here\nnor here", w, 2026); len(got) != 0 {
		t.Errorf("got %q", got)
	}
	if got := l93DebugAppendix("x", nil, 2026); got != nil {
		t.Errorf("no windows: %q", got)
	}
	var b []string
	for i := 0; i < 300; i++ {
		b = append(b, "RP/0/RP0/CPU0:Dec  7 10:00:01.000 UTC: tacacsd[1139]: line "+strings.Repeat("x", i%5)+string(rune('a'+i%26)))
	}
	if got := l93DebugAppendix(strings.Join(b, "\n"), w, 2026); len(got) != l93AppendixCap {
		t.Errorf("cap: %d lines", len(got))
	}
}

func TestL93KeepTeeKeepsDebugInAKeepalivesOutputAndScrubsASecret(t *testing.T) {
	fac := ddFacility["iosxr"]
	outs := []l93Out{
		{"show clock", "show clock\r\nRP/0/RP0/CPU0:xrd1#" + fac + "Message type : 3\r\n" + fac + "Enter enque function\r\nMon Dec  7 14:53:40.000 UTC\r\nRP/0/RP0/CPU0:xrd1#"},
		{"show clock", fac + "the key is " + ddSentinelKey + " here\r\n" + fac + "Selected next server : 172.100.100.2/0\r\n"},
	}
	kept, err := l93KeepTee(ddTestFilter("iosxr"), outs)
	if err != nil {
		t.Fatalf("err %v", err)
	}
	for _, want := range []string{"Message type : 3", "Enter enque function", "Selected next server"} {
		if !strings.Contains(string(kept), want) {
			t.Errorf("kept lacks %q:\n%s", want, kept)
		}
	}
	if strings.Contains(string(kept), ddSentinelKey) {
		t.Error("a known secret reached the kept text")
	}
	if strings.Index(string(kept), "Message type") > strings.Index(string(kept), "Selected next server") {
		t.Error("the outputs are out of order")
	}
}

func TestL93KeepTeeDiscardsAllAfterALeak(t *testing.T) {
	broken := ddRedactSecrets
	t.Cleanup(func() { ddRedactSecrets = broken })
	ddRedactSecrets = func([]string) func(string) string { return func(s string) string { return s } }
	fac := ddFacility["iosxr"]
	kept, err := l93KeepTee(ddTestFilter("iosxr"), []l93Out{
		{"show clock", fac + "ok line"},
		{"show clock", fac + "leak " + ddSentinelKey},
	})
	if !errors.Is(err, errDeviceDebugLeak) || kept != "" {
		t.Fatalf("err %v, %d bytes kept", err, len(kept))
	}
}

func TestL93QuietSeesDebugOnTheTerminal(t *testing.T) {
	fac := ddFacility["iosxr"]
	for _, tc := range []struct {
		name, out string
		want      bool
	}{
		{"clock only", "show clock\r\nMon Dec  7 15:34:33.000 UTC\r\nRP/0/RP0/CPU0:xrd1#", true},
		{"interleaved debug", "RP/0/RP0/CPU0:xrd1#" + fac + "Message type : 3\r\nMon Dec  7 15:34:33.000 UTC", false},
		{"a debug word", "debug tacacs enabled", false},
	} {
		if got := l93Quiet(tc.out); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
