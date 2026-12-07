//go:build lab

package lab

import (
	"strings"
	"testing"
	"time"
)

var l93T0 = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

const (
	l93AuthErr = "ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain"
	l93EOFErr  = "ssh: handshake failed: EOF"
	l93ResetEr = "read tcp 172.100.100.1:41000->172.100.100.61:22: read: connection reset by peer"
	l93Deny    = "deny store_unavailable"
)

// l93Att is a graded attempt that port49 saw answer ERROR.
func l93Att(loggedIn bool, redeems ...string) l93Attempt {
	a := l93Attempt{
		At:       l93T0,
		Took:     3 * time.Second,
		LoggedIn: loggedIn,
		Redeems:  redeems,
		Wire:     "1 connection to 172.100.100.1:49",
	}
	if !loggedIn {
		a.Err = l93AuthErr
	}
	return a
}

// l93Cal is a calibration (cell c) that port49 saw answer FAIL, refused with err.
func l93Cal(err string) l93Calib {
	return l93Calib{Seen: true, Err: err, Redeems: []string{"deny token_not_found"}, Took: time.Second}
}

func l93Run3(in ...bool) l93Run {
	r := l93Run{ControlOK: true, Calib: l93Cal(l93AuthErr)}
	for _, li := range in {
		r.Attempts = append(r.Attempts, l93Att(li, l93Deny))
	}
	return r
}

func l93WithErr(r l93Run, err string) l93Run {
	for i := range r.Attempts {
		r.Attempts[i].Err = err
	}
	return r
}

func TestGradeL93Final(t *testing.T) {
	g := gradeL93(l93Run3(false, false, false))
	if g.Answer != "final" || g.Verdict != "PASS" || g.Invalid != "" || len(g.Rows) != 3 {
		t.Fatalf("got %+v", g)
	}
}

func TestGradeL93FallsThrough(t *testing.T) {
	g := gradeL93(l93Run3(true, true, true))
	if g.Answer != "falls_through" || g.Verdict != "OBSERVED" || g.Invalid != "" || len(g.Rows) != 3 {
		t.Fatalf("got %+v", g)
	}
}

func TestGradeL93Mixed(t *testing.T) {
	for name, run := range map[string]l93Run{
		"two refused one in": l93Run3(false, true, false),
		"one refused two in": l93Run3(true, false, true),
	} {
		t.Run(name, func(t *testing.T) {
			g := gradeL93(run)
			if g.Answer != "mixed" || g.Verdict != "OBSERVED" || g.Invalid != "" {
				t.Fatalf("got %+v", g)
			}
		})
	}
}

func TestGradeL93EOFIsARefusalOnlyWhenCalibrated(t *testing.T) {
	calibrated := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	calibrated.Calib = l93Cal(l93EOFErr)
	if g := gradeL93(calibrated); g.Answer != "final" || g.Invalid != "" {
		t.Fatalf("calibrated EOF: %+v", g)
	}
	shapeDiffers := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	shapeDiffers.Calib = l93Cal(l93AuthErr)
	calLoggedIn := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	calLoggedIn.Calib = l93Cal(l93EOFErr)
	calLoggedIn.Calib.LoggedIn, calLoggedIn.Calib.Err = true, ""
	calUnseen := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	calUnseen.Calib = l93Calib{Err: l93EOFErr}
	calNotFail := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	calNotFail.Calib = l93Cal(l93EOFErr)
	calNotFail.Calib.Redeems = []string{"permit token_redeemed"}
	reset := l93WithErr(l93Run3(false, false, false), l93ResetEr)
	reset.Calib = l93Cal(l93ResetEr)
	for _, tc := range []struct {
		name string
		run  l93Run
		want []string
	}{
		{"cell c shows another shape", shapeDiffers, []string{"EOF", "unable to authenticate"}},
		{"cell c logged in", calLoggedIn, []string{"cell c", "logged in"}},
		{"cell c unseen", calUnseen, []string{"cell c", "not seen"}},
		{"cell c not a FAIL", calNotFail, []string{"cell c", "FAIL"}},
		{"a reset, even calibrated", reset, []string{"not an authentication refusal"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gradeL93(tc.run)
			if g.Answer != "" || g.Verdict != "INVALID" {
				t.Fatalf("got %+v", g)
			}
			for _, w := range tc.want {
				if !strings.Contains(g.Invalid, w) {
					t.Errorf("%q lacks %q", g.Invalid, w)
				}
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
	timeout := l93Run3(false, false, false)
	timeout.Attempts[1].Err = "dial tcp 172.100.100.61:22: i/o timeout"
	handshake := l93Run3(false, false, false)
	handshake.Attempts[2].Err = "ssh: handshake failed: read: broken pipe"
	noErr := l93Run3(false, false, false)
	noErr.Attempts[1].Err = ""
	flap := l93Run3(false, false, false)
	flap.Attempts[0].Redeems = []string{l93Deny, "deny token_not_found"}
	for _, tc := range []struct {
		name string
		run  l93Run
		want string
	}{
		{"1 control failed", noControl, "control"},
		{"2 fewer than three attempts", twoOnly, "fewer than 3"},
		{"3 a permit", permit, "permit"},
		{"4 deny token_not_found", notFound, "store_unavailable"},
		{"4 no redeems", noRedeems, "store_unavailable"},
		{"6 a timeout is not a refusal", timeout, "not an authentication refusal"},
		{"6 a broken handshake is not a refusal", handshake, "not an authentication refusal"},
		{"6 refused with no error recorded", noErr, "no error recorded"},
		{"7 a flapping fault", flap, "flapped"},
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
