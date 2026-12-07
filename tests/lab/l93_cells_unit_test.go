//go:build lab

package lab

import (
	"errors"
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
		a.Err, a.Shape = l93AuthErr, l93Shape(l93AuthErr)
	}
	return a
}

// l93Cal is a calibration (cell c) that port49 saw answer FAIL, refused with err.
func l93Cal(err string) l93Calib {
	return l93Calib{Seen: true, Err: err, Shape: l93Shape(err), Redeems: []string{"deny token_not_found"}, Took: time.Second}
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
		r.Attempts[i].Err, r.Attempts[i].Shape = err, l93Shape(err)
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

func TestGradeL93EOFIsAnERRORRefusalWhenCellCRefusedAFail(t *testing.T) {
	// XR answers a FAIL with an SSH authentication failure and an ERROR by closing the connection.
	ok := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	g := gradeL93(ok)
	if g.Answer != "final" || g.Invalid != "" {
		t.Fatalf("got %+v", g)
	}
	for _, want := range []string{"an SSH authentication failure", "closing the connection (EOF)"} {
		if !strings.Contains(g.Shapes, want) {
			t.Errorf("shapes %q lacks %q", g.Shapes, want)
		}
	}
	eofToo := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	eofToo.Calib = l93Cal(l93EOFErr)
	if g := gradeL93(eofToo); g.Answer != "final" {
		t.Fatalf("cell c EOF: %+v", g)
	}
	calLoggedIn := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	calLoggedIn.Calib.LoggedIn, calLoggedIn.Calib.Err, calLoggedIn.Calib.Shape = true, "", ""
	calUnseen := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	calUnseen.Calib = l93Calib{Shape: "EOF"}
	calNotFail := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	calNotFail.Calib.Redeems = []string{"permit token_redeemed"}
	calReset := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	calReset.Calib = l93Cal(l93ResetEr)
	calTimeout := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	calTimeout.Calib = l93Cal("dial tcp 172.100.100.61:22: i/o timeout")
	reset := l93WithErr(l93Run3(false, false, false), l93ResetEr)
	timeout := l93WithErr(l93Run3(false, false, false), "ssh: handshake failed: context deadline exceeded")
	for _, tc := range []struct {
		name string
		run  l93Run
		want string
	}{
		{"cell c logged in", calLoggedIn, "logged in"},
		{"cell c unseen", calUnseen, "not seen"},
		{"cell c not a FAIL", calNotFail, "FAIL"},
		{"cell c a reset", calReset, "reset"},
		{"cell c a timeout", calTimeout, "timeout"},
		{"an attempt reset", reset, "reset"},
		{"an attempt timed out", timeout, "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gradeL93(tc.run)
			if g.Answer != "" || g.Verdict != "INVALID" || !strings.Contains(g.Invalid, tc.want) {
				t.Fatalf("got %+v, want INVALID naming %q", g, tc.want)
			}
		})
	}
}

func TestL93ShapeOfAnErrorNamingPassword(t *testing.T) {
	for err, want := range map[string]string{
		l93AuthErr: "unable to authenticate",
		l93EOFErr:  "EOF",
		l93ResetEr: "reset",
		"dial tcp 172.100.100.61:22: i/o timeout":          "timeout",
		"ssh: handshake failed: context deadline exceeded": "timeout",
		"ssh: handshake failed: read: broken pipe":         "other",
	} {
		if got := l93ShapeOf(errors.New(err)); got != want {
			t.Errorf("%q: shape %q, want %q", err, got, want)
		}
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
	timeout.Attempts[1].Err, timeout.Attempts[1].Shape = "dial tcp 172.100.100.61:22: i/o timeout", "timeout"
	handshake := l93Run3(false, false, false)
	handshake.Attempts[2].Err, handshake.Attempts[2].Shape = "ssh: handshake failed: read: broken pipe", "other"
	noErr := l93Run3(false, false, false)
	noErr.Attempts[1].Err, noErr.Attempts[1].Shape = "", ""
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
	// A local login before attempt 1 is XR's dead window after the restart: expected, not graded.
	if g.Answer != "final" {
		t.Errorf("UnseenIn on attempt 1 graded %+v, want final", g)
	}
	for _, ln := range g.Rows {
		if strings.Contains(ln, "IN THE ERROR PHASE") {
			t.Errorf("row %q flags a local login on attempt 1", ln)
		}
	}
}

func TestGradeL93ALocalLoginBeforeALaterAttemptIsMixed(t *testing.T) {
	for _, at := range []int{1, 2} {
		r := l93Run3(false, false, false)
		r.Attempts[at].Unseen = 2
		r.Attempts[at].UnseenIn = 1
		g := gradeL93(r)
		if g.Answer != "mixed" || g.Verdict != "OBSERVED" || g.Invalid != "" {
			t.Fatalf("attempt %d: got %+v", at+1, g)
		}
		if !strings.Contains(g.Rows[at], "LOCAL LOGIN IN THE ERROR PHASE: 1 before attempt") {
			t.Errorf("row %q does not say which attempt and how many", g.Rows[at])
		}
		if strings.Contains(g.Rows[0], "IN THE ERROR PHASE") {
			t.Errorf("attempt 1's row is flagged: %q", g.Rows[0])
		}
	}
	// Unseen attempts that did not log in say nothing.
	r := l93Run3(false, false, false)
	r.Attempts[1].Unseen = 3
	if g := gradeL93(r); g.Answer != "final" {
		t.Errorf("unseen refusals graded %+v", g)
	}
}

func TestL93ShapesSentenceSaysEachAnswerOnceWithItsCount(t *testing.T) {
	same := l93WithErr(l93Run3(false, false, false), l93EOFErr)
	want := "XR answered a FAIL (cell c) with an SSH authentication failure, and each of the 3 ERROR attempts by closing the connection (EOF) without logging in"
	if got := l93ShapesSentence(same); got != want {
		t.Errorf("same: %q", got)
	}
	mixed := l93Run3(false, true, false)
	mixed.Attempts[0].Err, mixed.Attempts[0].Shape = l93EOFErr, "EOF"
	want = "XR answered a FAIL (cell c) with an SSH authentication failure, and the 3 ERROR attempts: " +
		"1 by closing the connection (EOF) without logging in, 1 by a login, 1 by an SSH authentication failure"
	if got := l93ShapesSentence(mixed); got != want {
		t.Errorf("mixed: %q", got)
	}
	if got := l93ShapesSentence(l93Run3()); !strings.Contains(got, "no ERROR attempt") {
		t.Errorf("none: %q", got)
	}
}
