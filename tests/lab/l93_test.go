//go:build lab

package lab

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const xrErrorClaim = "IOS XR over plain TCP under the reference configuration: whether an authentication ERROR " +
	"is final, so that a break-glass login is refused while port49 answers ERROR (spec §15 L93)."

// TestL93 measures spec section 15's L93: on XRd 26.1.1 over plain TCP, under the reference configuration
// (two servers, the second a refused address), whether an authentication ERROR from port49 is final. It runs
// on the L88 plumbing, as L87 does. One selector per run: PORT49_LAB_PLATFORMS=xrd261.
func TestL93(t *testing.T) {
	rows := l88Start(t, "TestL93 pid "+strconv.Itoa(os.Getpid()))
	ran := 0
	for _, p := range rows {
		p := p
		if p.sel != "xrd261" {
			continue
		}
		ran++
		t.Run(p.name, func(t *testing.T) {
			l := labFor(t, p)
			l.guardClosed(t, "L93")
			if os.Getenv("PORT49_L88_TLS") != "" || os.Getenv("PORT49_L88_XR_VRF") != "" {
				t.Fatal("INVALID: L93 is plain TCP in the default VRF, as the reference's first form (unset PORT49_L88_TLS and PORT49_L88_XR_VRF)")
			}
			l88RunAs(t, l, l88Variant{id: "L93", noteName: "L93-cisco_xrd.md", cells: l93Cells, noDebug: true})
		})
	}
	if ran == 0 {
		t.Fatal("INVALID: the selection names no XRd 26.1.1 row (PORT49_LAB_PLATFORMS=xrd261)")
	}
}

func l93Cells(e *l88Env) {
	e.n.fact(xrErrorClaim)
	e.n.fact("XR's session debug shows only that session's own TACACS+ exchanges (L93 reruns 4-6 saw only the capture session's AUTHOR lines and none for the break-glass logins), so L93 runs with the device debug off. Cell c shows XR's answer to a FAIL with port49 healthy; cell a's attempts are graded by the device's SSH answer (refused: an SSH authentication failure or the connection closed (EOF) without a login; a reset, timeout or other error is INVALID).")
	stopCap := e.l.capture(e.t, "L93")
	e.n.capture(e.l.evidencePath)
	defer stopCap()

	var run l93Run

	// Cell c, the calibration: port49d healthy answers the break-glass password with a FAIL. It shows the
	// device's SSH answer to a refusal, which cell a's attempts are read against.
	s := e.loginUntilSeen(breakglassUser, breakglassPassword, l93SeenWithin)
	e.l.flushCapture(e.t)
	if s.Seen {
		time.Sleep(3 * time.Second)
		s.Recs = e.l.recordsSince(s.Off)
	}
	run.Calib = l93Calib{Seen: s.Seen, LoggedIn: s.Err == nil, Redeems: l87Redeems(s.Recs, breakglassUser), Took: s.Took}
	if s.Err != nil {
		run.Calib.Err = l73Err(s.Err)
		run.Calib.Shape = l93ShapeOf(s.Err)
	}
	cobs := fmt.Sprintf("port49d healthy, break-glass login: logged in %v in %s (%s); port49 seen %v after %d unseen attempts; redeems %v",
		run.Calib.LoggedIn, s.Took.Round(time.Millisecond), run.Calib.errText()+", shape "+run.Calib.Shape, s.Seen, len(s.Before), run.Calib.Redeems)
	switch {
	case !s.Seen:
		e.n.cell("c", "INVALID", e.n.redact(cobs+": port49 did not see the attempt"), "")
	case run.Calib.LoggedIn:
		e.n.cell("c", "INVALID", e.n.redact(cobs+": it logged in, so no refusal was shown"), "")
	case !l93IsFail(run.Calib.Redeems):
		e.n.cell("c", "INVALID", e.n.redact(cobs+": port49's answer was not a FAIL"), "")
	case !l93Refusal(run.Calib.Shape):
		e.n.cell("c", "INVALID", e.n.redact(cobs+": the device's answer was not an SSH authentication failure or a closed connection"), "")
	default:
		e.n.cell("c", "OBSERVED", e.n.redact(cobs), "")
	}

	// Cell a: the fault switch answers ERROR.
	f := e.l87Daemon()
	f.set(e.t, "store_unavailable")
	for i := 0; i < l93Attempts; i++ {
		s := e.loginUntilSeen(breakglassUser, breakglassPassword, l93SeenWithin)
		if !s.Seen {
			var tries []string
			for _, b := range s.Before {
				tries = append(tries, b.String())
			}
			e.n.fact(fmt.Sprintf("graded attempt %d: port49 saw none in %s; the attempts it did not see: %s", i+1, s.Elapsed, strings.Join(tries, "; ")))
			break
		}
		e.l.flushCapture(e.t)
		// Let the device finish what it asks after the first request, then read the records again.
		time.Sleep(3 * time.Second)
		s.Recs = e.l.recordsSince(s.Off)
		a := l93Attempt{At: s.At, Took: s.Took, LoggedIn: s.Err == nil, Redeems: l87Redeems(s.Recs, breakglassUser), Unseen: len(s.Before)}
		if s.Err != nil {
			a.Err = l73Err(s.Err)
			a.Shape = l93ShapeOf(s.Err)
		}
		for _, b := range s.Before {
			if b.LoggedIn {
				a.UnseenIn++
			}
		}
		a.Wire = l88Wire(e.l, s.At.Add(-time.Second), s.At.Add(s.Took+2*time.Second))
		run.Attempts = append(run.Attempts, a)
	}
	f.set(e.t, "")

	// Cell b, the control, last: it stops port49d, which starts a dead window.
	e.cellB()
	for _, c := range e.n.cells {
		if c.id == "b" {
			run.ControlOK = c.verdict == "PASS"
		}
	}

	g := gradeL93(run)
	obs := "authentication answered ERROR by the first server (fault switch store_unavailable); the second server is a refused address. " +
		g.Shapes + ". " + strings.Join(g.Rows, ". ")
	if g.Invalid != "" {
		obs += ". INVALID for closing (L93 stays open): " + g.Invalid
	} else {
		obs += ". **Measured:** " + g.Answer
	}
	e.n.cell("a", g.Verdict, e.n.redact(obs), "")
	if g.Invalid != "" {
		e.t.Errorf("cell a INVALID: %s", e.n.mask(g.Invalid))
	}
	if g.Answer == "mixed" {
		e.t.Errorf("cell a: mixed answer, some attempts refused and some logged in; a human reads the note")
	}
}

// l93ShapeOf is the shape of err's raw text, in memory. The raw error is never written; the scrub (l73Err)
// blanks an error that names a credential word, so the shape is taken before it.
func l93ShapeOf(err error) string { return l93Shape(err.Error()) }
