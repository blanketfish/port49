//go:build lab

package lab

import (
	"errors"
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
			l88RunAs(t, l, l88Variant{id: "L93", noteName: "L93-cisco_xrd.md", cells: l93Cells})
		})
	}
	if ran == 0 {
		t.Fatal("INVALID: the selection names no XRd 26.1.1 row (PORT49_LAB_PLATFORMS=xrd261)")
	}
}

func l93Cells(e *l88Env) {
	e.n.fact(xrErrorClaim)
	stopCap := e.l.capture(e.t, "L93")
	e.n.capture(e.l.evidencePath)
	defer stopCap()

	// XR drops a session's debug when the session ends, so one session carries it all: it is opened with
	// port49d stopped (break-glass answers locally then), before the fault switch, and captureDeviceDebug
	// turns debug on, runs the attempts, collects and turns debug off on it.
	e.must("stopping port49d", e.l.stopDaemon())
	c, err := l88Opener(e.l.p)(e.l)
	e.must("opening the break-glass CLI", err)
	defer c.Close()
	f := e.l87Daemon()
	f.set(e.t, "store_unavailable")
	var (
		run     l93Run
		windows [][2]time.Time
	)
	var rawLines int
	var sample, shapes, flags []string
	filter := deviceDebugFilter{Platform: "iosxr", Secrets: func() []string { return ddKnownSecrets(e.n.secrets) }}
	arm := ddArmRun(c, filter, func() []string { return ddKnownSecrets(e.n.secrets) }, "iosxr", &rawLines, &sample, &shapes, &flags, nil)
	// The raw `show logging` output is never kept here: only its size and clock span go in the note.
	var listing string
	run0 := func(cmd string) (string, error) {
		out, err := arm(cmd)
		if cmd == "show logging" {
			listing = l93DebugSpan(out, time.Now().UTC().Year())
		}
		return out, err
	}
	// XR prints a session's debug to that session's terminal, so the keepalive's output carries the attempts'
	// debug lines. Each keepalive output is kept and filtered like Collect's, and goes first.
	var tee []l93Out
	kept, derr := captureDeviceDebug(filter, run0, func() error {
		// A harmless command keeps the session from idling out through a dead window.
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case <-stop:
					return
				case <-time.After(30 * time.Second):
					out, _ := c.sendExpect("show clock", 30*time.Second, c.prompt)
					tee = append(tee, l93Out{"show clock", out})
				}
			}
		}()
		stopped := false
		stopKA := func() {
			if !stopped {
				stopped = true
				close(stop)
				<-done
			}
		}
		defer stopKA()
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
			}
			for _, b := range s.Before {
				if b.LoggedIn {
					a.UnseenIn++
				}
			}
			from, to := s.At.Add(-time.Second), s.At.Add(s.Took+2*time.Second)
			a.Wire = l88Wire(e.l, from, to)
			run.Attempts = append(run.Attempts, a)
			windows = append(windows, [2]time.Time{from, to})
		}
		// Debug keeps printing to the terminal, and its lines interleave with the prompt, so the collect's
		// `show logging` would come back cut short. Debug goes off first, then the terminal is let go quiet.
		stopKA()
		if _, err := run0("undebug all"); err != nil {
			e.n.fact("device debug: undebug all before the read: " + e.n.redact(oneLine(err.Error())))
		}
		quiet := false
		for try := 1; try <= l93QuietTries && !quiet; try++ {
			out, _ := c.sendExpect("show clock", 30*time.Second, c.prompt)
			tee = append(tee, l93Out{"show clock", out})
			quiet = l93Quiet(out)
			if !quiet {
				time.Sleep(2 * time.Second)
			}
		}
		e.n.fact(fmt.Sprintf("the terminal went quiet before `show logging`: %v", quiet))
		return nil
	})
	f.set(e.t, "")
	teeKept, terr := l93KeepTee(filter, tee)
	if terr != nil {
		derr = errors.Join(derr, terr)
	}
	if teeKept != "" {
		kept = teeKept + "\n" + kept
	}
	if derr != nil {
		e.n.fact("device debug capture: " + e.n.redact(oneLine(derr.Error())))
	}
	e.n.fact("the `show logging` output itself: " + listing)
	e.n.fact(fmt.Sprintf("device debug capture on one session: %d raw log lines, %d kept", rawLines, ddArmLineCount(deviceDebugKept(kept))))
	debug := string(kept)
	year := time.Now().UTC().Year()
	// What the read held against the windows, so an empty window can be told from an empty read.
	e.n.fact("device debug read: " + l93DebugSpan(debug, year))
	empty := false
	for i, w := range windows {
		raw := l93RawInWindow(debug, w[0], w[1], year)
		e.n.fact(fmt.Sprintf("graded attempt %d window: %s to %s; %d raw debug lines in it before the filters", i+1, w[0].UTC().Format(time.RFC3339), w[1].UTC().Format(time.RFC3339), raw))
	}
	for i := range run.Attempts {
		w := windows[i]
		run.Attempts[i].Debug = l93DebugWindow(debug, w[0], w[1], year)
		run.Attempts[i].Marks = l95Marks(strings.Join(run.Attempts[i].Debug, "\n"), w[0], w[1], year)
		empty = empty || len(run.Attempts[i].Debug) == 0
	}

	e.cellB()
	for _, c := range e.n.cells {
		if c.id == "b" {
			run.ControlOK = c.verdict == "PASS"
		}
	}

	g := gradeL93(run)
	obs := "authentication answered ERROR by the first server (fault switch store_unavailable); the second server is a refused address. " +
		strings.Join(g.Rows, ". ")
	if g.Invalid != "" {
		obs += ". INVALID for closing (L93 stays open): " + g.Invalid
	} else {
		obs += ". **Measured:** " + g.Answer
	}
	var ev strings.Builder
	for i, a := range run.Attempts {
		fmt.Fprintf(&ev, "attempt %d\n%s\n", i+1, strings.Join(a.Debug, "\n"))
	}
	if empty {
		ap := l93DebugAppendix(debug, windows, year)
		fmt.Fprintf(&ev, "appendix: every debug line from %s before the first window to %s after the last, past the same filters, %d lines (cap %d)\n%s\n",
			l93AppendixBefore, l93AppendixAfter, len(ap), l93AppendixCap, strings.Join(ap, "\n"))
	}
	e.n.cell("a", g.Verdict, e.n.redact(obs), e.n.redact(ev.String()))
	if g.Invalid != "" {
		e.t.Errorf("cell a INVALID: %s", e.n.mask(g.Invalid))
	}
	if g.Answer == "mixed" {
		e.t.Errorf("cell a: mixed answer, some attempts refused and some logged in; a human reads the note")
	}
}
