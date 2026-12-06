//go:build lab

package lab

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const junosRepeatClaim = "On Junos with `tacplus-options authorization-time-interval 15`, whether the device " +
	"re-authorizes an open session more than once, and so whether a revocation made after the first " +
	"re-authorization is denied at the next one; what the session does then is recorded (spec §15 L40)."

// TestJunosRepeatedReauthorization holds one idle Junos session across up to
// three re-authorization intervals, revoking after the first. It reads
// headers and port49's records only: no TACACS+ body is decoded.
func TestJunosRepeatedReauthorization(t *testing.T) {
	eachPlatform(t, func(t *testing.T, l *lab) {
		if !strings.HasPrefix(l.p.name, "juniper_") {
			t.Skip("L40 is measured on the Junos images")
		}
		l.guardClosed(t, "L40")

		s := l.startSplit(t, splitCfg{})
		const interval = "set system tacplus-options authorization-time-interval 15"
		s.configureDevice(t, []string{interval})
		t.Cleanup(func() {
			s.configureDevice(t, []string{"delete system tacplus-options authorization-time-interval"})
		})
		stop := l.capture(t, "L40")
		defer stop()
		capPath := filepath.Join(root, "tests", "lab", "captures", "L40-"+l.p.name+".pcap")

		sock, _, stopAgent := revokeAgent(t)
		defer stopAgent()
		said, tok := l29Mint(sock, l.p.node)
		if tok == "" {
			t.Fatalf("the agent minted no token: %s", said)
		}
		offLogin := l.mark()
		loginAt := time.Now()
		sh, err := l.shell(sliceUser, tok)
		if err != nil {
			t.Fatalf("SSH login: %v\nrecords:%s", err, summarize(l.recordsSince(offLogin)))
		}
		defer sh.Close()
		first := shellCell(l, sh, "show version")
		// Every authorize_session record for sliceUser after off is a
		// re-authorization of this session, the only one the user has. The
		// login's own authorization is before both marks.
		off := l.mark()
		markAt := time.Now()

		run := l40Run{Login: loginAt, Interval: 15 * time.Minute}
		var extra []string
		reqRow := func(at time.Time) string {
			l.flushCapture(t)
			return strings.Join(replyTimesFrom(capPath, labKeyDefault, at.Add(-time.Second), at.Add(30*time.Second), true), "; ")
		}

		// probe types `show version` and records its first line and size.
		probe := func(why string) {
			out, took, ended, perr := sh.runOrEnd("show version", 60*time.Second)
			body := shellBody(l.hostName(), out)
			run.ProbeEnded = ended
			run.ProbeFirstLine = ""
			if perr == nil {
				run.ProbeFirstLine = firstLine(body)
			}
			extra = append(extra, fmt.Sprintf("probe (%s): %d bytes in %s, ended %v, err %v",
				why, len(body), took.Round(10*time.Millisecond), ended, perr))
		}

		// R1: the session stays idle, so no command can move the device's timer.
		w1 := awaitReauthorization(t, l, sh, capPath, markAt, l40Wait)
		var r1Req, r2Req time.Time
		switch {
		case !w1.Req.IsZero():
			r1Req = w1.Req
			recs := l.waitForRecords(off, 30*time.Second, func(rs []map[string]any) bool { return len(l40Reauths(rs, sliceUser)) >= 1 })
			if rs := l40Reauths(recs, sliceUser); len(rs) > 0 && strings.HasPrefix(rs[0].Answer, l40Permit) {
				_, revOK := s.revoke(t, "--principal", slicePrincipal)
				extra = append(extra, fmt.Sprintf("port49 revoke --principal succeeded: %v", revOK))
				if revOK {
					run.Revoke = time.Now()
				}
			}
		default:
			run.Ended, run.Dead = w1.Ended, w1.Dead
		}

		// R2: still idle.
		if !run.Revoke.IsZero() {
			w2 := awaitReauthorization(t, l, sh, capPath, r1Req.Add(time.Second), l40Wait)
			switch {
			case !w2.Req.IsZero():
				r2Req = w2.Req
				if endAt, ended := watchSessionEnd(sh, 60*time.Second); ended {
					extra = append(extra, fmt.Sprintf("the session ended %s after R2", endAt.Sub(r2Req).Round(time.Second)))
					run.ProbeEnded = true
					run.R3Wait = l40R3Skipped
				} else {
					probe("after R2")
					// R3 is recorded and never fails the run.
					run.R3Wait = l40R3Waited
					w3 := awaitReauthorization(t, l, sh, capPath, r2Req.Add(time.Second), l40Wait)
					switch {
					case !w3.Req.IsZero():
						extra = append(extra, "R3 request replies: "+reqRow(w3.Req))
					case !w3.Ended.IsZero():
						run.R3Wait = l40R3Ended
					case !w3.Dead.IsZero():
						run.R3Wait = l40R3Died
						extra = append(extra, fmt.Sprintf("R3 wait: transport error %v", w3.DeadErr))
					}
				}
			default:
				run.Ended, run.Dead = w2.Ended, w2.Dead
				if run.Ended.IsZero() && run.Dead.IsZero() {
					probe("end of the wait")
				}
			}
		}

		l.flushCapture(t)
		run.WireReqs = len(authorRequestsAfter(capPath, markAt))
		recs := l.waitForRecords(off, 30*time.Second, func(rs []map[string]any) bool { return len(l40Reauths(rs, sliceUser)) >= run.WireReqs })
		run.Reauths = l40Reauths(recs, sliceUser)
		g := gradeL40(run)

		var obs strings.Builder
		obs.WriteString("| step | observed |\n|---|---|\n")
		fmt.Fprintf(&obs, "| 1. `%s`, a login, then `show version` | %s |\n", interval, wideCell(first))
		for _, row := range g.Rows {
			fmt.Fprintf(&obs, "| %s | %s |\n", row[0], wideCell(row[1]))
		}
		if !r1Req.IsZero() {
			fmt.Fprintf(&obs, "| R1 request | %s |\n", wideCell(reqRow(r1Req)))
		}
		if !r2Req.IsZero() {
			fmt.Fprintf(&obs, "| R2 request | %s |\n", wideCell(reqRow(r2Req)))
		}
		for _, e := range extra {
			fmt.Fprintf(&obs, "| note | %s |\n", wideCell(e))
		}
		note := obs.String() + "\n"
		switch {
		case g.Invalid != "":
			note += "**INVALID for closing (L40 stays open):** " + g.Invalid + "\n"
		default:
			note += "**Measured:** " + g.Answer + "\n"
		}
		if len(g.Failed) > 0 {
			note += "\n**Not as the claim says:**\n\n- " + strings.Join(g.Failed, "\n- ") + "\n"
		}
		if hits := l73SummaryLeaks(note); len(hits) > 0 {
			t.Fatalf("INVALID: the note holds %v; nothing written (invalid %q; failed %v)", hits, g.Invalid, g.Failed)
		}
		l.result(t, "L40", junosRepeatClaim, note)
		if g.Invalid != "" || len(g.Failed) > 0 {
			t.Fatalf("L40 on %s: invalid %q; failed %v", l.p.name, g.Invalid, g.Failed)
		}
	})
}
