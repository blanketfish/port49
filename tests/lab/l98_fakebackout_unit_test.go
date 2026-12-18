//go:build lab

package lab

import (
	"strings"
	"testing"
)

// The IOS XE whole back-out played from start to end on a fake router, on both images: the file goes in, the back-out goes in
// block by block, break-glass logs in again after each block in each state, and the finished row is observed and says no lockout.
func TestL98FakePlaysTheIOSXEWholeBackOut(t *testing.T) {
	for _, sel := range []string{"iosxe", "iosxe1718"} {
		t.Run(sel, func(t *testing.T) {
			v, _ := fakeStopEnv(t, sel)
			v.cellXB()
			o := v.cell("XB")
			if o == nil {
				t.Fatalf("no cell XB; facts: %s", strings.Join(v.n.facts, "\n"))
			}
			if o.Missing != "" {
				t.Fatalf("XB stopped: %s\nfacts:\n%s", o.Missing, strings.Join(v.n.facts, "\n"))
			}
			outcome, how, why := l98XBRow(*o, v.xbStops)
			if outcome != "OBSERVED" || why != "" {
				t.Fatalf("%s %s", outcome, why)
			}
			if strings.Contains(how, "LOCKED OUT") {
				t.Errorf("a lockout on a router that lets break-glass in locally:\n%s", how)
			}
			if !strings.Contains(how, "28 of 28 lines were accepted") || !strings.Contains(how, "At the end the config shows `aaa new-model` and the two `local` lists") {
				t.Errorf("%s", how)
			}
			for _, st := range v.xbStops {
				if !strings.Contains(how, st.Label+": up: SSH ") {
					t.Errorf("no result for the stop %q:\n%s", st.Label, how)
				}
			}
			// The end: break-glass in over SSH with port49 recording nothing, and the console as intended.
			for _, want := range []string{"at the end, port49d up, break-glass over SSH, login: in at level 15", "at the end, port49d up, console, wrong password: refused"} {
				found := false
				for _, s := range o.Steps {
					if s.Label+": "+l98StepWords(s) == strings.Replace(want, "login: ", "login: ", 1) || strings.HasPrefix(s.Label, strings.Split(want, ": ")[0]) && strings.HasPrefix(l98StepWords(s), strings.Split(want, ": ")[1]) {
						found = true
					}
				}
				if !found {
					t.Errorf("no step %q in\n%s", want, how)
				}
			}
			if !strings.Contains(strings.Join(v.n.facts, "\n"), "port49 recorded 0 decisions for the router during those logins") {
				t.Errorf("port49 still decided for the router at the end:\n%s", strings.Join(v.n.facts, "\n"))
			}
		})
	}
}
