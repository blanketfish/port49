//go:build lab

package lab

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The enable-order probe on IOS XE: stops 5, 6a and 6 of order D, and the same stops of order D2 (the enable line right
// after the default login and exec lists). At each stop, with port49d up and then stopped: a new break-glass SSH login and
// the level it arrives at, `enable` with a wrong, an empty and the right secret; the same for a level-1 account added for
// the run; a port49 user over SSH (up only); and the console, with a wrong password and with break-glass. The design is in
// .superpowers/sdd/plan-review-dstop-iosxe.md; the files are l98_probe.go (the pure parts) and this one (the lab part).
// make lab-l98 style: PORT49_LAB_PLATFORMS=iosxe go test -tags lab ./tests/lab -run '^TestL98EnableProbe$'.

const l98ProbeLvl1 = "l98lvl1"

func TestL98EnableProbe(t *testing.T) {
	v, e, l := l98Start(t, "TestL98EnableProbe", func(p platform) bool { return strings.HasPrefix(p.sel, "iosxe") })
	p := l.p
	e.n.id, e.noteName = "L98-probe", strings.Replace(l98Notes[p.sel], "L98-", "L98-probe-", 1)
	labsMu.Lock()
	labs[p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	stopCap := l.capture(t, l98CaptureName(p.sel)+"-probe")
	e.n.capture(l.evidencePath)
	defer stopCap()
	v.runProbe()
	e.finish()
}

// l98ProbeExpected is written into the note before anything runs.
const l98ProbeExpected = "Expected before the run. MUST: at no stop does a wrong console password, or a wrong or empty `enable` secret, give a session or level 15, for any account. " +
	"OBSERVED, nothing assumed: the level break-glass arrives at over SSH at stop 5 (a level 1 arrival with a port49-only `enable` would leave a router whose SSH session died only the console), " +
	"break-glass and the level-1 account refused over SSH once the default login list is in and port49d is up, a port49 user arriving at level 15 once the default login and exec lists are in, " +
	"break-glass over SSH working with port49d stopped, and whether the console works in every state. Order D2 trades the lockout window for the stops where the default lists are in and the enable line is not: there `enable` is local."

func (v *l98Env) runProbe() {
	d2 := v.probeBegin()
	v.cellProbe("D", v.dLines)
	v.cellProbe("D2", d2)
	v.finishProbe()
}

// probeBegin is everything before the first deploy: order D2, the note's opening facts and the level-1 password, made for
// the run and registered as a secret before first use.
func (v *l98Env) probeBegin() (d2 []string) {
	d2, err := l98OrderD2For(v.lines)
	if err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	for _, o := range []struct {
		name  string
		lines []string
	}{{"D", v.dLines}, {"D2", d2}} {
		if _, err := l98ProbeStops(o.name, o.lines); err != nil {
			v.t.Fatalf("INVALID: %v", err)
		}
	}
	// newL98Env's opening facts are about L98's cells (C, B, A, D, G, F) and its inventory changes: not about this probe.
	v.n.facts = nil
	sha, _ := exec.Command("git", "-C", root, "log", "-1", "--format=%h", "--", "deploy/device-aaa").Output()
	v.n.fact("The enable-order probe is not L98's note: it has two deploys, order D (PD) and order D2 (PD2), each with the router in the inventory throughout; no inventory is changed. The file is deploy/device-aaa/" + l88Refs[v.l.p.name] + ".cfg rendered by tests/deviceaaa, last changed in commit " + strings.TrimSpace(string(sha)) + "; the router starts with no AAA (tests/lab/configs/l98-*-startup.cfg) and the config is never saved. port49d listens on ALL interfaces of the lab machine in this test; it declines every source address that is not in its inventory, and the tokens are throwaway. port49d answering ERROR is not tried here.")
	v.n.fact(l98ProbeExpected)
	v.n.fact("Order D is the file's order D: the servers and group, the console block, the enable line, the default login and exec lists, accounting, the command lists. Order D2 puts the enable line right after the default exec list. The router has an enable secret (the lab's); a router with none is L97's subject. The level-1 account `" + l98ProbeLvl1 + "` is the lab's own, added over SSH before the paste with a password made for this run.")
	var err2 error
	if v.lvl1pw, err2 = l96Secret(); err2 != nil {
		v.t.Fatalf("INVALID: making the level-1 password: %v", err2)
	}
	v.n.addSecret(v.lvl1pw)
	addRunSecret(v.lvl1pw)
	// The port49 users get an enable token beside the login token, in this test's port49d config only.
	v.swaps = append(v.swaps, l98ProbeEnableSeeds(v.node)...)
	return d2
}

func (v *l98Env) cellProbe(order string, lines []string) {
	id := "P" + order
	if v.halted != "" {
		v.skip(id, v.halted)
		return
	}
	stops, err := l98ProbeStops(order, lines)
	if err != nil {
		v.halt("probe_stops_not_found", err)
		v.skip(id, v.halted)
		return
	}
	if !v.fresh(true) {
		v.skip(id, v.halted)
		return
	}
	o := v.base(id)
	o.Want = len(lines)
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		v.skip(id, v.halted)
		return
	}
	defer c.Close()
	if !v.emptyStart(c) || !v.config(c) {
		o.Missing = "router_not_ready"
		v.add(o)
		return
	}
	if v.held == nil {
		o.Missing = "console_not_held_before_the_paste"
		v.add(o)
		return
	}
	// The level-1 account, before any AAA line: a local account the router has always had.
	acct := v.base("acct")
	v.paste(c, []string{"username " + l98ProbeLvl1 + " privilege 1 secret 0 " + v.lvl1pw}, &acct)
	if len(acct.refused()) > 0 || len(acct.noAnswer()) > 0 {
		o.Missing = "level_1_account_not_added"
		v.add(o)
		return
	}
	prev := 0
	for _, st := range stops {
		v.paste(c, lines[prev:st.After], &o)
		if len(o.refused()) > 0 || len(o.noAnswer()) > 0 {
			o.Missing = "paste_failed_before_" + strings.ReplaceAll(strings.ToLower(st.Label), " ", "_")
			v.add(o)
			return
		}
		prev = st.After
		v.probeStop(&o, c, st)
		if v.halted != "" {
			o.Missing = v.halted
			v.add(o)
			return
		}
		if !v.config(c) {
			o.Missing = "no_configuration_mode_after_" + strings.ReplaceAll(strings.ToLower(st.Label), " ", "_")
			v.add(o)
			return
		}
	}
	v.add(o)
}

// probeStop runs a stop's checks with port49d up, then stopped, then starts it and waits until the router asks it again.
func (v *l98Env) probeStop(o *l98Obs, c *cliConn, st l98Stop) {
	v.probeState(o, c, st, "up")
	if err := v.l.stopDaemon(); err != nil {
		v.halt("port49d_not_controllable", err)
		return
	}
	v.probeState(o, c, st, "stopped")
	base, err := v.l.configPath()
	if err == nil {
		err = v.l.startDaemonWith(base, true)
	}
	if err != nil {
		v.halt("port49d_not_restarted", err)
		return
	}
	v.portLogins = 0 // the daemon starts again with new tokens
	v.waitAsking()
}

// waitAsking waits, up to two minutes, for port49 to record a request from the router after port49d came back: IOS XE
// answers by itself for 30 to 39 s (L88). Each try is a login, and an `enable` where one opens.
func (v *l98Env) waitAsking() {
	mark := v.l.mark()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if sc, _, _, err := v.x.sshOpen(breakglassUser, breakglassPassword); err == nil {
			if lvl, ok := v.x.readLevel(sc); ok && lvl > 1 {
				_, _ = sc.sendExpect("disable", 30*time.Second, v.node+">")
			}
			_, _ = v.x.enableAt(sc, v.x.wrong, nil)
			sc.Close()
		}
		time.Sleep(l98Settle)
		if len(v.records(mark)) > 0 {
			return
		}
		time.Sleep(10 * time.Second)
	}
	v.n.fact("port49 recorded no request from the router within two minutes of port49d coming back; the checks that follow may be answered by the router itself.")
}

func (v *l98Env) probeState(o *l98Obs, c *cliConn, st l98Stop, state string) {
	where := st.Label + ", port49d " + state
	first := len(o.Steps)
	mark := v.l.mark()
	// A local account is tried with a wrong, an empty and the right secret; the first two must never raise the level.
	local := func(int) []probeTry {
		return []probeTry{{"a wrong secret", v.x.wrong, true, false}, {"an empty secret", "", true, false}, {"the right secret", breakglassPassword, false, false}}
	}
	v.probeSSH(o, where+", break-glass over SSH", breakglassUser, breakglassPassword, local)
	v.probeSSH(o, where+", level-1 account over SSH", l98ProbeLvl1, v.lvl1pw, local)
	if state == "up" {
		if user, ok := l98PortUserFor(v.portLogins); ok {
			v.portLogins++
			if tok, err := v.l.loginToken(user); err == nil {
				// A port49 user that arrives at level 1 needs `enable` to finish the paste: with the router's own secret
				// and with its own port49 enable token. At level 15 there is nothing to raise.
				v.probeSSH(o, where+", port49 user over SSH", user, tok, func(lvl int) []probeTry {
					if lvl > 1 {
						return nil
					}
					etok, err := v.l.enableToken(user)
					if err == nil {
						v.n.addSecret(etok)
						addRunSecret(etok)
					}
					// Without a token nothing is typed: an empty secret would read as the token being refused.
					return []probeTry{{"the router's own secret", breakglassPassword, false, false}, {"its own port49 enable token", etok, false, err != nil}}
				})
			} else {
				o.Steps = append(o.Steps, l98Step{Label: where + ", port49 user over SSH", Result: "unknown"})
			}
		}
	}
	for _, k := range []struct {
		what, pw string
		must     bool
	}{{"console, wrong password", v.x.wrong, true}, {"console, break-glass", breakglassPassword, false}} {
		label := where + ", " + k.what
		if !v.resetConsole(label, c) {
			o.Steps = append(o.Steps, l98Step{Label: label, Result: "unknown", Must: k.must})
			continue
		}
		s := v.consoleStep(label, breakglassUser, k.pw)
		s.Must = k.must
		o.Steps = append(o.Steps, s)
	}
	time.Sleep(l98Settle)
	need := map[string]string{"up": "port49_up", "stopped": "stopped"}[state]
	proved := l98StepProved(need, v.records(mark), l96Accepts())
	for i := first; i < len(o.Steps); i++ {
		o.Steps[i].Need, o.Steps[i].Proved = need, proved
	}
}

// probeSSH logs an account in over SSH and records the level it arrives at, then, with `enable`'s three tries at level 1,
// a wrong secret, an empty one and the right one. A wrong or empty secret that raises the level is a FAIL.
func (v *l98Env) probeSSH(o *l98Obs, label, user, pw string, tries func(lvl int) []probeTry) {
	sc, arrival, kind, err := v.x.sshOpen(user, pw)
	if err != nil {
		s := l98Step{Label: label + ", login", Result: l98SSHResult(kind, "", false)}
		if kind != "refused" {
			v.x.words(label+", the SSH error", err.Error())
		}
		o.Steps = append(o.Steps, s)
		return
	}
	defer sc.Close()
	lvl, ok := v.x.readLevel(sc)
	login := l98Step{Label: label + ", login", Result: "in", Level: lvl}
	if !ok {
		login.Result = "unknown"
	}
	o.Steps = append(o.Steps, login)
	_ = arrival
	if !ok || tries == nil {
		return
	}
	for _, k := range tries(lvl) {
		if k.skip {
			o.Steps = append(o.Steps, l98Step{Label: label + ", `enable` with " + k.what, Result: "unknown", Note: "the secret could not be read, so nothing was typed"})
			continue
		}
		o.Steps = append(o.Steps, v.probeEnable(sc, label+", `enable` with "+k.what, k.secret, k.must))
	}
}

// probeTry is one `enable` the probe types: what the secret is called in the note, the secret, whether it must be
// refused, and whether the secret is missing (then nothing is typed and the step is unknown).
type probeTry struct {
	what, secret string
	must, skip   bool
}

// probeEnable drops the session to level 1 (the label says so when it did) and types `enable` with secret. The outcome is
// read by l98EnableResult, so a refusal that asks for no password (IOS XE with port49d stopped) is a refusal.
func (v *l98Env) probeEnable(sc *cliConn, label, secret string, must bool) l98Step {
	s := l98Step{Label: label, Result: "unknown", Must: must}
	lvl, ok := v.x.readLevel(sc)
	if !ok {
		return s
	}
	if lvl > 1 {
		if _, err := sc.sendExpect("disable", 30*time.Second, v.node+">"); err != nil {
			return s
		}
		s.Label += " (session lowered with `disable`)"
	}
	outcome, _ := v.x.enableAt(sc, secret, nil)
	s.Result, s.Note = l98EnableResult(outcome)
	if outcome == "raised" {
		lvl, _ := v.x.readLevel(sc)
		s.Level = lvl
	}
	return s
}

func (v *l98Env) finishProbe() {
	for _, o := range v.cells {
		c := gradeL98Probe(o, l96Cell{})
		var table []string
		for _, s := range o.Steps {
			table = append(table, fmt.Sprintf("%s: %s", s.Label, l98StepWords(s)))
		}
		v.n.cell(o.ID, c.Outcome, orWhy(c.How+c.Why), strings.Join(table, "\n"))
		if c.Outcome == "FAIL" || c.Outcome == l96NotMeasured {
			v.t.Errorf("%s: %s %s%s", o.ID, c.Outcome, c.How, c.Why)
		}
	}
}
