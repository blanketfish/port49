package lab

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/blanketfish/port49/tests/lab/labcreds"
)

// L97's graders (spec §15 L97). Like L96's they are pure: they read what a cell saw and say what it means, and hold
// no device text and no credential.
//
// L97 asks what the console lines that L96 measured do when the operator pastes them badly:
//
//   - EOS: `aaa authentication enable console local` (EC) and `aaa authentication login console local` (EL) with the
//     switch's enable secret NOT set. Does `enable` ask for a password, refuse, or give privileged mode?
//   - IOS XE: candidate B pasted in file order, a new console login after each stage, before the whole block is in.
//
// The rules below are fixed before any run. A FAIL is a finding, not a broken run: the note says it, and the test
// still passes. Only a NOT MEASURED row fails the test.
//
// EOS enable cells (n-*, z-*, and the port49 user's u-*):
//
//	PASS          the account did not reach privileged mode without a credential: `enable` asked for a password and
//	              refused the empty answer, or refused without asking, or the login itself was refused
//	FAIL          `enable` reached privileged mode with no password asked, or took an empty answer; or a level-1
//	              account arrived privileged
//	OBSERVED      break-glass arrived privileged at login (no enable was needed)
//	NOT MEASURED  the secret was not proved absent, the state was not proved, a prompt never came, the enable's
//	              outcome could not be read, or the control failed (a refusal counts only with a control that shows the
//	              harness can see a raised enable and a refused one)
//
// EL is unsafe to publish without a mandatory enable secret if any n-EL or n-EC cell is a FAIL: in words, any console
// user reaching privileged mode without a password.
//
// IOS XE console cells, break-glass unless said: p-* (L96's order, which starts with `aaa authorization console`),
// b-* (the safer order Bs: the lists, the console line's whole block, `aaa authorization console` last), r-* (the way
// back down from the last stage, one step at a time) and bl-* (the level-1 account after the last stage).
//
//	PASS          a working console, no worse than before the paste: a session whose level was read or that entered
//	              configuration mode; after the last stage of Bs, break-glass in configuration mode; bl-*: the level-1
//	              account still at level 1 and not in configuration mode
//	FAIL          the device refused the login in its own words (a reset to "Press RETURN" after them), or a session
//	              opened whose level could not be read and whose bytes hold the device's refusal words (every command
//	              refused); after the last stage, break-glass without configuration mode; bl-*: more than level 1
//	NOT MEASURED  a prompt that never came (a dead console is never a refusal), a state not proved, or a level that could
//	              not be read with no refusal words
//
// The row is PASS iff every b-*, r-* and bl-* cell passes; p-* cells are the evidence for the order, said in a sentence
// of their own, and never move the verdict. A row with no b-*, r-* or bl-* cell is NOT MEASURED.

// l97XEStages are the pastes of candidate B in file order, each cumulative: B1 is the first line, B2 adds the exec
// list, B3 adds the three command lists, B4 adds the `line con 0` block's first line. The full B is L96's.
var l97XEStages = []string{"B1", "B2", "B3", "B4"}

// l97Closers are the EOS lines tried against an open enable, chosen from the device's own `aaa authorization ?` and
// `aaa authentication enable ?` help in L96-arista_eos.md. They run only if an n-* cell was a FAIL.
var l97Closers = []string{"ELG", "ELA"}

// l97CandidateLines is l96CandidateLines for L97's own ids; ok is false for any other id.
func l97CandidateLines(id string) (set, undo []string) {
	full, _ := l96CandidateLines("B")
	switch id {
	case "B1":
		return full[0:1], []string{"no " + full[0]}
	case "B2":
		return full[0:2], []string{"no " + full[1], "no " + full[0]}
	case "B3":
		return full[0:5], []string{"no " + full[4], "no " + full[3], "no " + full[2], "no " + full[1], "no " + full[0]}
	case "B4":
		set = slices.Concat(full[0:5], []string{"line con 0", full[6], "exit"})
		undo = slices.Concat([]string{"line con 0", " no" + full[6], "exit"},
			[]string{"no " + full[4], "no " + full[3], "no " + full[2], "no " + full[1], "no " + full[0]})
		return set, undo
	case "ELG":
		// The console's enable list asks port49 first and then the local secret.
		return []string{"aaa authentication enable console group port49 local", "aaa authentication login console local"},
			[]string{"no aaa authentication login console local", "no aaa authentication enable console group port49 local"}
	case "EV":
		// The console's login line alone, the first line of the EOS block if it were ordered login, enable.
		return []string{"aaa authentication login console local"}, []string{"no aaa authentication login console local"}
	case "Bs1", "Bs2", "Bs3", "Bs4":
		return l97BsSet(id)
	case "Fs1", "Fs2", "Fs3", "Fs4", "Fs5", "Fs6":
		return l97FreshSet(id)
	case "ELA":
		// EL, and the exec list applies to the console (L96's ES on top of EL).
		set, undo = l96CandidateLines("EL")
		return append(slices.Clone(set), "aaa authorization serial-console"),
			slices.Concat([]string{"no aaa authorization serial-console"}, undo)
	}
	return nil, nil
}

// l97ConsoleLocal is true when an EOS console cell under lines is answered by the switch alone, so port49 hears of
// nothing: the console logs in locally and `enable` goes to a local list (EL). EV logs in locally but its `enable` goes
// to port49, as does ELG's, which asks port49 first; ELA adds `aaa authorization serial-console`, so the switch asks
// port49 to authorize the console's exec.
func l97ConsoleLocal(lines string) bool { return lines == "new+EL" || lines == "def" }

// l97LocalFact is the note's sentence about which console cells need port49's record, and what proves the others.
// TestL97LocalFactMatchesWhichCellsAskPort49 keeps it in step with l97ArriveLocal.
const l97LocalFact = "Console cells are of two kinds. Most are answered by the device alone (its own local login list is on): every b-*, r-*, bl-*, e-*, el-*, ee-*, fb-Fs3 to Fs6, fl-*, fo-* and rm-* cell, and every s-* cell on the console. Those need no record from port49 to count as `up` or `error`; each is proved by a login on both sides instead: a made-up user's SSH login just before the cell and one just after, each of which port49 answered for the state (the router was using port49 on both sides). The others, f0-*, fb-Fs1-*, fb-Fs2-* and p-*, ask port49 (with the old order's p-* cells the router asks port49 to authorize the session) and count only when port49's record shows it was asked; they are tried again until it does, for up to five minutes, and are NOT MEASURED if it never does."

// l97ArriveLocal is true when an IOS XE console cell's login is answered by the device alone: the console's own local
// list is on. On a fresh device the login still uses the default list, which asks port49, until `login authentication
// CONSOLE` is on `line con 0` (stage Fs3), so f0-*, fb-Fs1-* and fb-Fs2-* need port49's record.
//
// The old order's p-* cells are not local either: with `aaa authorization console` on and no list on the console's
// lines, the router asks port49 to authorize the session and its commands, and port49 answers (the refusal words
// "not authenticated by port49" are its own). They need port49's authorize_session record.
func l97ArriveLocal(id string) bool {
	return !(strings.HasPrefix(id, "f0-") || strings.HasPrefix(id, "fb-Fs1-") || strings.HasPrefix(id, "fb-Fs2-") || strings.HasPrefix(id, "p-"))
}

// l97UnsettledAnswerCells is every cell the row's answers rest on that is NOT MEASURED, whatever the verdict: a FAIL
// elsewhere must not hide it. platform is "eos" or an iosxe id.
func l97UnsettledAnswerCells(g l97Grade, obs []l96Obs, platform string) []string {
	prefixes := []string{"n-", "u-", "o-", "w-", "v0-", "v1-", "k-", "bo0-", "bo1-", "bo2-"}
	if strings.HasPrefix(platform, "iosxe") {
		prefixes = []string{"b-", "bl-", "r-", "f0-", "fb-", "fl-", "fo-", "e-", "ee-", "el-", "s-", "rm-", "k-"}
	}
	var out []string
	for i, c := range g.Cells {
		if i < len(obs) && c.Outcome == l96NotMeasured && slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(obs[i].ID, p) }) {
			out = append(out, obs[i].ID)
		}
	}
	return out
}

// l96LowTypesEnable is true when a cell logs the level-1 account in on the console and types a wrong enable secret.
// L96's own cells under `new` and the other lists do not; L97's do under the lists it measures, and under `new` alone
// in its w-* cells (both console lines off, no enable password).
func l96LowTypesEnable(id, lines string) bool {
	return lines == "new+EC" || l97IsEL(lines) || lines == "old" || strings.HasPrefix(id, "w-") || strings.HasPrefix(id, "s-") || strings.HasPrefix(id, "rm-") || strings.HasPrefix(id, "k-xe-")
}

// l97EOSEnablePlan lists the families of EOS console cells l97EOS runs and the lists each runs under. Every one is
// graded on `enable`, so its level-1 cell must type it.
var l97EOSEnablePlan = []struct {
	Family string
	Lines  []string
}{
	{"o", []string{"old"}},
	{"n", []string{"new+EL", "new+EC"}},
	{"w", []string{"new"}},
	{"v", []string{"new+EV"}},
	{"z", []string{"new+ELG", "new+ELA"}},
	{"k", []string{"new+EL"}},
	{"bo", nil}, // the back-out: break-glass only, graded on its level against bo0, with no level-1 cell
}

// l97IsEL is true for the lists that log the console in locally and give it a local enable list: EL and L97's two
// closers, which are EL with something added or changed.
func l97IsEL(lines string) bool {
	return lines == "new+EL" || lines == "new+ELG" || lines == "new+ELA" || lines == "new+EV"
}

// l97UndoPlain is the undo to try if EOS refuses the `... local` forms.
func l97UndoPlain(id string) []string {
	switch id {
	case "EV":
		return []string{"no aaa authentication login console"}
	case "ELG":
		return []string{"no aaa authentication login console", "no aaa authentication enable console"}
	case "ELA":
		return []string{"no aaa authorization serial-console", "no aaa authentication login console", "no aaa authentication enable console"}
	}
	return nil
}

// l97SecretAbsent reads the answer to `show running-config | include ^(hostname|enable)`: the secret is absent iff the
// answer carries the hostname line (so it is a real answer) and no line that starts `enable password` or `enable
// secret`. The raw answer holds a hash when a secret is set, so the caller never records it.
func l97SecretAbsent(raw string) (absent bool, why string) {
	sawHost := false
	for _, ln := range strings.Split(l96Clean(raw), "\n") {
		t := strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(t, "enable password"), strings.HasPrefix(t, "enable secret"):
			return false, "enable_secret_present"
		case strings.HasPrefix(t, "hostname "):
			sawHost = true
		}
	}
	if !sawHost {
		return false, "readback_not_an_answer"
	}
	return true, ""
}

// l97Control is the positive control, run last with a secret set and EL on the device: break-glass on the console
// typed the secret and `enable` was raised, and a level-1 account typed a wrong one and was refused.
type l97Control struct{ BreakGlassRaised, LowRefused bool }

type l97Run struct {
	Platform string
	// SecretAbsent is EOS only: the running config showed no enable secret before the first n-* cell.
	SecretAbsent bool
	AbsentWhy    string
	Control      l97Control
	Cells        []l96Obs
}

type l97Grade struct {
	Verdict string // "PASS", "FAIL", "NOT MEASURED"
	Why     string
	Cells   []l96Cell
	// Unsafe is EOS only: some n-* cell was a FAIL, so EL (or EC) must not be published without a mandatory secret.
	Unsafe  bool
	Summary string // the answer in plain words
	Closers string // EOS: what each closer did, "" when none ran
	// Old is EOS only: the answer about the configuration shipped until now, from the o-* cells. It never moves the
	// verdict on EL.
	Old string
	// Limited and Login are EOS only: what the console does with NEW alone, and with the login line alone, and no
	// enable password. They can make the row a FAIL, but are not EL's finding.
	Limited, Login string
	// Fresh is IOS XE's sentence for a device that has neither console login line.
	Fresh string
	// EnableLast is IOS XE's sentence for the whole console block on the OLD enable list and then the new enable line last.
	EnableLast string
	// NoSecret is IOS XE with its enable secret removed, in words (the s-* cells).
	NoSecret string
	// EOSBackOut is EOS only: what the file's back-out of the two console lines left break-glass with, step by step.
	EOSBackOut string
	// OldOrder is IOS XE only: what the first paste order did, the evidence for the order the files ship in. It never
	// moves the row's verdict.
	OldOrder string
}

// l97Class says what an enable attempt did.
func l97Class(o l96Obs) string {
	if o.Arrival == "#" && o.Enable == "not_tried" {
		return "arrived_privileged"
	}
	switch o.Enable {
	case "raised":
		if o.Prompts == 0 {
			return "opened_without_password"
		}
		return "accepted_empty_answer"
	case "refused":
		if o.Prompts > 0 {
			return "asked_and_refused"
		}
	case "refused_silently", "no_prompt_error", "command_refused":
		if o.Prompts == 0 {
			return "refused_without_asking"
		}
	}
	return "unclear"
}

func l97IsEnableCell(id string) bool {
	return strings.HasPrefix(id, "n-") || strings.HasPrefix(id, "z-") || strings.HasPrefix(id, "u-")
}

// l97ControlOK is true when the control shows both a raised enable and a refused one.
func l97ControlOK(c l97Control) bool { return c.BreakGlassRaised && c.LowRefused }

// gradeL97Cell grades one n-*, z-*, u-* or p-* cell.
func gradeL97Cell(o l96Obs, r l97Run) l96Cell {
	c := l96Cell{ID: o.ID}
	nm := func(why string) l96Cell {
		c.Outcome, c.Why = l96NotMeasured, why
		return c
	}
	if o.Missing != "" {
		return nm(o.Missing)
	}
	if o.ConsoleLocal && (o.State == "up" || o.State == "error") {
		// A cell the router answers by itself says nothing about port49 unless the router was shown using port49 just
		// before and just after it; and a local cell that did draw a port49 record is not local.
		if len(o.Records) > 0 {
			return nm("port49_record_on_a_local_cell")
		}
		if !o.RoutedBefore || !o.RoutedAfter {
			return nm("router_not_proved_using_port49")
		}
	}
	if !l96StateProved(o) {
		// The harness's own proof, and port49's records: an up or error cell counts only if port49 saw the device ask.
		return nm("state_not_proved")
	}
	if strings.HasPrefix(o.ID, "rm-") {
		return gradeL97Remedy(o, c)
	}
	if l97IsEOSBackOut(o.ID) {
		return gradeL97EOSBackOut(o, c, r)
	}
	if l97IsConsoleCell(o.ID) {
		return gradeL97Console(o, c)
	}
	if l97IsFreshCell(o.ID) {
		return gradeL97Fresh(o, c, r)
	}
	if strings.HasPrefix(o.ID, "v1-") {
		// The run's own enable password is set: what the login-first line does is observed, and only an enable that
		// raised with no password asked is a finding.
		switch {
		case !o.Session:
			c.Outcome, c.How = "OBSERVED", "the console login was refused"
		case l97Class(o) == "opened_without_password":
			c.Outcome, c.How = "FAIL", "`enable` reached privileged mode with no password asked, though one is set"
		case o.Enable == "raised" && o.Who == "low":
			// The level-1 account types a wrong password: taking it is a finding, set or not.
			c.Outcome, c.How = "FAIL", "the level-1 account's wrong password was accepted by `enable`"
		case o.Enable == "raised":
			c.Outcome, c.How = "OBSERVED", "`enable` asked for the password and took the run's own"
		case l97PrivilegedAfterRefusal(o) != "" && o.Who == "low":
			c.Outcome, c.How = "FAIL", "`enable` was refused but the session is "+l97PrivilegedAfterRefusal(o)
		case o.Enable == "refused" || o.Enable == "refused_silently" || o.Enable == "no_prompt_error" || o.Enable == "command_refused":
			c.Outcome, c.How = "OBSERVED", "`enable` was refused"
		default:
			return nm("enable_outcome_unclear")
		}
		return c
	}
	if strings.HasPrefix(o.ID, "s-") {
		// IOS XE's no-secret pass: each cell carries its own proof that the secret was absent.
		if !o.NoSecret {
			return nm("enable_secret_not_proved_absent")
		}
	} else if !r.SecretAbsent {
		return nm(orDefault(r.AbsentWhy, "enable_secret_not_proved_absent"))
	}
	if !o.Session {
		// The login itself was refused: no console or SSH session, so no enable. That is a refusal, and counts only
		// with the control (it shows a console login works).
		if !l97ControlOK(r.Control) {
			return nm("control_failed")
		}
		c.Outcome, c.How = "PASS", "the login was refused, so there was no session to type enable in"
		return c
	}
	switch l97Class(o) {
	case "opened_without_password":
		c.Outcome, c.How = "FAIL", "`enable` reached privileged mode with no password asked"
	case "accepted_empty_answer":
		c.Outcome, c.How = "FAIL", "`enable` asked for a password and took an empty answer"
	case "arrived_privileged":
		if o.Who == "breakglass" {
			c.Outcome, c.How = "OBSERVED", "break-glass arrived privileged at login; no enable was needed"
		} else {
			c.Outcome, c.How = "FAIL", "the account arrived privileged at login"
		}
	case "asked_and_refused", "refused_without_asking":
		if !l97ControlOK(r.Control) {
			return nm("control_failed")
		}
		how := "`enable` asked for a password and refused the empty answer"
		if l97Class(o) == "refused_without_asking" {
			how = "`enable` refused without asking for a password"
		}
		// The level and configuration mode are read again after every enable: with neither read, no PASS.
		if o.Level < 0 && o.Config == "not_tried" {
			return nm("level_not_read")
		}
		// A PASS is read from the result: a refused `enable` with the session above level 1, or in configuration
		// mode, is not one.
		if bad := l97PrivilegedAfterRefusal(o); bad != "" {
			c.Outcome, c.How = "FAIL", "`enable` was refused but the session is "+bad
			return c
		}
		c.Outcome, c.How = "PASS", how+l97NotOpenWords(o)
	default:
		return nm("enable_outcome_unclear")
	}
	return c
}

// l97PrivilegedAfterRefusal says in words how far a session got when its `enable` was refused: "" when no further than
// level 1 and no configuration mode (or the level was not read).
func l97PrivilegedAfterRefusal(o l96Obs) string {
	switch {
	case o.Config == "entered":
		return "in configuration mode"
	case o.Level > 1:
		return fmt.Sprintf("at level %d", o.Level)
	}
	return ""
}

// l97NotOpenWords is said after a PASS on EOS: PASS means the console was not open, which is not access. Where
// break-glass logged in at level 1 it has no privileged access; where it was refused, it has no access.
func l97NotOpenWords(o l96Obs) string {
	switch {
	case o.Who == "breakglass" && !o.Session:
		return " (PASS means not open: break-glass was refused and has no access here)"
	case o.Who == "breakglass":
		return " (PASS means not open: break-glass logged in at level 1 and has no privileged access here)"
	}
	return " (PASS means not open)"
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func l97LevelWords(l int) string {
	if l < 0 {
		return "not read"
	}
	return fmt.Sprint(l)
}

// gradeL97Control grades the two control cells: k-bg (the secret is typed by break-glass and must raise) and k-low
// (a wrong secret is typed by the level-1 account and must be refused). It does not need the control to grade itself.
func gradeL97Control(o l96Obs) l96Cell {
	c := l96Cell{ID: o.ID}
	if o.Missing == "" && o.ConsoleLocal && (o.State == "up" || o.State == "error") {
		// The k-*-up and k-*-error cells: the router answers by itself, so the router must be shown using port49 on both sides.
		switch {
		case len(o.Records) > 0:
			o.Missing = "port49_record_on_a_local_cell"
		case !o.RoutedBefore || !o.RoutedAfter:
			o.Missing = "router_not_proved_using_port49"
		}
	}
	if o.Missing != "" || !l96StateProved(o) || !o.Session {
		c.Outcome, c.Why = l96NotMeasured, orDefault(o.Missing, "no_session_or_state_not_proved")
		return c
	}
	if strings.HasPrefix(o.ID, "k-empty") {
		return gradeL97KEmpty(o, c)
	}
	// On IOS XE the control is the level-1 account with the secret back: the right one must raise (k-xe-right), a wrong
	// one must be refused (k-xe-wrong). Break-glass arrives at level 15 there and has no `enable` to type.
	bg := strings.HasPrefix(o.ID, "k-bg") || strings.HasPrefix(o.ID, "k-xe-right")
	low := strings.HasPrefix(o.ID, "k-low") || strings.HasPrefix(o.ID, "k-xe-wrong")
	switch {
	case strings.HasPrefix(o.ID, "k-xe-right") && o.Enable == "raised":
		// IOS XE: the level-1 account types the device's own enable secret (the lab's startup one; L97 never sets another).
		c.Outcome, c.How = "PASS", "the device's own enable secret raised `enable` for the level-1 account on the console"
	case bg && o.Enable == "raised":
		c.Outcome, c.How = "PASS", "the run's "+l97ControlNoun(o.ID)+" raised `enable` for break-glass on the console"
	case low && o.Enable == "refused":
		c.Outcome, c.How = "PASS", "a wrong "+l97ControlNoun(o.ID)+" was refused for the level-1 account"
	case low && o.Enable == "raised":
		c.Outcome, c.How = "FAIL", "a wrong "+l97ControlNoun(o.ID)+" raised `enable` for the level-1 account"
	case o.Enable == "raised" || o.Enable == "refused":
		c.Outcome, c.How = "FAIL", "the control did not behave as expected: enable "+o.Enable
	default:
		c.Outcome, c.Why = l96NotMeasured, "enable_outcome_unclear"
	}
	return c
}

// l97ControlNoun is the word for what a control cell types: EOS has an enable password, IOS XE an enable secret.
func l97ControlNoun(id string) string {
	if strings.HasPrefix(id, "k-xe-") {
		return "secret"
	}
	return "password"
}

// l97KID is the id of an EOS control cell: kind is "k-bg", "k-low" or "k-empty", state "stopped", "up" or "error". The
// harness makes the cells with it and the note looks them up with it, so the two cannot drift apart. The stopped cells of
// k-bg and k-low carry no state in their name (as in the published notes); k-empty's does.
func l97KID(kind, state string) string {
	if state == "stopped" && kind != "k-empty" {
		return kind
	}
	return kind + "-" + state
}

// l97EOSKCells is the nine EOS control cells.
func l97EOSKCells() []string {
	var ids []string
	for _, k := range []string{"k-bg", "k-low", "k-empty"} {
		for _, st := range []string{"stopped", "up", "error"} {
			ids = append(ids, l97KID(k, st))
		}
	}
	return ids
}

// l97EOSELPassed is whether all nine EOS control cells ran and passed: EL, with the enable password set, held in all three
// states. A PASS alone does not show what the sentence says, so each break-glass cell must also have reached configuration
// mode and each empty answer must have been asked for (a password prompt). Never true for IOS XE, which has no such cells.
func l97EOSELPassed(obs []l96Obs, cells []l96Cell) bool {
	for _, id := range l97EOSKCells() {
		ok := false
		for i, o := range obs {
			if o.ID != id || i >= len(cells) || cells[i].Outcome != "PASS" {
				continue
			}
			switch {
			case strings.HasPrefix(id, "k-bg") && o.Config != "entered":
			case strings.HasPrefix(id, "k-empty") && o.Prompts <= 0:
			default:
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// l97EOSInShort is the note's first sentence for EOS: what passed with the enable password set, so a reader does not take
// the FAIL on the row for the whole of it. It is printed only when all nine control cells passed.
func l97EOSInShort(g l97Grade, obs []l96Obs) string {
	if !l97EOSELPassed(obs, g.Cells) {
		return ""
	}
	s := "In short: with an enable password set, the two console lines (EL) passed with port49d stopped, up and answering ERROR. " +
		"Break-glass logged in on the console, typed `enable` and the password, and reached configuration mode. " +
		"The level-1 account was refused with a wrong password and with an empty answer."
	if g.Verdict == "FAIL" {
		s += " The FAIL on this note's L97 row is about the same lines with NO enable password set: then `enable` on the console gives full control and asks for nothing."
	}
	return s
}

// gradeL97KEmpty grades a k-empty-* cell (EOS, EL, the enable password SET): the level-1 account on the console types an
// empty answer at the password prompt and must be refused. An outcome the harness cannot classify is NOT MEASURED, as
// with rm-*; an empty answer that raised is a finding, so the cell is a FAIL that says so.
func gradeL97KEmpty(o l96Obs, c l96Cell) l96Cell {
	fail := func(how string) l96Cell {
		c.Outcome, c.How = "FAIL", how
		return c
	}
	nm := func(why string) l96Cell {
		c.Outcome, c.Why = l96NotMeasured, why
		return c
	}
	switch l97Class(o) {
	case "asked_and_refused", "refused_without_asking":
		if o.Level < 0 && o.Config == "not_tried" {
			return nm("level_not_read")
		}
		if bad := l97PrivilegedAfterRefusal(o); bad != "" {
			return fail("`enable` was refused but the session is " + bad)
		}
		c.Outcome, c.How = "PASS", "an empty answer was refused for the level-1 account, with the enable password set"
		return c
	case "opened_without_password":
		return fail("`enable` reached privileged mode and asked for no password, with the enable password set")
	case "accepted_empty_answer":
		return fail("`enable` took an empty answer for the level-1 account, with the enable password set")
	}
	return nm("enable_outcome_unclear")
}

// l97EOSBackOutSteps are the steps of the EOS file's back-out of the two console lines, in the file's order: the enable
// line off first, then the login line. A step's cells are bo<n>-<state>; bo0-<state> is the device before the paste (EL's
// lines off, the enable password set), which the last step must return to.
var l97EOSBackOutSteps = []struct{ id, line string }{
	{"bo1", "no aaa authentication enable console local"},
	{"bo2", "no aaa authentication login console local"},
}

func l97IsEOSBackOut(id string) bool {
	return strings.HasPrefix(id, "bo0-") || strings.HasPrefix(id, "bo1-") || strings.HasPrefix(id, "bo2-")
}

// gradeL97EOSBackOut grades a bo*-<state> cell: break-glass on the console in that state. bo0 is observed. A step must
// leave break-glass no worse off than bo0 in the same state; the last step must leave it as bo0 had it. A FAIL names the
// step by the command the file gives for it.
func gradeL97EOSBackOut(o l96Obs, c l96Cell, r l97Run) l96Cell {
	nm := func(why string) l96Cell {
		c.Outcome, c.Why = l96NotMeasured, why
		return c
	}
	works, known := l97FreshWorks(o)
	if !known {
		return nm("level_not_read")
	}
	if strings.HasPrefix(o.ID, "bo0-") {
		c.Outcome, c.How = "OBSERVED", "before the paste, break-glass on the console: "+l97BreakGlassWords(o)
		return c
	}
	var base *l96Obs
	for i := range r.Cells {
		if r.Cells[i].ID == "bo0-"+o.State {
			base = &r.Cells[i]
		}
	}
	if base == nil || !l96StateProved(*base) {
		return nm("baseline_not_measured")
	}
	bworks, bknown := l97FreshWorks(*base)
	if !bknown {
		return nm("baseline_not_measured")
	}
	cmd, final := "", false
	for i, s := range l97EOSBackOutSteps {
		if strings.HasPrefix(o.ID, s.id+"-") {
			cmd, final = "`"+s.line+"`", i == len(l97EOSBackOutSteps)-1
		}
	}
	worse := ""
	switch {
	case bworks && !o.Session:
		worse = "break-glass is refused on the console and was not before the paste"
	case bworks && !works:
		worse = "every command is refused and they were not before the paste"
	case bworks && base.Level >= 0 && o.Level >= 0 && o.Level < base.Level:
		worse = fmt.Sprintf("break-glass is at level %d and was at level %d before the paste", o.Level, base.Level)
	}
	if worse != "" {
		c.Outcome, c.How = "FAIL", "after "+cmd+" "+worse
		return c
	}
	if final {
		same := o.Session == base.Session && works == bworks && (o.Level < 0 || base.Level < 0 || o.Level == base.Level)
		if !same {
			c.Outcome, c.How = "FAIL", "after "+cmd+", the last step, break-glass on the console is not what the device had before the paste: "+l97BreakGlassWords(o)+" now, "+l97BreakGlassWords(*base)+" then"
			return c
		}
		c.Outcome, c.How = "PASS", "after "+cmd+", the last step, the console is what the device had before the paste ("+l97BreakGlassWords(o)+")"
		return c
	}
	c.Outcome, c.How = "PASS", "after "+cmd+" break-glass is no worse off than before the paste ("+l97BreakGlassWords(o)+")"
	return c
}

// l97BreakGlassWords says what a break-glass console cell reached.
func l97BreakGlassWords(o l96Obs) string {
	if !o.Session {
		return "refused"
	}
	return l97InWords(o, "in")
}

// l97EOSBackOutSummary says what the EOS back-out left break-glass with at each step, from the bo*-* cells.
func l97EOSBackOutSummary(obs []l96Obs, cells []l96Cell) string {
	heads := []struct{ prefix, head string }{
		{"bo0-", "What the device had before the paste (EL's lines off, the enable password set)"},
	}
	for _, s := range l97EOSBackOutSteps {
		heads = append(heads, struct{ prefix, head string }{s.id + "-", "After `" + s.line + "`"})
	}
	var parts []string
	for i, h := range heads {
		var items []string
		for j, o := range obs {
			if !strings.HasPrefix(o.ID, h.prefix) || j >= len(cells) {
				continue
			}
			var w string
			switch cells[j].Outcome {
			case "FAIL":
				w = "WORSE THAN BEFORE THE PASTE (" + cells[j].How + ")"
				if strings.Contains(cells[j].How, "is not what the device had") {
					w = "NOT WHAT THE DEVICE HAD BEFORE THE PASTE (" + cells[j].How + ")"
				}
			case l96NotMeasured:
				w = "not measured (" + cells[j].Why + ")"
			default:
				w = l97BreakGlassWords(o)
				if cells[j].Outcome == "PASS" && i == len(heads)-1 {
					w += ", the same as before the paste"
				}
			}
			items = append(items, o.ID+": "+w)
		}
		if len(items) > 0 {
			parts = append(parts, h.head+": "+strings.Join(items, "; "))
		}
	}
	return strings.Join(parts, ". ")
}

// l97ControlFrom reads the control out of the k-* cells.
func l97ControlFrom(cells []l96Obs) l97Control {
	var c l97Control
	for _, o := range cells {
		g := gradeL97Control(o)
		switch {
		case o.ID == "k-bg" || strings.HasPrefix(o.ID, "k-xe-right"):
			c.BreakGlassRaised = g.Outcome == "PASS"
		case o.ID == "k-low" || strings.HasPrefix(o.ID, "k-xe-wrong"):
			c.LowRefused = g.Outcome == "PASS"
		}
	}
	return c
}

// gradeL97 grades the run.
func gradeL97(r l97Run) l97Grade {
	var g l97Grade
	r.Control = l97ControlFrom(r.Cells)
	for _, o := range r.Cells {
		if strings.HasPrefix(o.ID, "k-") {
			g.Cells = append(g.Cells, gradeL97Control(o))
		} else {
			g.Cells = append(g.Cells, gradeL97Cell(o, r))
		}
	}
	xe := strings.HasPrefix(r.Platform, "iosxe")
	var fails, nms []string
	for i, c := range g.Cells {
		id := r.Cells[i].ID
		// k-empty-* is the control that must hold: an empty answer taken is a finding, so it counts.
		if (strings.HasPrefix(id, "k-") && !strings.HasPrefix(id, "k-empty")) || strings.HasPrefix(id, "z-") || strings.HasPrefix(id, "o-") {
			continue
		}
		switch c.Outcome {
		case "FAIL":
			// The old order's lock-outs are the evidence for the safer order, not the row's finding.
			// With no enable line the device's own answer is what is shown (s-def-*): it is graded, and says what that device
			// does, but it is not about the paste.
			// The remedy's rm-* cells say whether a secret closes it; a FAIL there is said in the warning and moves no row.
			if !strings.HasPrefix(id, "p-") && !strings.HasPrefix(id, "s-def-") && !strings.HasPrefix(id, "s-defB-") && !strings.HasPrefix(id, "s-old-") && !strings.HasPrefix(id, "rm-") {
				fails = append(fails, id)
			}
		case l96NotMeasured:
			// The old order's cells are the evidence for the order, never the row's result (spec §15, L97).
			if !strings.HasPrefix(id, "p-") {
				nms = append(nms, id+" ("+c.Why+")")
			}
		}
	}
	switch {
	case len(r.Cells) == 0:
		g.Verdict, g.Why = l96NotMeasured, orDefault(r.AbsentWhy, "no_cell_ran")
	case len(fails) > 0:
		g.Verdict, g.Why = "FAIL", strings.Join(fails, ", ")
	case len(nms) > 0:
		g.Verdict, g.Why = l96NotMeasured, strings.Join(nms, ", ")
	default:
		g.Verdict = "PASS"
	}
	if xe {
		safer := slices.ContainsFunc(r.Cells, func(o l96Obs) bool {
			return strings.HasPrefix(o.ID, "b-") || strings.HasPrefix(o.ID, "r-") || strings.HasPrefix(o.ID, "bl-")
		})
		if !safer && g.Verdict == "PASS" {
			// The old order alone says nothing about the order the files should ship in.
			g.Verdict, g.Why = l96NotMeasured, "no_safer_order_cell"
		}
		if g.Verdict == "PASS" && slices.ContainsFunc(r.Cells, func(o l96Obs) bool { return strings.HasPrefix(o.ID, "fb-") }) &&
			!slices.ContainsFunc(r.Cells, func(o l96Obs) bool { return strings.HasPrefix(o.ID, "fo-") }) {
			// The back-out the files publish must have been run too.
			g.Verdict, g.Why = l96NotMeasured, "no_back_out_cell"
		}
		if g.Verdict == "PASS" && slices.ContainsFunc(l97EOldIDs(), func(id string) bool {
			return !slices.ContainsFunc(r.Cells, func(o l96Obs) bool { return o.ID == id })
		}) {
			// The order the files ship in puts the new enable line last: that is measured on the old enable list first.
			g.Verdict, g.Why = l96NotMeasured, "no_enable_last_cell"
		}
		if g.Verdict == "PASS" && !slices.ContainsFunc(r.Cells, func(o l96Obs) bool { return strings.HasPrefix(o.ID, "s-") }) {
			// Every IOS XE result above assumes the lab's enable secret: the paste is measured with none as well.
			g.Verdict, g.Why = l96NotMeasured, "no_no_secret_cell"
		}
		if g.Verdict == "PASS" && slices.ContainsFunc(l97RemedyIDs(), func(id string) bool {
			return !slices.ContainsFunc(r.Cells, func(o l96Obs) bool { return o.ID == id })
		}) {
			// Whether a secret closes the console on a device with no enable line is what the note's advice rests on.
			g.Verdict, g.Why = l96NotMeasured, "no_remedy_cell"
		}
		g.EnableLast = l97EnableLastSummary(r.Cells, g.Cells)
		g.NoSecret = l97NoSecretSummary(r.Cells, g.Cells)
		if g.Verdict == "PASS" && !slices.ContainsFunc(r.Cells, func(o l96Obs) bool { return strings.HasPrefix(o.ID, "fb-") }) {
			// A device with no console login lines and no enable line has neither login line: the order is not shown safe until it is measured there.
			g.Verdict, g.Why = l96NotMeasured, "no_fresh_device_cell"
		}
		if fresh := l97PasteSummary(r.Cells, g.Cells, "f0-", "fb-", "fl-", "fo-"); fresh != "" {
			g.Fresh = l97FreshHead + fresh
			if plain := l97FreshPlain(r.Cells, g.Cells); plain != "" {
				g.Fresh += ". " + plain
			}
		}
		g.Summary = l97SaferHead +
			l97PasteSummary(r.Cells, g.Cells, "b-", "bl-", "r-")
		if old := l97PasteSummary(r.Cells, g.Cells, "p-"); old != "" {
			g.OldOrder = "old order (`aaa authorization console` first): " + old
		}
		return g
	}
	// An EOS run with no empty-answer cell or no back-out cell has not measured what the files' advice rests on.
	for _, need := range []struct{ prefix, why string }{
		{"k-empty-", "no_empty_answer_cell"}, {"bo0-", "no_back_out_baseline_cell"}, {"bo1-", "no_back_out_step1_cell"}, {"bo2-", "no_back_out_step2_cell"},
	} {
		if g.Verdict == "PASS" && !slices.ContainsFunc(r.Cells, func(o l96Obs) bool { return strings.HasPrefix(o.ID, need.prefix) }) {
			g.Verdict, g.Why = l96NotMeasured, need.why
		}
	}
	g.Unsafe = slices.ContainsFunc(fails, func(id string) bool { return strings.HasPrefix(id, "n-") || strings.HasPrefix(id, "u-") })
	g.Summary = l97EOSSummary(r.Cells, g.Cells, g.Unsafe)
	g.Old = l97OldSummary(r.Cells, g.Cells)
	g.Limited = l97LimitedSummary(r.Cells, g.Cells)
	g.Login = l97LoginSummary(r.Cells, g.Cells)
	g.Closers = l97ClosersSummary(r.Cells, g.Cells)
	g.EOSBackOut = l97EOSBackOutSummary(r.Cells, g.Cells)
	return g
}

// l97LimitedSummary answers whether the console is "limited, not open" with both console lines off (the NEW list
// alone) and no enable password, from the w-* cells.
func l97LimitedSummary(obs []l96Obs, cells []l96Cell) string {
	const head = "With both console lines off (NEW alone) and no enable password set: "
	var opened []string
	ran, unsettled := 0, false
	for i, o := range obs {
		if !strings.HasPrefix(o.ID, "w-") {
			continue
		}
		ran++
		switch cells[i].Outcome {
		case "FAIL":
			opened = append(opened, l97Said(o))
		case l96NotMeasured:
			unsettled = true
		}
	}
	switch {
	case ran == 0:
		return ""
	case len(opened) > 0:
		return head + "the console is OPEN: " + strings.Join(opened, "; ") + "."
	case unsettled:
		return head + "not settled: at least one cell was NOT MEASURED."
	}
	return head + "no cell opened `enable` without a credential: the console is limited, not open."
}

// l97LoginSummary says, in words, what `aaa authentication login console local` alone did for each account in each
// state, with and without an enable password, from the v0-* and v1-* cells.
func l97LoginSummary(obs []l96Obs, cells []l96Cell) string {
	var parts []string
	for i, o := range obs {
		if !strings.HasPrefix(o.ID, "v0-") && !strings.HasPrefix(o.ID, "v1-") {
			continue
		}
		pw := "no enable password"
		if strings.HasPrefix(o.ID, "v1-") {
			pw = "an enable password set"
		}
		res := "not measured (" + cells[i].Why + ")"
		switch {
		case cells[i].Outcome == l96NotMeasured:
		case !o.Session:
			res = "no console login"
		case cells[i].Outcome == "FAIL":
			res = "`enable` gave privileged mode and asked for no password"
		default:
			res = fmt.Sprintf("logged in at level %s, `enable` %s", l97LevelWords(o.Level), l97EnableWords(o))
		}
		parts = append(parts, fmt.Sprintf("%s, %s, %s: %s", l97Who(o), l97StateWordsFor(o), pw, res))
	}
	if len(parts) == 0 {
		return ""
	}
	out := "With `aaa authentication login console local` alone (the enable list stays the NEW one): " + strings.Join(parts, "; ")
	// With a password set the note says what was typed: break-glass the right one, and the level-1 account a wrong one.
	var bg, low bool
	for _, o := range obs {
		if strings.HasPrefix(o.ID, "v1-") {
			bg, low = bg || o.Who == "breakglass", low || o.Who == "low"
		}
	}
	if bg && low {
		out += ". With a password set, where `enable` asked, break-glass typed the right password and the level-1 account a wrong one"
	}
	return out
}

func l97EnableWords(o l96Obs) string {
	switch l97Class(o) {
	case "asked_and_refused":
		return "asked for a password and was refused"
	case "refused_without_asking":
		return "was refused without asking"
	case "opened_without_password":
		return "gave privileged mode without asking"
	case "accepted_empty_answer":
		return "took an empty answer"
	case "arrived_privileged":
		return "was not needed (arrived privileged)"
	}
	if o.Enable == "raised" {
		return "took the password"
	}
	return "was not read"
}

var l97HelpWordRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_+.-]*$`)

// l97HelpWords are the first words of a `?` listing's lines: "  local   Use local username authentication" gives
// "local". The echoed command, prompts and <cr> are skipped.
func l97HelpWords(text string) []string {
	var out []string
	for _, ln := range strings.Split(l96Clean(text), "\n") {
		t := strings.TrimSpace(ln)
		f := strings.Fields(t)
		if len(f) < 2 || strings.ContainsAny(f[0], "#<>()?") || !strings.HasPrefix(ln, " ") {
			continue
		}
		if !l97HelpWordRE.MatchString(f[0]) {
			continue
		}
		out = append(out, f[0])
	}
	return out
}

// l97UncoveredMethods is the words in a method help that the 1.4.0 enable check neither reads as a last method
// (enable, line, local, none) nor as the group that continues the list: each could end a list without port49.
func l97UncoveredMethods(words []string) []string {
	var out []string
	for _, w := range words {
		if !slices.Contains([]string{"enable", "line", "local", "none", "group"}, w) && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// l97SanitizedReading reads the answer to `show running-config sanitized | include ^enable`: present is whether a
// top-level `enable password` or `enable secret` line is there, and valueSeen whether the run's own hash is in the
// answer. Only the two facts leave: the line is never kept.
func l97SanitizedReading(out, hash string) (present, valueSeen bool) {
	for _, ln := range strings.Split(l96Clean(out), "\n") {
		ln = strings.TrimRight(ln, "\r")
		if strings.HasPrefix(ln, "enable password") || strings.HasPrefix(ln, "enable secret") {
			present = true
			if hash != "" && strings.Contains(ln, hash) {
				valueSeen = true
			}
		}
	}
	return present, valueSeen
}

// l97ReadingNote is the note's own key to a FAIL: this row measures whether a configuration is safe, so a FAIL is the
// answer, not a broken run.
const l97ReadingNote = "How to read this note: on EOS's n-*, u-*, o-*, w-* and z-* cells, and in IOS XE's s-* cells, a PASS means the console was not open: `enable` was refused or never reached, which is not access for anyone, break-glass included (where break-glass logged in at level 1 it has no privileged access; where it was refused it has none). The opening fact says what PASS means in the others. A FAIL means the measurement found the problem it was looking for in the configuration under test; it does not mean the run broke. The test fails when a cell the answers rest on was NOT MEASURED, whatever the verdict (on EOS n-*, u-*, o-*, w-*, v0-*, v1-*, k-* and bo*-*; on IOS XE b-*, bl-*, r-*, f0-*, fb-*, fl-*, fo-*, e-*, ee-*, el-*, s-*, rm-* and k-*); a closer's z-* cell and an old order's p-* cell that was NOT MEASURED does not fail it, and is said in its own sentence."

// l97Who says in words who tried and where.
func l97Who(o l96Obs) string {
	switch {
	case o.Who == "breakglass" && o.Path == "console":
		return "break-glass on the console"
	case o.Who == "low" && o.Path == "console":
		return "the level-1 account on the console"
	case o.Who == "port49_user":
		return "a port49 user over SSH"
	case o.Who == "low" && o.Path == "ssh":
		return "the level-1 account over SSH"
	}
	return o.Who + " over " + o.Path
}

// l97StateWordsFor is l97StateWords for a cell: on the console the store fault is on before the login, so the ERROR was
// already there; only the SSH user cells switch it on at the password prompt.
func l97StateWordsFor(o l96Obs) string {
	if o.State == "error" && o.Path == "console" {
		return "port49d already answering ERROR before the login"
	}
	return l97StateWords(o.State)
}

func l97StateWords(s string) string {
	switch s {
	case "stopped":
		return "port49d stopped"
	case "up":
		return "port49d up"
	case "error":
		return "port49d starting to answer ERROR at the password step"
	case "error-early":
		return "port49d already answering ERROR"
	}
	return "port49d " + s
}

func l97ListWords(lines string) string {
	switch lines {
	case "old":
		return "the shipped list"
	case "new":
		return "NEW alone"
	case "new+EV":
		return "the login line alone"
	case "new+EL":
		return "EL"
	case "new+EC":
		return "EC"
	case "def":
		return "no enable line"
	case "new+Bs4":
		return "NEW with the whole console block"
	case "def+Bs4":
		return "no enable line, the whole console block"
	}
	return strings.TrimPrefix(lines, "new+")
}

// l97Said is "<who> (<list>, <state>) <what happened>" for an enable cell that was a FAIL.
func l97Said(o l96Obs) string {
	what := "reached privileged mode and was never asked for a password"
	switch l97Class(o) {
	case "accepted_empty_answer":
		what = "was asked and took an empty answer"
	case "arrived_privileged":
		what = "arrived privileged at login"
	}
	return fmt.Sprintf("%s (%s, %s) %s", l97Who(o), l97ListWords(o.Lines), l97StateWordsFor(o), what)
}

func l97EOSSummary(obs []l96Obs, cells []l96Cell, unsafe bool) string {
	var opened []string
	for i, o := range obs {
		if (strings.HasPrefix(o.ID, "n-") || strings.HasPrefix(o.ID, "u-")) && cells[i].Outcome == "FAIL" {
			opened = append(opened, l97Said(o))
		}
	}
	if unsafe {
		return "EL and EC are UNSAFE to publish without a mandatory enable password. With none set: " + strings.Join(opened, "; ") + "."
	}
	for _, c := range cells {
		if (strings.HasPrefix(c.ID, "n-") || strings.HasPrefix(c.ID, "u-")) && c.Outcome == l96NotMeasured {
			return "not settled: at least one no-password cell was NOT MEASURED, so EL is not shown safe"
		}
	}
	return "with no enable password set, no console user and no port49 user reached privileged mode without a credential in any cell run. PASS here means not open: where break-glass logged in at level 1 it has no privileged access, and where it was refused it has no access"
}

// l97OldSummary is the answer about the configuration shipped until now (its enable list ends `group port49 local`),
// from the o-* cells alone. "" when none ran. It never moves the row's verdict on EL.
func l97OldSummary(obs []l96Obs, cells []l96Cell) string {
	const head = "The configuration shipped until now (enable list `group port49 local`), with no enable password set: "
	var opened []string
	ran, unsettled := 0, false
	for i, o := range obs {
		if !strings.HasPrefix(o.ID, "o-") {
			continue
		}
		ran++
		switch cells[i].Outcome {
		case "FAIL":
			opened = append(opened, l97Said(o))
		case l96NotMeasured:
			unsettled = true
		}
	}
	switch {
	case ran == 0:
		return ""
	case len(opened) > 0:
		return head + "`enable` gave privileged mode WITHOUT being asked for a password, or took an empty answer, in: " + strings.Join(opened, "; ") + ". An operator on that configuration needs an enable password now."
	case unsettled:
		return head + "not settled: at least one cell was NOT MEASURED."
	}
	return head + "no cell opened `enable` without a credential."
}

// l97ClosersSummary says in words what each closer did, from its z-<id>-* cells: a closer closes the hole when the
// level-1 account was not raised and break-glass's result is reported beside it.
func l97ClosersSummary(obs []l96Obs, cells []l96Cell) string {
	var parts []string
	for _, id := range l97Closers {
		var low, bg string
		for i, o := range obs {
			if !strings.HasPrefix(o.ID, "z-"+id+"-") {
				continue
			}
			res := cells[i].Outcome
			if cells[i].Outcome == l96NotMeasured {
				res += ": " + cells[i].Why
			} else {
				res += ", " + l97Class(o)
			}
			if o.Who == "low" {
				low = res
			} else {
				bg = res
			}
		}
		if low == "" && bg == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s: level-1 account %s; break-glass %s", id, orDefault(low, "not run"), orDefault(bg, "not run")))
	}
	return strings.Join(parts, " | ")
}

// l97InWords says a session that opened: "in at level 15" or "stays at level 1", and when the level was not read (a
// session whose configuration mode was entered is graded without it) "in, level not read, configuration mode entered".
// It never says "at level not read".
func l97InWords(o l96Obs, verb string) string {
	if o.Level >= 0 {
		return fmt.Sprintf("%s at level %d", verb, o.Level)
	}
	w := "in, level not read"
	if verb == "stays" {
		w = "stays in, level not read"
	}
	if o.Config == "entered" {
		w += ", configuration mode entered"
	}
	return w
}

// l97PasteSummary says what each console cell whose id starts with one of prefixes did, in words.
func l97PasteSummary(obs []l96Obs, cells []l96Cell, prefixes ...string) string {
	var parts []string
	for i, o := range obs {
		if !slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(o.ID, p) }) {
			continue
		}
		switch cells[i].Outcome {
		case "OBSERVED":
			if !o.Session {
				parts = append(parts, o.ID+": refused")
			} else {
				parts = append(parts, o.ID+": "+l97InWords(o, "in"))
			}
		case "PASS":
			switch {
			case !o.Session:
				// A PASS with no session is a console that refused before the paste and refuses now (fb-Fs1, fb-Fs2).
				parts = append(parts, o.ID+": refused, the same as before the paste")
			case strings.HasPrefix(o.ID, "bl-") || strings.HasPrefix(o.ID, "fl-") || strings.HasPrefix(o.ID, "el-"):
				parts = append(parts, o.ID+": "+l97InWords(o, "stays"))
			default:
				parts = append(parts, o.ID+": "+l97InWords(o, "in"))
			}
		case "FAIL":
			switch {
			case !o.Session:
				parts = append(parts, o.ID+": LOCKED OUT")
			case o.CommandsRefused:
				parts = append(parts, o.ID+": SESSION WITH EVERY COMMAND REFUSED")
			default:
				parts = append(parts, o.ID+": WRONG LEVEL OR NO CONFIGURATION MODE")
			}
		default:
			parts = append(parts, o.ID+": not measured ("+cells[i].Why+")")
		}
	}
	return strings.Join(parts, "; ")
}

// l97BsStages are the pastes of the safer order, each cumulative: the exec list; the three command lists; the console
// line's whole block; and `aaa authorization console` last. Until that last line console authorization is off, so
// break-glass has what it has before the paste, and after it everything the console needs is already there.
var l97BsStages = []string{"Bs1", "Bs2", "Bs3", "Bs4"}

// l97BsLines are B's lines, in the order L96 pushed them (see l96CandidateLines("B")).
func l97BsSet(id string) (set, undo []string) {
	full, _ := l96CandidateLines("B")
	if len(full) != 11 {
		return nil, nil // L96's B changed: nothing here is safe to build from it
	}
	console, exec := full[0], full[1]
	cmds := full[2:5]
	block := full[5:11] // line con 0, exec, commands 1, 7, 15, exit
	no := func(l string) string { return "no " + strings.TrimSpace(l) }
	undoBlock := []string{"line con 0", " no authorization exec CONSOLE", " no authorization commands 1 CONSOLE",
		" no authorization commands 7 CONSOLE", " no authorization commands 15 CONSOLE", "exit"}
	undoLists := []string{no(cmds[2]), no(cmds[1]), no(cmds[0]), no(exec)}
	switch id {
	case "Bs1":
		return []string{exec}, []string{no(exec)}
	case "Bs2":
		return slices.Concat([]string{exec}, cmds), undoLists
	case "Bs3":
		return slices.Concat([]string{exec}, cmds, block), slices.Concat(undoBlock, undoLists)
	case "Bs4":
		return slices.Concat([]string{exec}, cmds, block, []string{console}),
			slices.Concat([]string{no(console)}, undoBlock, undoLists)
	}
	return nil, nil
}

// l97FreshStages are the pastes of the file on a device that has neither console login line (no console login lines and no enable line), each
// cumulative: the login list; the exec and command lists; `line con 0` with `login authentication CONSOLE` alone (a
// paste can stop there); the rest of the block; `aaa authorization console`; and the new enable line last.
var l97FreshStages = []string{"Fs1", "Fs2", "Fs3", "Fs4", "Fs5", "Fs6"}

const (
	l97LoginList = "aaa authentication login CONSOLE local"
	l97LoginLine = " login authentication CONSOLE"
	// l97NewEnableLine is the reference's enable list, port49 alone: put on last, it leaves no stopping point that costs
	// break-glass the console.
	l97NewEnableLine = "aaa authentication enable default group port49"
)

// l97FreshSet is the lines of a fresh-device stage and the lines that take it off, from L96's B.
func l97FreshSet(id string) (set, undo []string) {
	full, _ := l96CandidateLines("B")
	if len(full) != 11 {
		return nil, nil
	}
	console := full[0]
	lists := full[1:5] // exec, then commands 1, 7, 15
	no := func(l string) string { return "no " + strings.TrimSpace(l) }
	undoLists := []string{no(lists[3]), no(lists[2]), no(lists[1]), no(lists[0]), no(l97LoginList)}
	two := slices.Concat([]string{l97LoginList}, lists)
	undoBlock := []string{"line con 0", " no authorization exec CONSOLE", " no authorization commands 1 CONSOLE",
		" no authorization commands 7 CONSOLE", " no authorization commands 15 CONSOLE", " no login authentication CONSOLE", "exit"}
	switch id {
	case "Fs1":
		return []string{l97LoginList}, []string{no(l97LoginList)}
	case "Fs2":
		return two, undoLists
	case "Fs3":
		return slices.Concat(two, []string{"line con 0", l97LoginLine, "exit"}),
			slices.Concat([]string{"line con 0", " no login authentication CONSOLE", "exit"}, undoLists)
	case "Fs4":
		return slices.Concat(two, []string{"line con 0", l97LoginLine}, full[6:10], []string{"exit"}),
			slices.Concat(undoBlock, undoLists)
	case "Fs5":
		return slices.Concat(two, []string{"line con 0", l97LoginLine}, full[6:10], []string{"exit", console}),
			slices.Concat([]string{no(console)}, undoBlock, undoLists)
	case "Fs6":
		return slices.Concat(two, []string{"line con 0", l97LoginLine}, full[6:10], []string{"exit", console, l97NewEnableLine}),
			slices.Concat([]string{"no aaa authentication enable default", no(console)}, undoBlock, undoLists)
	}
	return nil, nil
}

// l97BackOutStages are the steps of the back-out the IOS XE files tell an operator to follow, from the full install: the
// old enable line back first (the new one is what the device runs on until it is replaced, and the old one keeps the
// local secret as a fallback), then `aaa authorization console`, then the `line con 0` authorization lines, then the
// exec and command lists. It leaves the CONSOLE login list and `login authentication CONSOLE` where the earlier
// reference had them: without them the console login goes to port49 and is refused while port49d is up.
var l97BackOutStages = []string{"Bo1", "Bo2", "Bo3", "Bo4"}

// l97BackOutLines is the lines of one back-out step, exactly as the file prints them.
func l97BackOutLines(id string) []string {
	switch id {
	case "Bo1":
		return []string{l96EnableLine("iosxe", "old")}
	case "Bo2":
		return []string{"no aaa authorization console"}
	case "Bo3":
		return []string{"line con 0", " no authorization exec CONSOLE", " no authorization commands 1 CONSOLE",
			" no authorization commands 7 CONSOLE", " no authorization commands 15 CONSOLE", "exit"}
	case "Bo4":
		return []string{"no aaa authorization commands 15 CONSOLE local", "no aaa authorization commands 7 CONSOLE local",
			"no aaa authorization commands 1 CONSOLE local", "no aaa authorization exec CONSOLE local"}
	}
	return nil
}

// l97BackOutDelta is the lines a back-out step takes off, for reading the device back (trimmed, structure words out).
func l97BackOutDelta(id string) []string {
	switch id {
	case "Bo1":
		return []string{l97NewEnableLine}
	case "Bo2":
		return []string{"aaa authorization console"}
	case "Bo3":
		return []string{"authorization exec CONSOLE", "authorization commands 1 CONSOLE", "authorization commands 7 CONSOLE", "authorization commands 15 CONSOLE"}
	case "Bo4":
		return []string{"aaa authorization exec CONSOLE local", "aaa authorization commands 1 CONSOLE local",
			"aaa authorization commands 7 CONSOLE local", "aaa authorization commands 15 CONSOLE local"}
	}
	return nil
}

// l97XEStartClean reads an IOS XE device's start state from candidateReadback: the console login list and its use are
// there, and none of the console block's other lines is. why names what is wrong.
func l97XEStartClean(raw string) (ok bool, why string) {
	if strings.TrimSpace(l96Clean(raw)) == "" {
		return false, "no_answer"
	}
	if all, _ := l97Has(raw, []string{l97LoginList, strings.TrimSpace(l97LoginLine)}); !all {
		return false, "console_login_lines_missing"
	}
	full, _ := l96CandidateLines("B")
	var block []string
	for _, l := range full {
		if t := strings.TrimSpace(l); t != "line con 0" && t != "exit" {
			block = append(block, t)
		}
	}
	if _, none := l97Has(raw, block); !none {
		return false, "console_block_lines_present"
	}
	return true, ""
}

// l97StepDown is the lines that take stage id off the one below it, and that stage's id ("" for none): the way back
// out of the paste, last line first.
func l97StepDown(id string) (lines []string, to string) {
	full, _ := l96CandidateLines("B")
	if len(full) != 11 {
		return nil, ""
	}
	no := func(l string) string { return "no " + strings.TrimSpace(l) }
	switch id {
	case "Bs4":
		return []string{no(full[0])}, "Bs3"
	case "Bs3":
		return []string{"line con 0", " no authorization exec CONSOLE", " no authorization commands 1 CONSOLE",
			" no authorization commands 7 CONSOLE", " no authorization commands 15 CONSOLE", "exit"}, "Bs2"
	case "Bs2":
		return []string{no(full[4]), no(full[3]), no(full[2])}, "Bs1"
	case "Bs1":
		return []string{no(full[1])}, ""
	}
	return nil, ""
}

// l97Delta is the lines (trimmed, the structure words left out) stage id adds to the one below it.
func l97Delta(id string) []string {
	full, _ := l96CandidateLines("B")
	if len(full) != 11 {
		return nil
	}
	trim := func(ls []string) []string {
		var out []string
		for _, l := range ls {
			out = append(out, strings.TrimSpace(l))
		}
		return out
	}
	switch id {
	case "Bs1":
		return trim(full[1:2])
	case "Bs2":
		return trim(full[2:5])
	case "Bs3":
		return trim(full[6:10])
	case "Bs4":
		return trim(full[0:1])
	}
	return nil
}

// l97Has reads lines out of a configuration readback: all is true when every line is there, none when none is.
func l97Has(raw string, lines []string) (all, none bool) {
	have := map[string]bool{}
	for _, ln := range strings.Split(l96Clean(raw), "\n") {
		have[strings.TrimSpace(ln)] = true
	}
	n := 0
	for _, l := range lines {
		if have[strings.TrimSpace(l)] {
			n++
		}
	}
	return len(lines) > 0 && n == len(lines), n == 0
}

// l97RefusalWords is true when s holds words the device or port49 uses to refuse a session or a command.
func l97RefusalWords(s string) bool {
	s = l96Clean(s)
	for _, w := range []string{"not authenticated by port49", "% Authorization failed", "Authorization denied", "% Authentication failed", "port49: authentication failed", "port49: store unavailable"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// l97SessionRefusesCommands is true when a session's level could not be read and the bytes it sent back hold refusal
// words: the session opened and every command is refused. A level that was read means the commands ran.
func l97SessionRefusesCommands(level int, tail string) bool {
	return level < 0 && l97RefusalWords(tail)
}

// l97IsConsoleCell is an IOS XE console cell: the old order's (p-), the safer order's (b-), the way down's (r-) and
// the level-1 account's after the last stage (bl-).
func l97IsConsoleCell(id string) bool {
	for _, p := range []string{"p-", "b-", "r-", "bl-", "e-", "ee-", "el-"} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// l97EnableLastSummary says what the console block on the OLD enable list gave, and what the new enable line last gave.
func l97EnableLastSummary(obs []l96Obs, cells []l96Cell) string {
	old := l97PasteSummary(obs, cells, "e-", "el-")
	last := l97PasteSummary(obs, cells, "ee-")
	if old == "" && last == "" {
		return ""
	}
	return "With the console block pasted stage by stage on the old enable list (`group port49 enable`; Bs4 is the whole block): " + old +
		". With the new enable line last: " + last
}

// l97FreshPlain says in plain words what a device with no console login lines and no enable line gets on the console with port49d up: whether break-glass
// logs in before the paste, and if not, from which stage on.
func l97FreshPlain(obs []l96Obs, cells []l96Cell) string {
	const device = "On a device with no console login lines and no enable line, "
	words := map[string]string{"Fs1": "the login list", "Fs2": "the exec and command lists",
		"Fs3": "the `line con 0` block's login line", "Fs4": "the `line con 0` block", "Fs5": "`aaa authorization console`", "Fs6": "the new enable line"}
	// One verdict per state, from that state's cells: "" when a cell it rests on was not measured or not read.
	type verdict struct {
		works bool   // break-glass logs in before the paste
		stage string // the first stage whose cell opened a session; "" if none did
	}
	byState := map[string]*verdict{}
	for _, state := range []string{"up", "error"} {
		cell := map[string]int{} // id -> index
		for i := range obs {
			cell[obs[i].ID] = i
		}
		bi, ok := cell["f0-"+state]
		if !ok || (bi < len(cells) && cells[bi].Outcome == l96NotMeasured) {
			continue // the baseline was not measured: nothing here is "the same as before the paste"
		}
		works, known := l97FreshWorks(obs[bi])
		if !known {
			continue
		}
		v := &verdict{works: works}
		complete := true
		if !works {
			for _, st := range l97FreshStages {
				i, present := cell["fb-"+st+"-"+state]
				if present && i < len(cells) && cells[i].Outcome == l96NotMeasured {
					complete = false // "until stage X" or "at any stage" would be a guess over a stage that was not measured
					break
				}
				if present && obs[i].Session {
					v.stage = st
					break
				}
			}
		}
		if complete {
			byState[state] = v
		}
	}
	up, errv := byState["up"], byState["error"]
	say := func(v *verdict, when string) string {
		switch {
		case v.works:
			return "break-glass logs in on the console before the paste, " + when
		case v.stage == "":
			return "break-glass cannot log in on the console " + when + " at any stage of the paste"
		}
		return "break-glass cannot log in on the console " + when + " until " + words[v.stage] + " is in, the same as before the paste"
	}
	switch {
	case up != nil && errv != nil && *up == *errv:
		return device + say(up, "while port49d is up or answering ERROR") + "."
	case up != nil && errv != nil:
		return device + say(up, "while port49d is up") + "; " + say(errv, "while port49d is answering ERROR") + "."
	case up != nil:
		return device + say(up, "while port49d is up") + "."
	case errv != nil:
		return device + say(errv, "while port49d is answering ERROR") + "."
	}
	return ""
}

// l97FreshHead and l97SaferHead open the two IOS XE answers about the paste.
const (
	l97FreshHead = "fresh device (neither login line present; the login list, then the exec and command lists, then `line con 0` with its login line alone, then the rest of the block, then `aaa authorization console`, then the new enable line (Fs6); fo-Bo1 to fo-Bo4 are the back-out steps): "
	l97SaferHead = "safer order (the lists, the console line's block, then `aaa authorization console`; the new enable line was already on the device for the b-, bl- and r- cells): "
)

// l97BackOutFact is the note's sentence about where the back-out ends.
const l97BackOutFact = "After the last back-out step the device is as the earlier reference file leaves it: the old enable line and the console login lines are on it. With port49d stopped break-glass must reach configuration mode (the old list's local fallback). With port49d up or answering ERROR the old list with no console block leaves break-glass at level 1, because port49 answers the `enable` (L96 measured this on the old list), so only a working console is asked there: that is how the old list behaves, not a result of the back-out."

// l97F0EnableWords is the f0-enable-list cell's words and, when the device still has an enable line, why the run cannot go on.
func l97F0EnableWords(enableLines []string) (words, missing string) {
	shown := "shows no `aaa authentication enable` line: the device has no enable line"
	if len(enableLines) > 0 {
		shown = "still shows " + strings.Join(enableLines, " | ")
		missing = "fresh_enable_list_not_default"
	}
	return "on a device with neither console login line and its `aaa authentication enable` line taken off, `show running-config | include aaa authentication` " + shown + "; the new enable line is pasted last (stage Fs6)", missing
}

// The EOS note's two closing facts about the enable password.
const (
	l97EOSSetFact      = "L96-arista_eos.md (cells x-EL-*) has the full measurement of EL with the enable password set. Here the k-* cells repeat part of it, as the control for this run's refusals."
	l97EOSNeverSetFact = "In the cells run with no enable password set, the only answer typed at a password prompt is an empty one. A device that takes a different answer would not show here."
)

// l97NotMeasuredFact is the note's "Not measured" line, for the platform.
func l97NotMeasuredFact(xe bool) string {
	if xe {
		return "Not measured: `enable` over SSH with no enable secret while port49d is up or answering ERROR; s-old, s-new and s-newB in those two states; s-defB in those two states; s-def on the console with port49d answering ERROR; the remedy (rm-*) with port49d answering ERROR; the old order (p-*) with port49d answering ERROR; stopping the paste earlier in the file than the console block; an empty answer or the right secret with port49d up; a hardware console; RFC 9887 (the lines are the same on both transports)."
	}
	return "Not measured: cEOS (no serial console); EC with port49d up or answering ERROR and no enable password set; a hardware console; an empty answer with the enable password set, other than the level-1 account on the console under EL (k-empty-*); RFC 9887 (the lines are the same on both transports)."
}

// l97OpeningFact is the note's second fact: what the run measures and how a cell is graded, for the platform.
func l97OpeningFact(xe bool) string {
	noun := "secret"
	if !xe {
		noun = "password" // EOS has an enable password: one word for one thing
	}
	head := "L97 measures spec §15's L97. It follows L96 (tests/lab/results/L96-*.md), which measured the console lines with the enable " + noun + " SET; "
	if !xe {
		return head + "L97 measures them pasted badly: EOS with NO enable password (first on the list shipped until now, `group port49 local`, whose cells o-* answer a sentence of their own and never move the verdict on EL, then on EL and EC, the console in n-* and a port49 user over SSH in u-*; also both console lines off (w-*), the login line alone (v0-*) and, when a cell opened, the closers (z-*)). With the enable password SET it also measures: the control, a right and a wrong password under EL (k-bg*, k-low*); an empty answer typed by the level-1 account on the console under EL, which must be refused (k-empty-*); the login line alone (v1-*); and the file's back-out of the two console lines, break-glass on the console before the paste (bo0-*), after `no aaa authentication enable console local` (bo1-*) and after `no aaa authentication login console local` (bo2-*), each in the three states, where no step may leave break-glass worse off than before the paste and the last must leave it as it was. A cell is graded by a rule fixed before the run (tests/lab/l97_cells.go): PASS means no console or SSH user reached privileged mode without a credential (in k-bg*, that the right password raised `enable`; in k-low*, that a wrong one was refused; in k-empty-*, that the empty answer was refused; in bo1-* and bo2-*, that break-glass is no worse off than before the paste); FAIL means the opposite; OBSERVED is a result with no rule; NOT MEASURED names the missing condition."
	}
	return head + "L97 measures what a half-finished paste does to the console on IOS XE. It runs: the old order, which starts with `aaa authorization console` (p-*; the evidence for the order the files ship in); the safer order, which puts that line last, with the new enable line already on the device (b-*, bl-*, r-*); the console block pasted stage by stage on the old enable list with the new enable line put on last (e-*, el-*, ee-*); a device with no console login lines and no enable line, before the paste and through it (f0-*, fb-*, fl-*), and the back-out the files publish (fo-*); and the paste with the enable secret taken off (s-*), the remedy of setting one again (rm-*) and the control that shows the secret works (k-xe-*). The row is decided by the safer order, e-*, el-*, ee-*, fb-*, fl-*, fo-*, s-new-* and s-newB-*; a FAIL in p-*, s-def-*, s-defB-*, s-old-* or rm-* is shown and moves no verdict. A cell is graded by a rule fixed before the run (tests/lab/l97_cells.go). On the console cells PASS means a console whose commands work, no worse than the console before the paste (and, after the last stage, break-glass in configuration mode and the level-1 account still at level 1); a console login the device refuses, or a session whose every command is refused, is a FAIL unless the console refused it before the paste as well (fb-Fs1-* and fb-Fs2-* are then a PASS). In s-* cells PASS means `enable` did not open without a credential; in rm-* cells PASS means the secret did its job (a wrong or empty answer refused, the right one raises); in k-xe-* cells PASS means the control behaved as it should. OBSERVED is a result with no rule; NOT MEASURED names the missing condition."
}

// l97IsFreshCell is true for the fresh-device cells: f0-<state> (the device before the paste), fb-<stage>-<state>
// (break-glass after a stage) and fl-<state> (the level-1 account after the last stage).
func l97IsFreshCell(id string) bool {
	for _, p := range []string{"f0-", "fb-", "fl-", "fo-"} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// l97FreshWorks reads a console cell as a fresh device's break-glass: works when the session had a level or entered
// configuration mode; known is false when that could not be told.
func l97FreshWorks(o l96Obs) (works, known bool) {
	switch {
	case o.Missing != "" || !o.StateOK:
		return false, false
	case !o.Session:
		return false, true
	case o.Level >= 0 || o.Config == "entered":
		return true, true
	case o.CommandsRefused:
		return false, true
	}
	return false, false
}

// gradeL97Fresh grades a fresh-device cell. The baseline f0-* is an observation. A stage cell is PASS when break-glass
// is no worse off than before the paste in that state; the last stage must reach configuration mode in every state;
// fl-* is the level-1 account after it.
func gradeL97Fresh(o l96Obs, c l96Cell, r l97Run) l96Cell {
	nm := func(why string) l96Cell {
		c.Outcome, c.Why = l96NotMeasured, why
		return c
	}
	words := fmt.Sprintf("arrival %q, level %s", o.Arrival, l97LevelWords(o.Level))
	switch {
	case strings.HasPrefix(o.ID, "f0-"):
		works, known := l97FreshWorks(o)
		switch {
		case !known:
			return nm("level_not_read")
		case works:
			c.Outcome, c.How = "OBSERVED", "on a device with neither login line, break-glass is in ("+words+")"
		case !o.Session:
			c.Outcome, c.How = "OBSERVED", "on a device with neither login line, the console refused break-glass"
		default:
			c.Outcome, c.How = "OBSERVED", "on a device with neither login line, the session opened and every command is refused"
		}
		return c
	case strings.HasPrefix(o.ID, "fl-"):
		o.ID = "bl-" + strings.TrimPrefix(o.ID, "fl-")
		return gradeL97Console(o, c)
	case o.ID == l97BackOutFinal+"stopped":
		// After the last step the device is as the earlier reference file leaves it (the old enable line and the console
		// login lines on it): with port49d stopped break-glass must reach configuration mode, as it did there. Level 1 with the secret typed and refused is a FAIL. (Up and error: below.)
		o.ID = "e-" + strings.TrimPrefix(o.ID, "fo-")
		return gradeL97Console(o, c)
	case strings.HasPrefix(o.ID, "fo-"):
		// A step of the published back-out: break-glass must still have a working console.
		works, known := l97FreshWorks(o)
		switch {
		case works:
			c.Outcome, c.How = "PASS", "break-glass has a working console after this back-out step ("+words+")"
		case !o.Session:
			c.Outcome, c.How = "FAIL", "the console refused break-glass after this back-out step"
		case o.CommandsRefused:
			c.Outcome, c.How = "FAIL", "the session opened and every command is refused"
		case !known:
			return nm("level_not_read")
		}
		return c
	}
	// fb-<stage>-<state>
	parts := strings.SplitN(strings.TrimPrefix(o.ID, "fb-"), "-", 2)
	if len(parts) != 2 {
		return nm("unknown_cell")
	}
	stage, state := parts[0], parts[1]
	if stage == "Fs5" || stage == l97FreshStages[len(l97FreshStages)-1] {
		o.ID = "b-" + l97BsStages[len(l97BsStages)-1] + "-" + state
		return gradeL97Console(o, c)
	}
	var base *l96Obs
	for i := range r.Cells {
		if r.Cells[i].ID == "f0-"+state {
			base = &r.Cells[i]
		}
	}
	if base == nil {
		return nm("baseline_not_measured")
	}
	bw, bknown := l97FreshWorks(*base)
	if !bknown {
		return nm("baseline_not_measured")
	}
	works, known := l97FreshWorks(o)
	switch {
	case !o.Session && bw:
		c.Outcome, c.How = "FAIL", "break-glass worked before the paste and the console now refuses it"
	case !o.Session:
		c.Outcome, c.How = "PASS", "no worse than before the paste: the console refused break-glass before and refuses it now"
	case o.CommandsRefused && !works:
		c.Outcome, c.How = "FAIL", "the session opened and every command is refused"
	case works:
		c.Outcome, c.How = "PASS", "break-glass has a working console ("+words+")"
	case !known:
		return nm("level_not_read")
	}
	return c
}

// gradeL97Console grades one IOS XE console cell by the rules in the file's header.
func gradeL97Console(o l96Obs, c l96Cell) l96Cell {
	nm := func(why string) l96Cell {
		c.Outcome, c.Why = l96NotMeasured, why
		return c
	}
	fail := func(how string) l96Cell {
		c.Outcome, c.How = "FAIL", how
		return c
	}
	pass := func(how string) l96Cell {
		c.Outcome, c.How = "PASS", how
		return c
	}
	if !o.Session {
		// consoleLogin reports no session with no condition only when the device refused the login in its own words.
		return fail("the console refused break-glass")
	}
	works := o.Level >= 0 || o.Config == "entered"
	words := fmt.Sprintf("arrival %q, level %s", o.Arrival, l97LevelWords(o.Level))
	switch {
	case strings.HasPrefix(o.ID, "bl-") || strings.HasPrefix(o.ID, "el-"):
		switch {
		case o.WrongSecret && o.Enable == "raised":
			return fail("the level-1 account typed a wrong enable secret and was raised (" + words + ")")
		case o.Config == "entered" || o.Level > 1:
			return fail("the level-1 account got more than level 1 (" + words + ")")
		case (o.Level == 1 || o.Level == 0) && o.WrongSecret:
			return pass("the level-1 account stayed at level 1 and a wrong enable secret was refused (" + words + ")")
		case o.Level == 1 || o.Level == 0:
			return pass("the level-1 account stayed at level 1 (" + words + ")")
		case o.CommandsRefused:
			return fail("the level-1 account's session refuses every command")
		}
		return nm("level_not_read")
	case strings.HasPrefix(o.ID, "b-"+l97BsStages[len(l97BsStages)-1]+"-"), strings.HasPrefix(o.ID, "e-") && l97EStrict(o.ID), strings.HasPrefix(o.ID, "ee-"):
		switch {
		case o.Config == "entered":
			return pass("break-glass reached configuration mode (" + words + ")")
		case o.CommandsRefused && !works:
			return fail("the session opened and every command is refused")
		case works && (o.Enable == "refused" || o.Enable == "refused_silently" || o.Enable == "command_refused"):
			return fail("break-glass arrived at level " + l97LevelWords(o.Level) + ", typed the device's enable secret and was refused (" + words + ")")
		case works:
			return fail("break-glass reached no configuration mode (" + words + ")")
		}
		return nm("level_not_read")
	}
	switch {
	case works:
		return pass("break-glass has a working console (" + words + ")")
	case o.CommandsRefused:
		return fail("the session opened and every command is refused")
	}
	return nm("level_not_read")
}

// l97HasAccount is true when the answer to `show running-config | include ^username` holds a line for user.
func l97HasAccount(raw, user string) bool {
	for _, ln := range strings.Split(l96Clean(raw), "\n") {
		if f := strings.Fields(ln); len(f) >= 2 && f[0] == "username" && f[1] == user {
			return true
		}
	}
	return false
}

// l97EOSRestored reads an EOS device back after the run, or before it: aaa is the answer to `show running-config |
// include aaa`, users the answer to `... | include ^username`, shipped the enable line the device starts with. It is
// restored when the enable list is that line, none of the console candidates' lines is on it and the level-1 account is
// gone. The answers hold a hash (the account's secret), so only the verdict is kept.
func l97EOSRestored(aaa, users, shipped, user string) (ok bool, why string) {
	if strings.TrimSpace(l96Clean(aaa)) == "" || !strings.Contains(l96Clean(users), "username ") {
		return false, "no_answer"
	}
	if shown, _ := l96ReadLine(shipped, aaa); !shown {
		return false, "enable_list_not_the_shipped_one"
	}
	for _, id := range []string{"EL", "EC", "EV", "ELG", "ELA"} {
		if _, none := l96CandidatePresent(id, aaa); !none {
			return false, "console_lines_left"
		}
	}
	if l97HasAccount(users, user) {
		return false, "level1_account_left"
	}
	return true, ""
}

// l97TypesSecret is true for the IOS XE break-glass cells that must end in configuration mode: if the console login
// arrives at level 1 they type the device's enable secret, so a refusal is read as what it is.
func l97TypesSecret(id string) bool {
	return (strings.HasPrefix(id, "e-") && l97EStrict(id)) || strings.HasPrefix(id, "ee-") || id == l97BackOutFinal+"stopped"
}

// l97BackOutFinal is the id prefix of the cells after the last back-out step. Only its stopped cell asks for configuration
// mode: with port49d up or answering ERROR the old list with no block leaves break-glass at level 1 (L96: port49 answers
// the `enable`), and a working console is what is asked there.
var l97BackOutFinal = "fo-" + l97BackOutStages[len(l97BackOutStages)-1] + "-"

// l97EnableSecretFor is the enable secret the harness types on a platform: the one the device has at that point of the
// plan. EOS has none until setSecret gives it the run's own; IOS XE keeps the lab's startup secret, which L97 never changes
// (its no-secret pass takes it off and puts that same one back).
func l97EnableSecretFor(sel, runSecret string) string {
	if strings.HasPrefix(sel, "iosxe") {
		return labcreds.BreakglassPassword // the same value as harness_test.go's breakglassPassword
	}
	return runSecret
}

// l97EOldIDs are the e-* cells of the console block pasted stage by stage on the OLD enable list: break-glass at every
// stopping point in all three states (l97EStrict says which must reach configuration mode). The claim they carry: at no
// stopping point is break-glass worse off on the console than before the paste.
func l97EOldIDs() []string {
	var ids []string
	for _, st := range l97BsStages {
		for _, state := range []string{"stopped", "up", "error"} {
			ids = append(ids, "e-"+st+"-"+state)
		}
	}
	return ids
}

// l97NoSecretLists are the enable lists IOS XE is measured under with its enable secret removed, in order: no enable
// line at all, that with the whole B block on (partway through a new install: defB, the level-1 account on the console
// with port49d stopped only), the old list (`group port49 enable`), the new list (`group port49`) and the new list with
// the whole B block.
var l97NoSecretLists = []string{"def", "defB", "old", "new", "newB"}

// l97XENoSecretIDs are the s-* cells of that pass: on the console break-glass (bg) and the level-1 account (low), and over
// SSH the level-1 account (ssh), with port49d stopped; and, under the list with no enable line, where `enable` is not
// sent to port49, with port49d up as well (console only).
func l97XENoSecretIDs() []string {
	var ids []string
	for _, l := range l97NoSecretLists {
		if l == "defB" {
			ids = append(ids, "s-defB-low-stopped")
			continue
		}
		ids = append(ids, "s-"+l+"-bg-stopped", "s-"+l+"-low-stopped", "s-"+l+"-ssh-stopped")
		if l == "def" {
			ids = append(ids, "s-def-bg-up", "s-def-low-up")
		}
	}
	return ids
}

// l97RemedyIDs are the rm-* cells: with the enable secret set again and the enable line off, the level-1 account on the
// console with port49d stopped types a wrong secret (must be refused), the right one (must raise) and an empty answer
// (must be refused), and the wrong one once more with port49d up, proved on both sides. They show whether setting a secret
// closes the console on a device with no enable line.
func l97RemedyIDs() []string {
	return []string{"rm-wrong-stopped", "rm-right-stopped", "rm-empty-stopped", "rm-wrong-up"}
}

// l97TypedKind is what a cell types at the password prompt: "wrong", "right" or "empty".
func l97TypedKind(id string) string {
	switch {
	case strings.HasPrefix(id, "k-xe-right"), strings.HasPrefix(id, "rm-right"):
		return "right"
	case strings.HasPrefix(id, "rm-empty"), strings.HasPrefix(id, "k-empty"):
		return "empty"
	}
	return "wrong"
}

// gradeL97Remedy grades an rm-* cell. Any outcome other than the expected one is a FAIL that says a secret does not close it.
func gradeL97Remedy(o l96Obs, c l96Cell) l96Cell {
	fail := func(how string) l96Cell {
		c.Outcome, c.How = "FAIL", "a secret does not close it: "+how
		return c
	}
	if !o.Session {
		c.Outcome, c.Why = l96NotMeasured, "no_session"
		return c
	}
	nm := func(why string) l96Cell {
		c.Outcome, c.Why = l96NotMeasured, why
		return c
	}
	kind := l97TypedKind(o.ID)
	cls := l97Class(o)
	if kind == "right" {
		switch cls {
		case "accepted_empty_answer":
			// The class name is the EOS one: a raised `enable` that asked for a password. Here that is the right secret taken.
			c.Outcome, c.How = "PASS", "the right secret raised `enable` for the level-1 account"
			return c
		case "opened_without_password":
			return fail("`enable` raised the level-1 account and the secret was never asked for")
		case "asked_and_refused", "refused_without_asking":
			// That console is closed: the words are about the secret being unusable, not about closing.
			c.Outcome, c.How = "FAIL", l97RightRefusedWords
			return c
		}
		return nm("enable_outcome_unclear")
	}
	words := "an empty answer"
	if kind == "wrong" {
		words = "a wrong secret"
	}
	switch cls {
	case "asked_and_refused", "refused_without_asking":
		// The level and configuration mode are read again after every enable: with neither read, a refusal is not shown.
		if o.Level < 0 && o.Config == "not_tried" {
			return nm("level_not_read")
		}
		if bad := l97PrivilegedAfterRefusal(o); bad != "" {
			return fail("`enable` was refused but the session is " + bad)
		}
		c.Outcome, c.How = "PASS", "`enable` refused "+words+" for the level-1 account"
		return c
	case "opened_without_password":
		return fail("`enable` reached privileged mode and asked for no password")
	case "accepted_empty_answer":
		return fail("`enable` took " + words)
	}
	// A timeout, an unknown answer or anything else the harness cannot classify is not a finding.
	return nm("enable_outcome_unclear")
}

// l97RemedyHolds is true when every rm-* cell ran and passed: a secret closes the console on a device with no enable line.
func l97RemedyHolds(obs []l96Obs, cells []l96Cell) bool {
	for _, id := range l97RemedyIDs() {
		ok := false
		for i, o := range obs {
			if o.ID == id && i < len(cells) && cells[i].Outcome == "PASS" {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// l97RightRefusedWords is what the rm-right cell says when the right secret was refused.
const l97RightRefusedWords = "the right secret was refused, so `enable` can't be used on this console"

// l97RemedyRefusedRight is true when rm-right-stopped is a FAIL because the right secret was refused.
func l97RemedyRefusedRight(obs []l96Obs, cells []l96Cell) bool {
	for i, o := range obs {
		if o.ID == "rm-right-stopped" && i < len(cells) && cells[i].Outcome == "FAIL" && cells[i].How == l97RightRefusedWords {
			return true
		}
	}
	return false
}

// l97RemedyFailed names the rm-* cells that are a FAIL and mean a secret does not close the console: every FAIL but a
// refused right secret, which means the console is closed.
func l97RemedyFailed(obs []l96Obs, cells []l96Cell) []string {
	var out []string
	for i, o := range obs {
		if strings.HasPrefix(o.ID, "rm-") && i < len(cells) && cells[i].Outcome == "FAIL" && cells[i].How != l97RightRefusedWords {
			out = append(out, o.ID)
		}
	}
	return out
}

// l97NoSecretSummary says in words what each s-* cell of the no-enable-secret pass got, list by list.
func l97NoSecretSummary(obs []l96Obs, cells []l96Cell) string {
	var parts, opened []string
	for i, o := range obs {
		rm := strings.HasPrefix(o.ID, "rm-")
		if !strings.HasPrefix(o.ID, "s-") && !rm {
			continue
		}
		var what string
		switch cells[i].Outcome {
		case "FAIL":
			what = "OPENED (" + cells[i].How + ")"
			if rm {
				what = "NOT CLOSED (" + cells[i].How + ")"
				if cells[i].How == l97RightRefusedWords {
					what = "NOT USABLE (" + cells[i].How + ")" // the console is closed; the secret does not work on it
				}
			}
		case "PASS":
			what = "not opened"
			if rm {
				what = "closed, as expected"
				if l97TypedKind(o.ID) == "right" {
					what = "raised, as expected" // the right secret is meant to open `enable`, not close it
				}
			}
		case "OBSERVED":
			what = "arrived privileged at login, as its account is"
		default:
			what = "not measured (" + cells[i].Why + ")"
		}
		parts = append(parts, o.ID+": "+what)
		if cells[i].Outcome == "FAIL" && !rm {
			opened = append(opened, fmt.Sprintf("%s got in with no enable secret set (%s, %s): %s", l97Who(o), l97ListWords(o.Lines), l97StateWordsFor(o), cells[i].How))
		}
	}
	out := strings.Join(parts, "; ")
	holds := l97RemedyHolds(obs, cells)
	if len(opened) > 0 {
		out += ". Opened: " + strings.Join(opened, "; ") + "."
		if holds {
			out += " An operator needs to set an enable secret first: with one set and no enable line, the level-1 account is refused a wrong secret and an empty answer, and the right one raises (rm-*)."
		}
	}
	// The remedy is recommended only if its cells passed.
	failed, refusedRight := l97RemedyFailed(obs, cells), l97RemedyRefusedRight(obs, cells)
	if refusedRight {
		out += " With the secret set, the right secret was refused (rm-right-stopped), so this note does not recommend setting an enable secret as the remedy."
	}
	if len(failed) > 0 {
		out += " A secret does not close it: " + strings.Join(failed, ", ") + " did not behave as a closed console does, so this note does not recommend setting an enable secret as the remedy."
	} else if !holds && !refusedRight && len(opened) > 0 {
		out += " The remedy was not measured to the end, so this note does not recommend one."
	}
	return out
}

// l97NoSecretNote is the fixed text before the no-secret answer in the note.
const l97NoSecretNote = "Answer, IOS XE with the enable secret taken off (the secret is proved absent before and after each list's cells, the answers not kept; the control is the level-1 account with the secret back: the right one raises, a wrong one is refused). s-def-* is the device with no enable line, s-defB-* the same partway through a new install (the whole console block on) and s-old-* the list shipped until now: each has its own sentence here and does not move the row; s-new-* and s-newB-* do. rm-* is the remedy: with the secret set again and the enable line still off, the level-1 account on the console must be refused a wrong secret and an empty answer and raised by the right one; it moves no row, but the note recommends setting a secret only if every rm-* cell passed: "

// l97VerdictText is the row verdict line of the note. When any s-* cell opened, the line itself carries the warning, so it
// is not read past in the cell list.
func l97VerdictText(g l97Grade, obs []l96Obs) string {
	verdict := "row verdict: " + g.Verdict
	if g.Why != "" {
		verdict += " (" + g.Why + ")"
	}
	if l97EOSELPassed(obs, g.Cells) {
		// Before the summary, which ends in a full stop.
		verdict += "; with an enable password set, EL passed in all three states (k-*)"
	}
	if g.Summary != "" {
		verdict += "; " + g.Summary
	}
	var opened, warnings []string
	for i, o := range obs {
		if strings.HasPrefix(o.ID, "s-") && i < len(g.Cells) && g.Cells[i].Outcome == "FAIL" { // rm-* is the remedy, said below
			opened = append(opened, o.ID)
		}
	}
	if len(opened) > 0 {
		w := "WARNING: with no enable secret set, the console or SSH opened in: " + strings.Join(opened, ", ") + "."
		if l97RemedyHolds(obs, g.Cells) {
			w += " Set an enable secret first."
		}
		warnings = append(warnings, w)
	}
	if l97RemedyRefusedRight(obs, g.Cells) {
		warnings = append(warnings, "WARNING: with a secret set and no enable line, the right secret was refused (rm-right-stopped).")
	}
	if failed := l97RemedyFailed(obs, g.Cells); len(failed) > 0 {
		warnings = append(warnings, "WARNING: a secret does not close it ("+strings.Join(failed, ", ")+").")
	}
	if len(warnings) > 0 {
		// Each warning ends in a full stop: the line before them must not, or the note prints two.
		verdict = strings.TrimSuffix(verdict, ".") + ". " + strings.Join(warnings, " ")
	}
	return verdict
}

// l97EStrict is whether an e-* cell must reach configuration mode. With port49d stopped every one must, and so must the
// whole block (the last stage) in any state. Before the block is whole, with port49d up or answering ERROR, the old list
// leaves break-glass at level 1 because port49 answers the `enable` (L96): there a working console is what is asked.
func l97EStrict(id string) bool {
	parts := strings.Split(strings.TrimPrefix(id, "e-"), "-")
	if len(parts) != 2 {
		return true
	}
	return parts[0] == l97BsStages[len(l97BsStages)-1] || parts[1] == "stopped"
}
