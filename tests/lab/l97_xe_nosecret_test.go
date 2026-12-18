//go:build lab

package lab

import (
	"fmt"
	"strings"
	"time"
)

// IOS XE with no enable secret. Every other IOS XE cell of L97 assumes the lab's secret (iosxe-startup.cfg). This pass
// takes the secret off, proves it gone (a yes or no: the answer holds a hash and is never kept), and measures what the
// level-1 account and break-glass get from `enable` on the console and over SSH under four enable lists: none at all, the
// old list, the new list, and the new list with the whole B block. The secret is put back and proved back before the
// control cells, and again in teardown.

// l97XESecretShown reads the running config for an enable secret or password line. ok is false when the answer was not
// one (no hostname line, or the read failed).
func (x *l96Env) l97XESecretShown() (shown, ok bool) {
	var raw string
	err := x.admin(func(c *cliConn) error {
		var rerr error
		raw, rerr = x.readCmd(c, "show running-config | include ^(hostname|enable)")
		return rerr
	})
	if err != nil {
		return false, false
	}
	absent, why := l97SecretAbsent(raw)
	switch {
	case absent:
		return false, true
	case why == "enable_secret_present":
		return true, true
	}
	return false, false
}

// l97XESecretOff takes the enable secret off and proves it is gone. teardown puts it back (secretSet).
func (x *l96Env) l97XESecretOff() (absent bool, why string) {
	x.secretSet = true // before the push: a push that fails halfway is still put back
	err := x.admin(func(c *cliConn) error {
		if err := x.push(c, "no enable secret"); err != nil {
			return err
		}
		if err := x.push(c, "no enable password"); err != nil && !strings.Contains(err.Error(), "was refused") {
			return err
		}
		return nil
	})
	if err != nil {
		x.haltRun("admin_path_lost", err)
		return false, "admin_path_lost"
	}
	shown, ok := x.l97XESecretShown()
	switch {
	case !ok:
		why = "readback_not_an_answer"
	case shown:
		why = "enable_secret_present"
	}
	x.n.fact(fmt.Sprintf("s0: the enable secret was taken off and the running config read for one, the answer not kept: no enable secret or password line and a hostname line present: %v%s.", why == "", orWhy(why)))
	return why == "", why
}

// l97XESecretOn puts the lab's secret back and reads it back as there.
func (x *l96Env) l97XESecretOn() bool {
	h, err := l88Type9(breakglassPassword)
	if err == nil {
		err = x.admin(func(c *cliConn) error { return x.push(c, "enable secret 9 "+h) })
	}
	if err != nil {
		x.haltRun("admin_path_lost", fmt.Errorf("putting the enable secret back failed (its words are not kept)"))
		return false
	}
	shown, ok := x.l97XESecretShown()
	x.n.fact(fmt.Sprintf("s0: the enable secret was put back and the running config read for one, the answer not kept: it is there: %v.", ok && shown))
	return ok && shown
}

// l97EnableListOff takes the enable list off the device and reads it back as gone. missing is why the cells cannot be
// graded, "" when the device has no `aaa authentication enable` line. teardown puts the old line back.
func (x *l96Env) l97EnableListOff() (missing string) {
	if x.halt != "" {
		return x.halt
	}
	x.lines = "def" // before the push: a push that fails halfway is still put back
	err := x.admin(func(c *cliConn) error {
		if err := x.push(c, "no aaa authentication enable default"); err != nil {
			if strings.Contains(err.Error(), "was refused") {
				missing = "enable_list_not_removed"
				_, _ = c.sendExpect("end", 45*time.Second, c.prompt)
				return nil
			}
			return err
		}
		raw, err := x.candidateReadback(c)
		if err != nil {
			return err
		}
		for _, ln := range strings.Split(l96Clean(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "aaa authentication enable") {
				missing = "enable_list_not_removed"
			}
		}
		return nil
	})
	if err != nil {
		x.haltRun("admin_path_lost", err)
		return x.halt
	}
	return missing
}

// l97NoSecretList puts one of l97NoSecretLists on the device. lines is the label its cells carry.
func (x *l96Env) l97NoSecretList(l string) (lines, missing string) {
	switch l {
	case "def":
		return "def", x.l97EnableListOff()
	case "defB":
		// Partway through a new install: the enable line is taken off again and read back as absent before the whole
		// console block goes on, so the cell never stands on an assumption.
		if m := x.l97EnableListOff(); m != "" {
			return "def+Bs4", m
		}
		return "def+Bs4", orHalt(x, x.l97Apply("Bs4"))
	case "old":
		if _, _, ok := x.setLines("old"); !ok || !x.shown {
			missing = "enable_line_not_shown"
		}
		return "old", orHalt(x, missing)
	case "new":
		if _, _, ok := x.setLines("new"); !ok || !x.shown {
			missing = "enable_line_not_shown"
		}
		return "new", orHalt(x, missing)
	}
	// newB: the new list and the whole console block on top of it.
	if _, _, ok := x.setLines("new"); !ok || !x.shown {
		missing = "enable_line_not_shown"
	}
	if missing == "" {
		missing = x.l97Apply("Bs4")
	}
	return "new+Bs4", orHalt(x, missing)
}

// l97NoSecretBlocked says why no more cell of the pass may run: the run halted, or a block would not come off. A cell run
// after that would be labelled for a device that still has the block on.
func (x *l96Env) l97NoSecretBlocked() string {
	switch {
	case x.halt != "":
		return x.halt
	case x.undoBad != "":
		return x.undoBad
	}
	return ""
}

func orHalt(x *l96Env, missing string) string {
	if x.halt != "" {
		return x.halt
	}
	return missing
}

// l97XENoSecret is the pass. Its cells are the s-* ids of l97XENoSecretIDs and the control k-xe-*.
func (x *l96Env) l97XENoSecret() []l96Obs {
	if x.halt != "" || x.undoBad != "" {
		return nil
	}
	var cells []l96Obs
	absent, why := x.l97XESecretOff()
	if !absent {
		x.n.fact("s0: the secret could not be proved absent (" + why + "), so the no-secret cells were not run; the secret is put back.")
		x.l97XESecretOn()
		return nil
	}
	for _, l := range l97NoSecretLists {
		label := map[string]string{"def": "def", "defB": "def+Bs4", "old": "old", "new": "new", "newB": "new+Bs4"}[l]
		lines, missing := label, x.l97NoSecretBlocked() // a block that would not come off stops every later list
		if missing == "" {
			lines, missing = x.l97NoSecretList(l)
		}
		var batch []l96Obs
		x.l97NoSecret(func() {
			for _, id := range l97XENoSecretIDs() {
				if !strings.HasPrefix(id, "s-"+l+"-") {
					continue
				}
				state := id[strings.LastIndex(id, "-")+1:]
				var o l96Obs
				switch {
				case missing != "":
					o = x.newObs(id, lines, state, "low", "console")
					o.Missing = missing
				case strings.Contains(id, "-bg-"):
					o = x.cellConsole(id, lines, state, breakglassUser, breakglassPassword, "breakglass")
				case strings.Contains(id, "-ssh-"):
					o = x.cellSSH(id, lines, state, l88DenyUser, x.pw, "low")
				default:
					o = x.cellConsole(id, lines, state, l88DenyUser, x.pw, "low")
				}
				batch = append(batch, o)
			}
		})
		// The secret is still off after the list's cells: only then does each carry the proof.
		shown, ok := x.l97XESecretShown()
		for i := range batch {
			batch[i].NoSecret = ok && !shown
			x.logf("cell %s: session %v arrival %q level %d enable %s (%d prompts) records %v missing %q", batch[i].ID, batch[i].Session, batch[i].Arrival, batch[i].Level, batch[i].Enable, batch[i].Prompts, batch[i].Records, batch[i].Missing)
		}
		cells = append(cells, batch...)
		if x.candidate != "" { // the block (defB, newB) comes off before the next list
			x.l97Revert(x.candidate)
		}
	}
	if x.candidate != "" {
		x.l97Revert(x.candidate)
	}
	// The secret goes back, is proved back, and the control runs with it: the level-1 account typing the right secret must
	// raise, a wrong one must be refused, under the old list with port49d stopped.
	if !x.l97XESecretOn() {
		x.undoBad = "enable_secret_not_restored"
		x.t.Errorf("INVALID: L97 could not put the enable secret back; redeploy the device")
		return cells
	}
	// The remedy: the secret is back (proved above) and the enable line is taken off again and read back as absent. The
	// level-1 account on the console, with port49d stopped, types a wrong secret (must be refused), the right one (must
	// raise) and an empty answer (must be refused); and the wrong one again with port49d up, proved on both sides, since
	// s-def-low-up opened there too. Any other outcome is a FAIL that says a secret does not close it.
	rmMissing := x.l97NoSecretBlocked()
	if rmMissing == "" {
		rmMissing = x.l97EnableListOff()
	}
	for _, id := range l97RemedyIDs() {
		state := id[strings.LastIndex(id, "-")+1:]
		var o l96Obs
		if rmMissing != "" {
			o = x.newObs(id, "def", state, "low", "console")
			o.Missing = rmMissing
		} else {
			o = x.cellConsole(id, "def", state, l88DenyUser, x.pw, "low")
		}
		x.logf("cell %s: session %v arrival %q level %d enable %s (%d prompts) records %v missing %q", o.ID, o.Session, o.Arrival, o.Level, o.Enable, o.Prompts, o.Records, o.Missing)
		cells = append(cells, o)
	}
	if blocked := x.l97NoSecretBlocked(); blocked != "" {
		for _, id := range []string{"k-xe-right-stopped", "k-xe-wrong-stopped"} {
			o := x.newObs(id, "old", "stopped", "low", "console")
			o.Missing = blocked
			cells = append(cells, o)
		}
	} else if _, _, ok := x.setLines("old"); ok && x.shown && x.halt == "" {
		for _, id := range []string{"k-xe-right-stopped", "k-xe-wrong-stopped"} {
			o := x.cellConsole(id, "old", "stopped", l88DenyUser, x.pw, "low")
			o.NoSecret = true
			cells = append(cells, o)
		}
	}
	return cells
}
