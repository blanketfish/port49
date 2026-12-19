//go:build lab

package lab

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const l101OxClaim = "A backup by Oxidized, with the example's Junos role, on a device that has moved to platform set " + l101NewSet +
	": whether it is whole, compared with one made on set 1.0.0 (spec §15 L101)."

// TestL101Oxidized is L101's O cells: the example's Junos role on the old set
// (O0), then on the newer one (O1). O2 (hand-written lines that allow `set
// cli`) and O3 (a model with `| no-more`) run only where O1 is not whole.
func TestL101Oxidized(t *testing.T) {
	l101Start(t, func(r *l101Run) { r.oxidized() })
}

func (r *l101Run) oxidized() {
	defer r.prepare()()
	name := "L101-oxidized"
	stop := r.l.capture(r.t, name)
	defer stop()
	x := &l49Run{t: r.t, l: r.l}
	inCell, measured := "", 0
	// Also where a cell ends the test: the cells before it are worth their note.
	defer func() {
		if measured == 0 {
			return
		}
		if inCell != "" {
			x.say("- **The run stopped in %s**, which was not measured, and neither was any cell after it.", inCell)
		}
		x.say("- **No token in Oxidized's log**:")
		for _, ln := range x.logs {
			x.say("  - %s", ln)
		}
		x.writeNote(r.t, "L101", fmt.Sprintf("%s-%s", name, r.l.p.name), l101OxClaim, r.l.captureLine(r.t))
	}()

	var base, model string
	// backup runs one cell on a stack of its own and returns the configuration
	// Oxidized stored, "" where its run did not succeed.
	backup := func(id, what, state, platform, device, useModel string) (cfg, fault string) {
		inCell = id
		r.t.Run(strings.ToLower(id), func(t *testing.T) {
			r.guard()
			if err := r.device(device); err != nil {
				t.Fatalf("INVALID: the device did not take %s: %s", device, r.scrub(oneLine(err.Error())))
			}
			x.edit = &oxidizedEdit{Model: useModel, Files: func(files map[string]string) error {
				var err error
				if files["policy.yaml"], err = l101OxidizedPolicy(files["policy.yaml"], state, r.l.p.node); err != nil {
					return err
				}
				files["inventory.yaml"], err = l101Inventory(files["inventory.yaml"], r.l.p.node, platform)
				return err
			}}
			if platform == l101Trial {
				x.edit.Script = l101Wrapper
			}
			o := x.startStack(t, true, strings.ToLower(id))
			// finish takes these too, but a cell that ends the test doesn't reach it, and the note is checked for them.
			defer func() { x.secrets = append(x.secrets, o.secrets...) }()
			if model == "" {
				path, err := o.execIn(1, "sh", "-c", "find / -path '*/oxidized/model/junos.rb' 2>/dev/null | head -1")
				if err == nil && path != "" {
					model, err = o.execIn(500, "cat", strings.TrimSpace(path))
				}
				if err != nil || model == "" {
					t.Fatalf("INVALID: Oxidized's junos model was not read: %v", err)
				}
				cmds, exec := l101ModelCommands(model)
				x.say("- **What the `junos` model sends**, read from its text in the image (Junos reports no command to port49): `%s`. "+
					"Each in an SSH channel of its own, without a shell: %s.", strings.Join(cmds, "`, `"), yesNo(exec))
				x.ev.add("model", map[string]any{"commands": cmds, "exec_channel": exec})
			}
			mark, start := r.l.mark(), time.Now()
			if err := wrapperFault(o.runWrapper("15m")); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			status, ended := o.awaitRun(r.l.p.node, start, 5*time.Minute)
			// A denied token would leave Oxidized without a backup, whatever the platform set.
			recs, ok := r.l.settleRecords(mark, func(rs []map[string]any) bool { return l101Redeemed(rs, oxidizedUser) })
			if !ok || !ended {
				t.Fatalf("%s: INVALID, not a measured no: port49d accepted Oxidized's token: %v; Oxidized's run ended: %v", id, ok, ended)
			}
			reply := "no record"
			for _, rec := range recordsFor(qualEvents(recs, "authorize_session", nil), oxidizedUser) {
				reply = l101Reply(rec)
			}
			fault = "status " + status
			form := "not read"
			if status == "success" {
				c, err := o.fetchConfig(r.l.p.node)
				if err != nil {
					t.Fatalf("%s: reading the backup: %v", id, err)
				}
				cfg, fault, form = c, l101BackupFault(c, base), o.form
			}
			// A login of the account's own, after the backup, so neither disturbs the other.
			rights := l101NotObserved
			if user, token, err := o.mintLogin(t, r.l.p.node, "rights for L101"); err != nil {
				rights += ": no token"
			} else if outs, err := r.l.loginWithin(user, token, 60*time.Second, "show cli authorization"); err != nil || len(outs) != 1 {
				rights += ": the login or the command failed"
			} else {
				rights = l101OxRights(outs[0])
			}
			said := "has nothing missing compared with O0"
			if base == "" {
				said = "is the one the others are compared with"
			}
			if fault != "" {
				said = "**has a fault**: " + fault
			}
			if base != "" && cfg != "" {
				if ln := l101BackupExpected(cfg); ln != "" {
					said += " (" + ln + ")"
				}
			}
			if platform == l101Trial {
				said += "; the backup script had the line `" + strings.TrimSpace(l101ModelLine) + "` added, without which it skips the device"
			}
			x.say("- **%s. %s**: the run %s with status `%s`; the backup %s; %d bytes in %d lines (the answer was %s), %s. Lines in each top-level block: %s. Its secrets: %s. The account's `show cli authorization`: %s. port49d's record: %s.", id, what,
				endedWord(ended, 5*time.Minute), status, said, len(cfg), strings.Count(cfg, "\n"), form, l101BackupHidden(cfg), l101Outline(cfg), l101BackupSecrets(cfg), rights, reply)
			x.ev.add(strings.ToLower(id), map[string]any{"status": status, "ended": ended, "config_bytes": len(cfg), "config_lines": strings.Count(cfg, "\n"), "answer_form": form, "hidden": l101BackupHidden(cfg), "outline": l101Outline(cfg), "secrets": l101BackupSecrets(cfg), "rights": rights, "fault": fault, "reply": reply})
			x.finish(o, id)
		})
		if r.t.Failed() {
			r.t.FailNow()
		}
		inCell = ""
		measured++
		return cfg, fault
	}

	var fault string
	if base, fault = backup("O0", "Set 1.0.0, the old classes", l101Old, l101Shipped, l101DevStart, ""); fault != "" {
		r.t.Fatalf("INVALID: the backup on the old set has a fault (%s), so there is nothing to compare with", fault)
	}
	if _, fault = backup("O1", "Set "+l101NewSet+", the new classes", l101New, l101Shipped, l101DevClasses, ""); fault != "" {
		backup("O2", "Set "+l101NewSet+"'s reply by hand, with the two `set cli` commands allowed", l101TrialPolicy, l101Trial, l101DevClasses, "")
		noMore, err := l101ModelNoMore(model)
		if err != nil {
			r.t.Fatalf("INVALID: %v", err)
		}
		backup("O3", "Set "+l101NewSet+", a model with `| no-more` and without `set cli`", l101New, l101Shipped, l101DevClasses, noMore)
	} else {
		x.say("- **O2 and O3** weren't run: they are ways around a backup that lacks something.")
	}
}
