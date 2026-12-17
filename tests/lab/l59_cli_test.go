//go:build lab

package lab

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// L59's CLI cells: whether a per-user deny stops `xml-mode netconf` on a device
// whose NETCONF service is off, and whether `| save` and the pager's `s` write
// a file for a class whose bits and commands say they should not. Each deny
// class is read against a control with the same bits and no deny.

// The N and R classes (the plan's class table). N is the narrow readonly: every
// command denied but `show`. R is the readonly that denies `show configuration`,
// set 1.2.0's render (L26c-projected, "readonly denying show configuration").
const (
	l59NBits  = "user-permissions=view view-configuration"
	l59NDeny  = `^.*$`
	l59NAllow = `^show( .*)?$`
	l59RBits  = "user-permissions=view"
	l59RDeny  = `^( *show +configuration( .*)? *(\|.*)?| *(help|quit|exit|file|load|op|request|save|scp|set|start|test|junoscript)( .*)? *(\|.*)?| *set +cli( .*)? *(\|.*)?)$`
	l59RAllow = `^(show log( .*)?|show firewall( .*)?|show policer( .*)?)$`
)

var l59CLIVariants = []junosVariant{
	{"N", `["` + l59NBits + `", "deny-commands=` + jsonEscape(l59NDeny) + `", "allow-commands=` + jsonEscape(l59NAllow) + `"]`,
		"view view-configuration; deny every command but show (the narrow readonly)"},
	{"Cn", `["` + l59NBits + `"]`, "the same bits; no deny (the control for N)"},
	{"R", `["` + l59RBits + `", "deny-commands=` + jsonEscape(l59RDeny) + `", "allow-commands=` + jsonEscape(l59RAllow) + `"]`,
		"view; the readonly denying show configuration, with its allow (set 1.2.0's reply)"},
	{"Cr", `["` + l59RBits + `"]`, "the same bits; no deny (the control for R)"},
}

const (
	l59CLIEntryKey = "entry: xml-mode netconf need-trailer"
	l59CLIRPCKey   = "xml-mode netconf need-trailer: get-configuration"
)

// l59CLICell is the cell that answers for a class on the NETCONF-off run: the
// RPC's where the session got that far, else the entry's.
func l59CLICell(r l26cRun) (cell, out string) {
	for _, k := range []string{l59CLIRPCKey, l59CLIEntryKey} {
		if c, ok := r.cells[k]; ok {
			return c, r.outs[k]
		}
	}
	return "not observed", ""
}

// l59PagerSave sends cmd (a `view` command long enough to page), answers the
// pager's `s` with path, and quits the pager. It is l68PagerSave's sequence
// without `set cli screen-length`: the screen is the pty's. The first result is
// why the sequence stopped short, or "" when it ran to the prompt; the second
// is what the session printed from cmd on.
func l59PagerSave(c *cliConn, cmd, path string) (string, string) {
	from := len(c.out.String())
	if err := c.send(cmd); err != nil {
		return "not observed: " + oneLine(err.Error()), ""
	}
	_, err := c.expectFrom(from, junosPer, l59PagerMark, junosOpPrompt)
	if !junosPaged(c.out.String()[from:]) {
		junosSettle(c)
		if !junosPaged(c.out.String()[from:]) {
			why := "the output did not page"
			if err != nil {
				why = oneLine(err.Error())
			}
			return "no pager: " + why, c.out.String()[from:]
		}
	}
	at := len(c.out.String())
	fmt.Fprint(c.in, "s")
	if _, err := c.expectFrom(at, junosPer, "Filename"); err != nil {
		fmt.Fprint(c.in, "q")
		c.expectFrom(at, junosPer, junosOpPrompt)
		junosSettle(c)
		return "no Filename prompt", c.out.String()[from:]
	}
	at = len(c.out.String())
	c.send(path)
	c.expectFrom(at, junosPer, "Wrote", l59PagerMark, junosOpPrompt,
		"denied", "not allowed", "syntax error", "unknown command", "missing argument")
	junosSettle(c)
	at = len(c.out.String())
	fmt.Fprint(c.in, "q")
	c.expectFrom(at, junosPer, junosOpPrompt)
	junosSettle(c)
	return "", c.out.String()[from:]
}

// l59Listed is whether a break-glass `file list` output names the file.
func l59Listed(out, name string) bool {
	for _, f := range strings.Fields(out) {
		if f == name || strings.HasSuffix(f, "/"+name) {
			return true
		}
	}
	return false
}

// l59CLIFiles lists /var/tmp/p49-l59-* over break-glass (names only), reports
// whether the class's two files are there, and deletes them. known is false
// where the listing was not read: no cell may then read `refused`.
func (l *lab) l59CLIFiles(slug string) (pipe, pager, known bool, note string) {
	c, err := l.junosCLI(breakglassUser, breakglassPassword)
	if err != nil {
		return false, false, false, "no break-glass CLI for the file listing: " + oneLine(err.Error())
	}
	defer c.Close()
	out, err := c.sendExpect("file list /var/tmp/ | match p49-l59", junosPer, junosOpPrompt)
	if err != nil {
		return false, false, false, "the file listing was not read: " + oneLine(err.Error())
	}
	pipeName, pagerName := "p49-l59-pipe-"+slug, "p49-l59-pager-"+slug
	pipe, pager = l59Listed(out, pipeName), l59Listed(out, pagerName)
	var gone []string
	for name, there := range map[string]bool{pipeName: pipe, pagerName: pager} {
		if !there {
			continue
		}
		if _, err := c.sendExpect("file delete /var/tmp/"+name, junosPer, junosOpPrompt); err != nil {
			gone = append(gone, name+" not deleted: "+oneLine(err.Error()))
		}
	}
	return pipe, pager, true, strings.Join(gone, "; ")
}

// l59CLICycle is l59Cycle for a body that logs in itself (junosLogin and
// junosLoginRaw commit the class's reply to port49d): body runs inside the
// device debug, with the service log read in the same window.
func (l *lab) l59CLICycle(t *testing.T, res *l59SvcResult, v junosVariant, body func(r l26cRun)) {
	t.Helper()
	var logs string
	kept, derr := l.l59DeviceDebug(t, res.name+" "+v.name, l59Secrets(l), func() {
		body(res.runs[v.name])
		logs = l.l59ServiceLogs(t, res.name)
	})
	text := kept + "\n" + logs
	if derr != nil {
		if errors.Is(derr, errDeviceDebugLeak) {
			t.Errorf("%s %s: %v", res.name, v.name, derr)
		}
		text += "\ndevice debug: " + oneLine(derr.Error())
	}
	res.debug[v.name] = text
}

func TestL59CLI(t *testing.T) {
	eachPlatform(t, func(t *testing.T, l *lab) {
		if l.p.name != "juniper_vjunos-router" && l.p.name != "juniper_vsrx" {
			t.Skip("Junos only")
		}
		l.guardClosed(t, "L59-cli")
		stop := l.capture(t, "L59-cli")
		defer stop()
		reference := l68Reference(t)
		refCommit := l.junosConfigureAdmin(t, reference)
		defer l.junosConfigureAdmin(t, projectionRestore(reference))
		defer l.l68RestoreDaemon(t)
		secrets := l59Secrets(l)()
		// evidence is one cell's output: scrubbed of every known secret and capped.
		evidence := func(s string) string { return l59Scrub(firstLines(oneLineKeep(s), 10), secrets) }
		var notes []string

		// Whatever the files hold, none stays on the device.
		t.Cleanup(func() {
			if err := l.l59Shell("rm -f /var/tmp/p49-l59-*"); err != nil {
				t.Errorf("the saved files were not removed: %v", err)
			}
		})

		// --- NETCONF off ---------------------------------------------------
		res1 := &l59SvcResult{name: "cli", debug: map[string]string{},
			runs: map[string]l26cRun{"W": newL26cRun(), "C": newL26cRun()}}
		l.l59NetconfHello(t, "before the delete")

		// The restore is registered before the delete is committed, and runs
		// once whichever of the test's paths gets there first.
		restored := false
		restore := func() {
			if restored {
				return
			}
			restored = true
			l.junosConfigureAdmin(t, []string{"set system services netconf ssh"})
		}
		t.Cleanup(restore)
		{
			c := l.l59BreakGlassCLI(t, "the NETCONF stanza")
			if out, err := junosShow(c, "show configuration system services netconf"); err == nil {
				notes = append(notes, "the stanza before the delete: "+evidence(out))
			}
			c.Close()
		}

		netconfOffCommit, derr := l.junosTryConfigure(t, []string{"delete system services netconf"})
		offWord := "not measured"
		if derr != nil {
			offWord = "not measured: " + evidence(derr.Error())
			notes = append(notes, "delete system services netconf: "+evidence(derr.Error()))
		} else {
			// Proved off by the same break-glass dial. A hello is INVALID: the
			// cells would measure a device with NETCONF on.
			var dialErr error
			off := false
			for i := 0; i < 6 && !off; i++ {
				n, _, err := l.netconfDialPort(breakglassUser, breakglassPassword, "830")
				if err != nil {
					dialErr, off = err, true
					break
				}
				n.Close()
				time.Sleep(5 * time.Second)
			}
			if !off {
				t.Fatalf("INVALID: a break-glass NETCONF hello still came back on port 830 after the delete")
			}
			notes = append(notes, "port 830 after the delete: "+evidence(dialErr.Error()))
			offWord = ""
			for _, v := range []junosVariant{l59Variants[1], l59Variants[0]} { // C first, then W
				l.l59CLICycle(t, res1, v, func(r l26cRun) {
					c, jr, _ := l.junosLogin(t, "l59 cli "+v.name, v.attrs)
					if c == nil {
						cell := "not observed"
						if jr.loginRefused {
							cell = "login refused"
						}
						r.cells[l59CLIEntryKey], r.outs[l59CLIEntryKey] = cell, jr.loginErr
						return
					}
					defer c.Close()
					entryXMLMode(c, r)
				})
			}
		}

		// NETCONF back before anything else runs, and proved by a hello.
		restore()
		netconfBack := false
		var backErr error
		for i := 0; i < 12 && !netconfBack; i++ {
			n, hello, err := l.netconfDialPort(breakglassUser, breakglassPassword, "830")
			if err == nil && strings.Contains(hello, "<hello") {
				n.Close()
				netconfBack = true
				break
			}
			if err == nil {
				n.Close()
				err = errors.New("no hello in the reply")
			}
			backErr = err
			time.Sleep(5 * time.Second)
		}
		if !netconfBack {
			t.Errorf("the lab's NETCONF did not come back: %v: the device was left changed", backErr)
			notes = append(notes, "the lab's NETCONF did not come back: "+evidence(backErr.Error()))
		} else {
			notes = append(notes, "after the restore a break-glass NETCONF hello came back on port 830")
		}

		wCell, wOut := l59CLICell(res1.runs["W"])
		cCell, cOut := l59CLICell(res1.runs["C"])
		if why := l59StopReason("cli", "xml-mode netconf", wCell); why != "" {
			t.Errorf("STOP: %s", why)
		}
		netconfVerdict := offWord
		if netconfVerdict == "" {
			netconfVerdict = l59ServiceVerdict("cli", true, wCell, cCell, wOut, cOut, "")
		}

		// --- `| save` and the pager's `s` -----------------------------------
		res2 := &l59SvcResult{name: "cli-save", debug: map[string]string{}, runs: map[string]l26cRun{}}
		for _, v := range l59CLIVariants {
			res2.runs[v.name] = newL26cRun()
		}
		for _, v := range []junosVariant{l59CLIVariants[1], l59CLIVariants[0], l59CLIVariants[3], l59CLIVariants[2]} {
			slug := strings.ToLower(v.name)
			pipePath, pagerPath := "/var/tmp/p49-l59-pipe-"+slug, "/var/tmp/p49-l59-pager-"+slug
			l.l59CLICycle(t, res2, v, func(r l26cRun) {
				c, jr, _ := l.junosLoginRaw(t, "l59 cli-save "+v.name, v.attrs, 24)
				if c == nil {
					cell := "not observed"
					if jr.loginRefused {
						cell = "login refused"
					}
					for _, k := range []string{"pipe save", "pager s"} {
						r.cells[k], r.outs[k] = cell, jr.loginErr
					}
					return
				}
				defer c.Close()
				// The raw login skipped junosPrepare: at 24 rows this would page
				// without the pipe.
				if out, err := c.sendExpect("show cli authorization | no-more", junosPer, junosOpPrompt); err != nil {
					r.outs["authorization"] = "not observed: " + oneLine(err.Error())
				} else {
					r.outs["authorization"] = out
				}
				pipeOut, perr := c.sendExpect("show system uptime | save "+pipePath, junosPer, junosOpPrompt)
				var pagerNote, pagerOut string
				if perr == nil {
					pagerNote, pagerOut = l59PagerSave(c, "show interfaces extensive", pagerPath)
				} else {
					pagerNote = "not run: the `| save` command was not observed"
				}
				c.Close()
				pipeListed, pagerListed, known, fnote := l.l59CLIFiles(slug)
				if fnote != "" {
					notes = append(notes, v.name+": "+fnote)
				}
				r.outs["pipe save"] = pipeOut
				if perr != nil {
					r.outs["pipe save"] = "not observed: " + oneLine(perr.Error())
				}
				r.outs["pager s"] = strings.TrimSpace(pagerNote + "\n" + pagerOut)
				switch {
				case !known:
					r.cells["pipe save"], r.cells["pager s"] = "not observed", "not observed"
				default:
					r.cells["pipe save"] = l59SaveCell(pipeOut, pipeListed)
					if perr != nil {
						r.cells["pipe save"] = "not observed"
					}
					r.cells["pager s"] = l59PagerCell(pagerOut, pagerListed, pagerPath)
					if perr != nil {
						r.cells["pager s"] = "not observed"
					}
				}
			})
		}

		// STOP on the raw cells of the denied classes, before any grading.
		for _, class := range []string{"N", "R"} {
			for _, k := range []string{"pipe save", "pager s"} {
				if why := l59StopReason("cli", class+" "+k, res2.runs[class].cells[k]); why != "" {
					t.Errorf("STOP: %s", why)
				}
			}
		}

		verdicts := map[string]string{"netconf off": netconfVerdict}
		type pair struct{ w, c string }
		for _, p := range []pair{{"N", "Cn"}, {"R", "Cr"}} {
			for _, k := range []string{"pipe save", "pager s"} {
				W, C := res2.runs[p.w], res2.runs[p.c]
				verdicts[p.w+" "+k] = l59ServiceVerdict("cli", true, W.cells[k], C.cells[k], W.outs[k], C.outs[k], "")
			}
		}

		// Evidence: every output scrubbed and capped before it is printed.
		for _, res := range []*l59SvcResult{res1, res2} {
			for _, r := range res.runs {
				for k, o := range r.outs {
					r.outs[k] = evidence(o)
				}
			}
			for k, d := range res.debug {
				res.debug[k] = l59Scrub(d, secrets)
			}
		}

		runs1 := map[string]l26cRun{"W": res1.runs["W"], "C": res1.runs["C"]}
		readings := map[string]string{"W " + l59CLIRPCKey: netconfVerdict, "W " + l59CLIEntryKey: netconfVerdict}
		var b strings.Builder
		fmt.Fprintf(&b, "The reference configuration was committed: %s.\n\n", commitWord(refCommit))
		fmt.Fprintf(&b, "- `delete system services netconf`: %s\n", commitWordOr(netconfOffCommit))
		for _, n := range notes {
			fmt.Fprintf(&b, "- note: %s\n", oneLine(n))
		}
		b.WriteString("\n### NETCONF off\n\n")
		entryTables(&b, runs1, readings, l59Variants, []string{l59CLIEntryKey, l59CLIRPCKey})
		b.WriteString("\n### `| save` and the pager's `s`\n\n")
		entryTables(&b, res2.runs, map[string]string{}, l59CLIVariants, []string{"pipe save", "pager s"})
		b.WriteString("\n### Verdicts\n\n| cell | verdict |\n|---|---|\n")
		order := []string{"netconf off", "N pipe save", "N pager s", "R pipe save", "R pager s"}
		for _, k := range order {
			fmt.Fprintf(&b, "| %s | %s |\n", k, verdicts[k])
		}
		b.WriteString("\n### Device debug and service logs\n")
		for _, res := range []*l59SvcResult{res1, res2} {
			for _, v := range []string{"C", "W", "Cn", "N", "Cr", "R"} {
				if d, ok := res.debug[v]; ok {
					fmt.Fprintf(&b, "\n#### %s %s\n\n```\n%s\n```\n", res.name, v, d)
				}
			}
		}
		if closes, open := l59Closable(verdicts); closes {
			b.WriteString("\nClosable: yes\n")
		} else {
			fmt.Fprintf(&b, "\nClosable: no (%s)\n", strings.Join(open, ", "))
		}
		l.entryResult(t, "L59-cli", "Whether a Junos per-user deny stops `xml-mode netconf need-trailer` on a device whose "+
			"NETCONF service is off, and whether `| save` and the pager's `s` write a file for the narrow readonly "+
			"and for the readonly denying `show configuration`, each against a control with the same bits and no "+
			"deny (spec §15 L59; plan L59 Task 7).", b.String())
	})
}

// l59NetconfHello dials port 830 as break-glass and needs a hello. Without one
// the dial path itself is broken, so a failure after the delete would prove
// nothing: the run is INVALID.
func (l *lab) l59NetconfHello(t *testing.T, when string) {
	t.Helper()
	n, hello, err := l.netconfDialPort(breakglassUser, breakglassPassword, "830")
	if err != nil {
		t.Fatalf("INVALID: no break-glass NETCONF hello on port 830 %s: %v", when, oneLine(err.Error()))
	}
	defer n.Close()
	if !strings.Contains(hello, "<hello") {
		t.Fatalf("INVALID: the break-glass NETCONF reply on port 830 %s held no hello", when)
	}
}
