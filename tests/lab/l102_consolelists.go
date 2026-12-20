package lab

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// L102, the console's own lists turned on and off again on an IOS XE router that keeps port49. The files tell an operator how
// to do both, and nobody had done either on a router that already had the file: the lab pasted the lists only together with
// the file (L98), and typed the lines that take them off only while taking port49 off (L98's back-out). This is one cell, T,
// with a note and a command of its own (make lab-l102-console-lists). It is observed: the row says what happened, and names
// what nobody intended.
//
// This file is the pure part: what the cell found, in words. The lab part is l102_consolelists_test.go.

// l102Lists is what cell T found.
type l102Lists struct {
	PortUser string // a port49 user over SSH after the paste (accessChecks): "in", ...
	Before   string // break-glass on the console with the file as it ships and port49d up: "refused", "config", "level1", "unknown"

	// Turning on: the whole file with the twelve lines on, pasted by a port49 user over SSH.
	OnWho               string
	OnLines, OnRefused  int
	OnFirst             string // the first refused line
	OnShown             string // "all", "missing" or "unread": the running config against the file with the lines on
	Warnings            int    // how often the router said `aaa authorization console` was missing
	OnWrong, OnConsole  l98Step
	Typed               int // commands break-glass typed on the console with the lines on
	Acct                l102Acct
	AcctWait            time.Duration // how long after the last command the records were read
	OffLines, OffRefuse int
	OffFirst            string
	OffGone             string // "all", "left" or "unread": the twelve lines gone, and the shipped file still whole
	AfterUp, AfterStop  l98Step
}

// l102Acct is what port49 recorded from the router in the window in which break-glass used only the console.
type l102Acct struct {
	Total      int      // every accounting record from the router
	BreakGlass int      // those that name break-glass
	Control    int      // those that name the port49 user who typed the control `show`
	Decisions  int      // records that name break-glass and are not accounting: port49 was asked to decide
	Who        []string // each user, `rem_addr` and `port` the accounting records carry, once
	From       []string // the `rem_addr` and `port` of break-glass's accounting records, once
}

// Measured says whether the count can be believed: with no accounting record from the router at all, the control's included,
// a zero for break-glass shows nothing (the router may send its accounting late, or the window or the filter may be wrong).
func (a l102Acct) Measured() bool { return a.Total > 0 }

// l102CountAccounting reads port49's records (as the decision log has them) for one router: all its accounting records, those
// of break-glass and of the control user, and break-glass's other records. A record of another device is not counted.
func l102CountAccounting(records []map[string]any, node, breakGlass, control string) l102Acct {
	var a l102Acct
	for _, m := range records {
		dev, _ := m["device"].(map[string]any)
		if dev == nil || dev["name"] != node {
			continue
		}
		sess, _ := m["session"].(map[string]any)
		user, _ := sess["username"].(string)
		rem, _ := sess["rem_addr"].(string)
		port, _ := sess["port"].(string)
		if ev, _ := m["event"].(string); ev != "account" {
			if user == breakGlass {
				a.Decisions++
			}
			continue
		}
		a.Total++
		where := fmt.Sprintf("rem_addr %q port %q", rem, port)
		if w := fmt.Sprintf("user %q %s", user, where); !slices.Contains(a.Who, w) {
			a.Who = append(a.Who, w)
		}
		switch user {
		case breakGlass:
			a.BreakGlass++
			if !slices.Contains(a.From, where) {
				a.From = append(a.From, where)
			}
		case control:
			a.Control++
		}
	}
	return a
}

// l102AcctWords is the count in the note's words.
func l102AcctWords(a l102Acct) string {
	if !a.Measured() {
		return fmt.Sprintf("Accounting: NOT MEASURED. port49 has no accounting record from the router in that time at all, the control's included, so nothing shows whether the console's commands are accounted. Decisions recorded for break-glass: %d", a.Decisions)
	}
	out := fmt.Sprintf("Of %d accounting records from the router in that time, %d name break-glass", a.Total, a.BreakGlass)
	if len(a.From) > 0 {
		out += " (from: " + strings.Join(a.From, "; ") + ")"
	}
	out += fmt.Sprintf(" and %d the port49 user; all of them: %s. Decisions recorded for break-glass: %d", a.Control, strings.Join(a.Who, "; "), a.Decisions)
	return out
}

// l102StepShort is a console login in a few words.
func l102StepShort(s l98Step) string {
	switch s.Result {
	case "in":
		return fmt.Sprintf("in at level %d", s.Level)
	case "":
		return "not tried"
	}
	return s.Result
}

// l102ListsRow is the cell's sentence, and what in it nobody intended. Expected: the file as it ships refuses break-glass on
// the console while port49d is up; with the lines on the console takes break-glass at level 15 and refuses a wrong password;
// with them off again it refuses break-glass while port49d is up and takes it at level 15 once port49d is stopped.
func l102ListsRow(r l102Lists) (how string, unexpected []string) {
	var parts []string
	parts = append(parts, "With the file as it ships and port49d up, break-glass on the console: "+strings.ReplaceAll(r.Before, "_", " "))
	if r.Before != "refused" && r.Before != "unknown" && r.Before != "" {
		unexpected = append(unexpected, "break-glass got in on the console with the lines off and port49d up")
	}
	if r.OnLines == 0 {
		parts = append(parts, "The lines were not turned on: "+orDefault(r.OnFirst, "no port49 session could paste them"))
		return strings.Join(parts, ". ") + ".", unexpected
	}
	on := fmt.Sprintf("Turned on by %s, who pasted the whole file again with the twelve lines on: %d lines, %d refused", r.OnWho, r.OnLines, r.OnRefused)
	if r.OnRefused > 0 {
		on += " (the first: `" + r.OnFirst + "`)"
		unexpected = append(unexpected, "a line was refused while the lists were turned on")
	}
	on += fmt.Sprintf("; the running config shows them: %s; the router said %d times that `aaa authorization console` was missing", r.OnShown, r.Warnings)
	if r.OnShown == "missing" {
		unexpected = append(unexpected, "the running config lacks lines of the file with the lists on")
	}
	parts = append(parts, on)
	con := "With the lines on and port49d up, on the console: a wrong password " + l102StepShort(r.OnWrong) + ", break-glass " + l102StepShort(r.OnConsole)
	if r.OnWrong.Result == "in" {
		unexpected = append(unexpected, "a wrong password got in on the console with the lines on")
	}
	if r.OnConsole.Result == "refused" || r.OnConsole.Result == "in" && r.OnConsole.Level != 15 {
		unexpected = append(unexpected, "break-glass did not get level 15 on the console with the lines on")
	}
	parts = append(parts, con)
	if r.OnConsole.Result == "in" {
		parts = append(parts, fmt.Sprintf("Break-glass typed %d commands there, and the port49 user one `show` over SSH as a control; port49's records were read %s after the last command. %s",
			r.Typed, r.AcctWait.Round(time.Second), l102AcctWords(r.Acct)))
		if r.Acct.Decisions > 0 {
			unexpected = append(unexpected, "port49 was asked to decide for break-glass on the console with the lines on")
		}
	}
	if r.OffLines == 0 {
		parts = append(parts, "The lines were not turned off again: "+orDefault(r.OffFirst, "no port49 session could type them"))
		unexpected = append(unexpected, "the lists were left on")
		return strings.Join(parts, ". ") + ".", unexpected
	}
	off := fmt.Sprintf("Turned off again with the file's lines: %d typed, %d refused", r.OffLines, r.OffRefuse)
	if r.OffRefuse > 0 {
		off += " (the first: `" + r.OffFirst + "`)"
		unexpected = append(unexpected, "a line that turns the lists off was refused")
	}
	off += "; the twelve lines gone and the shipped file still whole: " + r.OffGone
	if r.OffGone == "left" {
		unexpected = append(unexpected, "after turning off, the running config is not the shipped file's")
	}
	parts = append(parts, off)
	parts = append(parts, "After that, break-glass on the console: with port49d up "+l102StepShort(r.AfterUp)+", with port49d stopped "+l102StepShort(r.AfterStop))
	if r.AfterUp.Result == "in" {
		unexpected = append(unexpected, "break-glass got in on the console with the lines off again and port49d up")
	}
	if r.AfterStop.Result == "refused" || r.AfterStop.Result == "in" && r.AfterStop.Level != 15 {
		unexpected = append(unexpected, "with port49d stopped break-glass did not get level 15 on the console with the lines off")
	}
	return strings.Join(parts, ". ") + ".", unexpected
}
