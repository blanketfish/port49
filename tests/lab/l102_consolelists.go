package lab

import (
	"fmt"
	"strings"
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
	Typed               int      // commands break-glass typed on the console with the lines on
	Accounting          int      // port49's accounting records for break-glass in that window
	Decisions           int      // port49's decisions for break-glass in that window
	From                []string // where the accounting records say they came from
	OffLines, OffRefuse int
	OffFirst            string
	OffGone             string // "all", "left" or "unread": the twelve lines gone, and the shipped file still whole
	AfterUp, AfterStop  l98Step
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
		acct := fmt.Sprintf("Break-glass typed %d commands there; port49 recorded %d decisions and %d accounting records for it in that time", r.Typed, r.Decisions, r.Accounting)
		if len(r.From) > 0 {
			acct += " (the accounting records came from: " + strings.Join(r.From, "; ") + ")"
		}
		parts = append(parts, acct)
		if r.Decisions > 0 {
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
