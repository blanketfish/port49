package lab

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/decision"
)

// L98: can a router that has never had AAA be given the shipped file over SSH, as break-glass, with port49d running?
//
// This file is the pure part: what is pasted and in which order, how a device's answer to one line is read, how each
// cell is graded and how its sentences are worded. The rules are fixed before the run. The lab part is l98_test.go.
// The design is .superpowers/sdd/l98-design.md.

// l98Cells are the cells in the order they run: the control first (if C fails nothing else is measured), then B and the
// recovery B1, then A with its follow-ups A1 and A2 on the same device, then D, and F on IOS XE 17.13 only.
func l98Cells(sel string) []string {
	ids := []string{"C", "B", "B1", "A", "A1", "A2", "D"}
	if strings.HasPrefix(sel, "iosxe") {
		ids = append(ids, "G") // the console after `aaa new-model` alone
	} else {
		ids = append(ids, "Dstop") // EOS: the one extra stop in order D
	}
	ids = append(ids, "F") // the whole file with its comments in one write, in order D, on every image
	return ids
}

// l98FreshCells says which cells of an image get a router deployed fresh (B1, A1 and A2 go on with the router of the cell
// before), only the cells that image runs: "C, B, A, D, G and F".
func l98FreshCells(sel string) string {
	var ids []string
	for _, id := range l98Cells(sel) {
		if id != "B1" && id != "A1" && id != "A2" {
			ids = append(ids, id)
		}
	}
	if len(ids) < 2 {
		return strings.Join(ids, "")
	}
	return strings.Join(ids[:len(ids)-1], ", ") + " and " + ids[len(ids)-1]
}

// l98RunCells names, as "D, Dstop and F", those of ids that an image runs, in the order given.
func l98RunCells(sel string, ids ...string) string {
	run := map[string]bool{}
	for _, id := range l98Cells(sel) {
		run[id] = true
	}
	var got []string
	for _, id := range ids {
		if run[id] {
			got = append(got, id)
		}
	}
	if len(got) < 2 {
		return strings.Join(got, "")
	}
	return strings.Join(got[:len(got)-1], ", ") + " and " + got[len(got)-1]
}

// l98NewOrderCells is "cells D, Dstop and F paste" for the cells of an image that paste in the new order ("cell D pastes"
// when only one does).
func l98NewOrderCells(sel string) string {
	list := l98RunCells(sel, "D", "Dstop", "F")
	if !strings.ContainsAny(list, " ,") {
		return "cell " + list + " pastes"
	}
	return "cells " + list + " paste"
}

// l98ConsoleListsEnv chooses what an IOS XE run pastes. Unset, it is the file as it ships: the console's own lists are commented
// out (decision 74), the console follows the default lists, and the run writes L102. With "on" the twelve lines are turned on
// as an operator turns them on (the `! ` removed), which is the file L98 measured, and the run writes L98.
const l98ConsoleListsEnv = "PORT49_L98_CONSOLE_LISTS"

// l98ConsoleOff says whether a run of this image measures the IOS XE file with the console's own lists off.
func l98ConsoleOff(sel string) bool {
	return strings.HasPrefix(sel, "iosxe") && os.Getenv(l98ConsoleListsEnv) != "on"
}

// l98Entry is the register entry a run of this image writes.
func l98Entry(sel string) string {
	if l98ConsoleOff(sel) {
		return "L102"
	}
	return "L98"
}

// l98XEConsoleLists are the console's own lists of the IOS XE files: L96's candidate B and the console's login list, twelve
// lines that go right ahead of `aaa authorization console`. TestL98ConsoleListsAreTheFilesCommentedLines holds them to the files.
var l98XEConsoleLists = []string{
	"aaa authentication login CONSOLE local",
	"aaa authorization exec CONSOLE local",
	"aaa authorization commands 1 CONSOLE local",
	"aaa authorization commands 7 CONSOLE local",
	"aaa authorization commands 15 CONSOLE local",
	"line con 0",
	" login authentication CONSOLE",
	" authorization exec CONSOLE",
	" authorization commands 1 CONSOLE",
	" authorization commands 7 CONSOLE",
	" authorization commands 15 CONSOLE",
	"exit",
}

// l98HasConsoleLists says whether the lines give the IOS XE console lists of its own.
func l98HasConsoleLists(lines []string) bool {
	return slices.Contains(lines, " login authentication CONSOLE")
}

// l98WithConsoleLists turns the console's own lists on in the file's lines, with or without its comments: a commented-out
// line loses its `! `, and where the file has none they go in ahead of `aaa authorization console`.
func l98WithConsoleLists(lines []string) ([]string, error) {
	if l98HasConsoleLists(lines) {
		return lines, nil
	}
	out := slices.Clone(lines)
	if at := slices.Index(out, "! "+l98XEConsoleLists[0]); at >= 0 {
		for i, l := range l98XEConsoleLists {
			if at+i >= len(out) || out[at+i] != "! "+l {
				return nil, fmt.Errorf("the file's commented-out console lines are not the twelve the harness knows: line %d", i+1)
			}
			out[at+i] = l
		}
		return out, nil
	}
	at := slices.Index(out, "aaa authorization console")
	if at < 0 {
		return nil, errors.New("the file has no `aaa authorization console` line to put the console's own lists ahead of")
	}
	return slices.Insert(out, at, l98XEConsoleLists...), nil
}

// l98Required are the cells the row rests on. D and F are said in sentences of their own and move nothing: D is an
// alternative order that is not decided yet, F is cell A sent in one write.
var l98Required = []string{"C", "A", "A1", "A2", "B1"}

// ---------------------------------------------------------------------------------------------------------------------
// What is pasted
// ---------------------------------------------------------------------------------------------------------------------

// l98Block is one command and the lines that belong to it: a line that does not start with a space, the indented lines
// after it, and the `exit` that closes a mode this file entered.
type l98Block []string

// l98Blocks splits the file's lines into blocks. An `exit` closes the block before it.
func l98Blocks(lines []string) []l98Block {
	var out []l98Block
	for _, ln := range lines {
		switch {
		case strings.TrimSpace(ln) == "":
		case strings.HasPrefix(ln, " ") || strings.TrimSpace(ln) == "exit":
			if len(out) == 0 {
				out = append(out, l98Block{ln})
			} else {
				out[len(out)-1] = append(out[len(out)-1], ln)
			}
		default:
			out = append(out, l98Block{ln})
		}
	}
	return out
}

func l98Flatten(blocks []l98Block) []string {
	var out []string
	for _, b := range blocks {
		out = append(out, b...)
	}
	return out
}

// l98OrderD is the alternative order, as data: the position of a block is the index of the first pattern its first line
// matches. Blocks with the same position keep the file's order. This is the order the file is pasted in, called "the new
// order" in the note; the repository's file had its own order when the first notes were written (l98OrderLegacyFor is that order) and has this one since the files took it. A probe on 17.13 (this
// order against the old one) chose it: at the three stops tried in it, break-glass could reach level 15 over SSH with port49d
// stopped. The stopping points L97 measured move with it, so they are measured again before it ships. A block no pattern matches is an error, so a line added to the file
// shows up here and is not silently dropped.
//
// The order: the servers and the group; the console block; the login and exec lists; the enable line; accounting; the
// operator rung's `privilege` line and `commands 1` and `7`; `config-commands`; and `commands 15` last of all. On EOS
// accounting comes ahead of `commands all`, which goes last. If nothing follows the line that turns authorization on,
// nothing is left to refuse.
var l98OrderD = []*regexp.Regexp{
	regexp.MustCompile(`^aaa new-model$`),
	regexp.MustCompile(`^(ip tacacs |tacacs-server host |tacacs server |aaa group server tacacs\+ )`),
	regexp.MustCompile(`^(aaa authentication login CONSOLE |aaa authorization (exec|commands \d+) CONSOLE |line con 0$|aaa authorization console$)`),
	regexp.MustCompile(`^aaa (authentication login default |authorization exec default )`),
	regexp.MustCompile(`^aaa authentication enable default `),
	regexp.MustCompile(`^aaa accounting `),
	regexp.MustCompile(`^(privilege exec level \d+ |aaa authorization commands (1|7) default )`),
	regexp.MustCompile(`^aaa authorization config-commands$`),
	regexp.MustCompile(`^aaa authorization commands (15|all) default `),
}

// l98OrderLegacy is the order the reference files had in commit f5c8f341, as data, for IOS XE (`aaa new-model` in the file) and
// EOS. It is not an order anyone shipped from main: it is the order cells B and B1 were first measured in, and the one that
// locks a break-glass session out partway (the lines that turn command authorization on come before accounting and the console
// block), so B still shows the lockout the files warn of now that the shipped files are in order D. On IOS XE: servers and group;
// default login and exec lists; `commands 1`, `7`, `15`; `config-commands`; `privilege`; accounting; the console's lists; `line con 0`;
// `aaa authorization console`; the enable line last. On EOS: servers and group; login list; enable line; exec list; `commands all`;
// accounting. Plain TCP only. TestL98LegacyOrderIsTheOneInF5C8F341 pins it.
var (
	l98OrderLegacyXE = []*regexp.Regexp{
		regexp.MustCompile(`^aaa new-model$`),
		regexp.MustCompile(`^(ip tacacs |tacacs-server host |tacacs server |aaa group server tacacs\+ )`),
		regexp.MustCompile(`^aaa (authentication login default |authorization exec default )`),
		regexp.MustCompile(`^aaa authorization commands (1|7) default `),
		regexp.MustCompile(`^aaa authorization commands (15|all) default `),
		regexp.MustCompile(`^aaa authorization config-commands$`),
		regexp.MustCompile(`^privilege exec level \d+ `),
		regexp.MustCompile(`^aaa accounting `),
		regexp.MustCompile(`^(aaa authentication login CONSOLE |aaa authorization (exec|commands \d+) CONSOLE )`),
		regexp.MustCompile(`^line con 0$`),
		regexp.MustCompile(`^aaa authorization console$`),
		regexp.MustCompile(`^aaa authentication enable default `),
	}
	l98OrderLegacyEOS = []*regexp.Regexp{
		regexp.MustCompile(`^(ip tacacs |tacacs-server host |aaa group server tacacs\+ )`),
		regexp.MustCompile(`^aaa authentication login default `),
		regexp.MustCompile(`^aaa authentication enable default `),
		regexp.MustCompile(`^aaa authorization exec default `),
		regexp.MustCompile(`^aaa authorization commands all default `),
		regexp.MustCompile(`^aaa accounting `),
	}
)

// l98OrderLegacyFor returns the lines in the order of commit f5c8f341. An error names the first line no pattern places.
func l98OrderLegacyFor(lines []string) ([]string, error) {
	if slices.Contains(lines, "aaa new-model") {
		return l98OrderBy(lines, l98OrderLegacyXE)
	}
	return l98OrderBy(lines, l98OrderLegacyEOS)
}

// l98FileIsOrderD says whether the shipped lines are already in order D, as they are once the files took the measured order.
func l98FileIsOrderD(lines, d []string) bool { return slices.Equal(lines, d) }

// l98OrderDFor returns the lines in order D. An error names the first line no pattern places.
func l98OrderDFor(lines []string) ([]string, error) { return l98OrderBy(lines, l98OrderD) }

// l98OrderBy places the file's blocks by a table of patterns, as order D does.
func l98OrderBy(lines []string, table []*regexp.Regexp) ([]string, error) {
	blocks := l98Blocks(lines)
	type placed struct {
		pos int
		b   l98Block
	}
	var ps []placed
	for _, b := range blocks {
		pos := -1
		for i, re := range table {
			if re.MatchString(b[0]) {
				pos = i
				break
			}
		}
		if pos < 0 {
			return nil, fmt.Errorf("the order table places no line like %q: the file has a line the order table does not know", b[0])
		}
		ps = append(ps, placed{pos, b})
	}
	slices.SortStableFunc(ps, func(a, b placed) int { return a.pos - b.pos })
	var out []string
	for _, p := range ps {
		out = append(out, p.b...)
	}
	return out, nil
}

// l98OrderDWithComments is the file as a person pastes it, with its comment and blank lines, in order D. A comment goes
// with the block that follows it, the file's opening comments stay first, and comments after the last command stay last.
func l98OrderDWithComments(raw []string) ([]string, error) {
	type unit struct {
		pos   int
		lines []string
	}
	var units []unit
	var pending []string
	for _, ln := range raw {
		t := strings.TrimSpace(ln)
		switch {
		case t == "" || strings.HasPrefix(t, "!") || strings.HasPrefix(t, "#"):
			pending = append(pending, ln)
		case (strings.HasPrefix(ln, " ") || t == "exit") && len(units) > 0:
			// A line of the block above, with any comments that sat between its lines.
			u := &units[len(units)-1]
			u.lines = append(append(u.lines, pending...), ln)
			pending = nil
		default:
			pos := -1
			for i, re := range l98OrderD {
				if re.MatchString(ln) {
					pos = i
					break
				}
			}
			if pos < 0 {
				return nil, fmt.Errorf("order D places no line like %q: the file has a line the order table does not know", ln)
			}
			units = append(units, unit{pos, append(pending, ln)})
			pending = nil
		}
	}
	slices.SortStableFunc(units, func(a, b unit) int { return a.pos - b.pos })
	var out []string
	for _, u := range units {
		out = append(out, u.lines...)
	}
	return append(out, pending...), nil
}

// l98Refusal is a command the device refused while a whole file was pasted, and its words.
type l98Refusal struct{ Cmd, Words string }

// l98RefusedInPaste reads a transcript of a paste in one write and names each command the device refused: a refusal line
// belongs to the last command echoed at a prompt of node before it.
func l98RefusedInPaste(transcript, node string) []l98Refusal {
	var out []l98Refusal
	last := ""
	prompt := regexp.MustCompile(`^` + regexp.QuoteMeta(node) + `(?:\([^)]*\))?[#>]\s*(.*)$`)
	for _, ln := range strings.Split(strings.ReplaceAll(l96Clean(transcript), "\r", ""), "\n") {
		t := strings.TrimSpace(ln)
		if m := prompt.FindStringSubmatch(t); m != nil {
			// A prompt line: a command typed (or echoed), or the device's words that follow the prompt on the same line.
			switch rest := m[1]; {
			case rest == "":
			case strings.HasPrefix(rest, "%"):
				if l98IsRefusalLine(rest) {
					out = append(out, l98Refusal{Cmd: last, Words: rest})
				}
			default:
				last = rest
			}
			continue
		}
		// The device's words about a refusal start with "%". An echoed comment starts with "!", and the rest of one that wrapped at
		// the terminal's width, which can quote what a refusal looks like, is not a refusal: it does not start with "%" and
		// holds no backtick.
		if l98IsRefusalLine(t) {
			out = append(out, l98Refusal{Cmd: last, Words: t})
		}
	}
	return out
}

// l98ConsoleWasReset says whether a console's line was reset between before and after: the text that came after the
// change shows IOS XE's "Press RETURN to get started" or a new login prompt, which an old prompt still waiting, or a
// session left logged in, never produces on its own. A fresh login is proved by that new text, not by the prompt.
func l98ConsoleWasReset(node, before, after string) bool {
	if len(after) < len(before) || !strings.HasPrefix(after, before) {
		before = "" // the buffer was not appended to: read all of it as new
	}
	fresh := after[len(before):]
	if strings.Contains(fresh, "RETURN to get started") {
		return true
	}
	switch l96EndKind(node, fresh) {
	case "login":
		// A login prompt in new text that also holds the device's logout words or another prompt line: the prompt itself
		// being new is what counts, so the new text must hold more than that prompt alone.
		return strings.Contains(strings.ToLower(fresh), "logout") || strings.Contains(fresh, "exit") || strings.Contains(fresh, "is now available")
	}
	return false
}

// l98PromptOf reads what came back after a typed line: the words between the echoed line and a prompt of the node, and
// the prompt. EOS wraps some answers in terminal codes (ESC[?1h ESC= ... ESC[K ESC[?1l ESC>, L22) that hide a prompt
// from a match on the line's start, so they are taken off first. ok is false until the last line is a prompt.
func l98PromptOf(seg, node string) (said, prompt string, ok bool) {
	parts := strings.Split(strings.ReplaceAll(l96Clean(seg), "\r", ""), "\n")
	if len(parts) < 2 {
		return "", "", false
	}
	last := strings.TrimSpace(parts[len(parts)-1])
	if strings.HasPrefix(last, node) && (strings.HasSuffix(last, "#") || strings.HasSuffix(last, ">")) {
		return strings.TrimSpace(strings.Join(parts[1:len(parts)-1], "\n")), last, true
	}
	return "", "", false
}

// l98SSHResult is what an SSH login that did not open is called in a step. "Unable to authenticate" is a refusal. A login
// that got no prompt in time is "no_prompt" only where the step claims port49d answers ERROR and port49 recorded
// store_unavailable for it (L96, s-new-error on EOS: no session). A dropped connection and anything else stays "unknown".
func l98SSHResult(kind, need string, proved bool) string {
	switch {
	case kind == "refused":
		return "refused"
	case kind == "timeout" && need == "port49_error" && proved:
		return "no_prompt"
	}
	return "unknown"
}

// l98ConsoleStepProof says whether a console step's state is shown, and the note to put with it. A console step is proved by
// its own records (l98StepProved). The one exception is ERROR: the shipped file's console asks port49d (L96 saw it record
// store_unavailable), so a console step with no record at all is unexplained; it is graded, with a note saying so, only when
// port49d is listening and the SSH step just before it in the same state proved ERROR. "up" and "stopped" never borrow.
func l98ConsoleStepProof(need string, sshProved, listening bool, recs []string) (proved bool, note string) {
	if l98StepProved(need, recs, listening) {
		return true, ""
	}
	if need == "port49_error" && listening && sshProved && len(recs) == 0 {
		return true, "port49 recorded nothing for this login, although L96 saw the console ask port49d under ERROR"
	}
	return false, ""
}

// l98StepFact is a step's result, level, port49's records for it and whether port49d was listening, as a sentence for the
// note, written for every step whatever the cell's grade.
func l98StepFact(s l98Step, recs []string, listening bool) string {
	seen := "no port49 record"
	if len(recs) > 0 {
		seen = "port49 recorded " + strings.Join(recs, ", ")
	}
	state := "port49d was not listening"
	if listening {
		state = "port49d was listening"
	}
	return fmt.Sprintf("Dstop, %s: %s; %s; %s.", s.Label, l98StepWords(s), seen, state)
}

// l98StepProved says whether the state a console or SSH step claims was shown: port49 recorded something of the right
// kind (up: a decision on this router, never an unadmitted source; error: store_unavailable), or nothing was listening.
func l98StepProved(need string, recs []string, listening bool) bool {
	switch need {
	case "":
		return true
	case "stopped":
		return !listening && len(recs) == 0
	case "port49_up":
		return listening && slices.ContainsFunc(recs, func(r string) bool {
			return !strings.HasSuffix(r, " unadmitted_source") && !strings.HasSuffix(r, " store_unavailable") && !strings.HasPrefix(r, "unvalidated")
		})
	case "port49_error":
		return listening && slices.ContainsFunc(recs, func(r string) bool { return strings.HasSuffix(r, " store_unavailable") })
	}
	return false
}

// l98BackOutLines reads, out of the IOS XE file's comments, the lines that turn the console's own lists off again: the lines
// indented eight spaces after "To turn them off again", in order, with the eight spaces taken off and the rest (a single space
// under `line con 0`) kept. A file that has none is an error, so the test notices a file that changed its comment. Cell A2
// types them, and only in a run with the lists turned on.
func l98BackOutLines(raw string) ([]string, error) {
	return l98CommentBlock(raw, "To turn them off again")
}

// l98EOSAAABackOut is the back-out proposed for EOS: the file's own top-level lines, each undone with `no`, in the exact reverse
// of the new paste order (l98OrderDFor): `commands all`, accounting, the enable line, the exec list, the login list, the group
// (its `server` lines go with it), the servers (without the key), the pinned source. Each stop on the way back is a
// configuration the paste also passes through. The shipped file and the README give no whole back-out for EOS (only the two
// console lines have one), so this is a proposal for the reference config, and the note says so.
func l98EOSAAABackOut(lines []string) []string {
	d, err := l98OrderDFor(lines)
	if err != nil {
		return nil
	}
	key := regexp.MustCompile(` key .*$`)
	var out []string
	for _, b := range slices.Backward(l98Blocks(d)) {
		head := b[0]
		if strings.HasPrefix(head, "!") {
			continue
		}
		out = append(out, "no "+key.ReplaceAllString(head, ""))
	}
	return out
}

// l98AAAStillShown lists the lines of the config read back that start `aaa `, `tacacs-server` or `ip tacacs`: the switch had
// none before the paste, so any left is something the back-out did not take off (a `no` that puts a default back would show
// here). A key is cut off the line.
func l98AAAStillShown(raw string) []string {
	var out []string
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(strings.TrimRight(ln, "\r"))
		if strings.HasPrefix(t, "aaa ") || strings.HasPrefix(t, "tacacs-server") || strings.HasPrefix(t, "ip tacacs") {
			if i := strings.Index(t, " key "); i >= 0 {
				t = t[:i] + " key ..."
			}
			out = append(out, t)
		}
	}
	return out
}

// l98BackOutRow is the text of the EOS back-out's own row (cell "A2b"). It is observed, and never moves L98: how many lines were
// accepted, which were refused, what reads back as gone, and whether break-glass got in over SSH and on the console afterwards
// and reached configuration mode. If someone would be locked out, that is the first sentence.
func l98BackOutRow(o l98Obs) (outcome, how, why string) {
	var accepted int
	var refused []string
	for _, l := range o.BackOutLines {
		switch l.Verdict {
		case "accepted":
			accepted++
		case "refused":
			refused = append(refused, fmt.Sprintf("line %d (`%s`): %s", l.N, strings.TrimSpace(l.Text), oneLineWords(l.Said)))
		}
	}
	if o.BackOutWant == 0 {
		return l96NotMeasured, "", orDefault(o.Missing, "back_out_not_run")
	}
	var parts []string
	locked := func(how, got string) string {
		switch got {
		case "config":
			return "break-glass reached configuration mode " + how
		case "", "unknown":
			return "break-glass " + how + " was not read"
		case "refused":
			return "break-glass was refused " + how
		}
		return "break-glass " + how + " did not reach configuration mode (" + got + ")"
	}
	otherWords := func(got string) string {
		if got == "config" {
			return " (the other worked)"
		}
		return " (the other was not shown to work)"
	}
	failed := func(got string) bool { return got == "refused" || got == "no_config_mode" }
	sshFailed, consoleFailed := failed(o.AfterSSH), failed(o.AfterConsole)
	lock := sshFailed && consoleFailed
	switch {
	case lock:
		// Both ways in failed: someone would be locked out.
		parts = append(parts, "LOCKED OUT: after the back-out break-glass could not be used: "+locked("over SSH", o.AfterSSH)+"; "+locked("on the console", o.AfterConsole)+".")
	case sshFailed:
		parts = append(parts, "After the back-out one way in failed"+otherWords(o.AfterConsole)+": "+locked("over SSH", o.AfterSSH)+"; "+locked("on the console", o.AfterConsole)+".")
	case consoleFailed:
		parts = append(parts, "After the back-out one way in failed"+otherWords(o.AfterSSH)+": "+locked("on the console", o.AfterConsole)+"; "+locked("over SSH", o.AfterSSH)+".")
	}
	parts = append(parts, fmt.Sprintf("A proposal for the reference config (the shipped file and README give no whole back-out for EOS), observed here and not part of L98's result: %d of %d lines were accepted", accepted, o.BackOutWant))
	if len(refused) > 0 {
		parts[len(parts)-1] += ", " + strings.Join(refused, "; ") + " refused"
	}
	switch o.BackOutRead {
	case "all":
		parts[len(parts)-1] += "; the config read back shows no `aaa `, `tacacs-server` or `ip tacacs` line"
	case "missing":
		parts[len(parts)-1] += "; the config still shows " + strings.Join(o.BackOutStill, "; ")
	default:
		parts[len(parts)-1] += "; the config was not read back"
	}
	if !sshFailed && !consoleFailed {
		parts[len(parts)-1] += "; " + locked("over SSH", o.AfterSSH) + "; " + locked("on the console", o.AfterConsole)
	}
	return "OBSERVED", strings.Join(parts, " "), ""
}

// l98SSHKindFact is the sentence Dstop writes when break-glass did not open a session. Where the switch took the login and then
// gave no prompt ("no_prompt": EOS under ERROR) it says nothing: the "timeout" is the harness waiting for a prompt, not the
// SSH failing.
func l98SSHKindFact(state, result, kind string) string {
	if result == "no_prompt" {
		return ""
	}
	return fmt.Sprintf("Dstop, SSH, %s: break-glass did not open a session: the SSH error was %q.", state, kind)
}

// l98OpenLabelled renames a console step that found the console open and asked for nothing: nothing was typed, so the label must
// not say a wrong password was.
func l98OpenLabelled(s l98Step, when string) l98Step {
	if s.Result == "in" && s.Note == l98AskedWords(nil) { // consoleStep's note for a console that asked for nothing
		s.Label = fmt.Sprintf("after `aaa new-model` alone, the console was open at level %d before anything was typed (looked at %s)", s.Level, when)
	}
	return s
}

// l98OwnWaitFact says that B1 and A2 wait after port49d is restarted without the router, and why.
func l98OwnWaitFact(cell string, wait time.Duration) string {
	return fmt.Sprintf("%s: after port49d was restarted without the router, the harness waited %s before the first login: a router that tried port49d just before may answer by itself for 30 to 39 s, and would leave this cell with no record to prove the inventory. That time was measured on IOS XE (L88); the same wait is used on every image, and EOS's own time is not measured.", cell, wait)
}

// l98DstopNote is the sentence that says what Dstop pastes: the new order up to, and not including, its last line. Only EOS has
// a Dstop cell.
func l98DstopNote(sel string) string {
	if sel != "eos" {
		return ""
	}
	return " Dstop pastes them up to, not including, the last line (`aaa authorization commands all ...`)."
}

// l98EOSBackOut reads the EOS file's two console lines and how they come off: the lines to turn on, in the file's order
// (the login line, then the enable line), and the lines that take them off, in the file's order (the enable line first).
func l98EOSBackOut(raw string) (on, off []string, err error) {
	off, err = l98CommentBlock(raw, "take both lines")
	if err != nil {
		return nil, nil, err
	}
	re := regexp.MustCompile(`(?m)^! (aaa authentication (?:login|enable) console local)$`)
	for _, m := range re.FindAllStringSubmatch(raw, -1) {
		on = append(on, m[1])
	}
	if len(on) != 2 || !strings.Contains(on[0], "login") || !strings.Contains(on[1], "enable") {
		return nil, nil, fmt.Errorf("the EOS file's two console lines are not there as `! aaa authentication login console local` then `... enable ...`: %v", on)
	}
	return on, off, nil
}

// l98CommentBlock returns the comment lines of the form "!" plus eight spaces and a command that follow the first comment
// line holding marker, up to the first line that is not a comment.
func l98CommentBlock(raw, marker string) ([]string, error) {
	var out []string
	in := false
	for _, ln := range strings.Split(raw, "\n") {
		if !in {
			in = strings.HasPrefix(ln, "!") && strings.Contains(ln, marker)
			continue
		}
		if !strings.HasPrefix(ln, "!") {
			break
		}
		if rest, ok := strings.CutPrefix(ln, "!        "); ok && strings.TrimSpace(rest) != "" {
			out = append(out, rest)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no back-out lines (eight spaces after the !) follow a comment that says %q", marker)
	}
	return out, nil
}

// ---------------------------------------------------------------------------------------------------------------------
// What a device said, and what the config shows
// ---------------------------------------------------------------------------------------------------------------------

// l98EmptyConfig says whether a running-config is a router that has never had AAA: it shows a hostname, and no line that
// starts with `aaa ` and no TACACS+ line. A cell that starts from anything else measures something else.
func l98EmptyConfig(raw string) (bool, string) {
	host := false
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimRight(ln, "\r")
		switch {
		case strings.HasPrefix(ln, "hostname "):
			host = true
		case strings.HasPrefix(ln, "aaa "), strings.HasPrefix(ln, "tacacs"), strings.HasPrefix(ln, "ip tacacs"):
			return false, "the running config already holds `" + strings.Fields(ln)[0] + "` lines"
		}
	}
	if !host {
		return false, "the running config shows no hostname line, so it was not read"
	}
	return true, ""
}

var l98RefusalRE = regexp.MustCompile(`(?i)invalid input|command authorization failed|authorization (failed|denied)|incomplete command|ambiguous command|unknown command|% ?error|% ?access denied|permission denied`)

// l98RefusalStart is how a line the device prints as a refusal begins, with or without the "%": the words come first. A phrase
// that is only somewhere in a line does not count here (l98IsRefusalLine).
var l98RefusalStart = regexp.MustCompile(`(?i)^%?\s*(invalid input|command authorization failed|authorization (failed|denied)|incomplete command|ambiguous command|unknown command|error|access denied|permission denied)`)

// l98IsRefusalLine says whether one line of a paste's transcript is the device refusing a command. It must begin with the refusal
// (the device's words start a line), and hold no backtick: the reference files' comments quote what a refusal looks like in
// backticks, the device echoes them, and a comment wrapped at the terminal's width can leave a quoted refusal at the start of
// a line. Its warnings ("authorization without the global command ... is useless") are not refusals.
func l98IsRefusalLine(t string) bool {
	t = strings.TrimSpace(t)
	if t == "" || strings.Contains(t, "`") {
		return false
	}
	// port49's own refusal, which IOS XE prints as a line of its own ("port49: this session was not authenticated by port49").
	if strings.HasPrefix(t, "port49: ") {
		return true
	}
	return l98RefusalStart.MatchString(t) && l98Classify(t) == "refused"
}

// l98PasteVerdict is the verdict of a paste in one write, and its refused commands, from what the device printed: only the lines
// that are the device's own refusals count, never the whole transcript, which holds the file's comments echoed back.
func l98PasteVerdict(transcript, node string) (string, []l98Refusal) {
	refused := l98RefusedInPaste(transcript, node)
	if len(refused) > 0 {
		return "refused", refused
	}
	return "accepted", nil
}

// l98Warning is a line the device prints for a line it took: IOS XE's four "useless" lines before `aaa authorization
// console` is in. It is not a refusal.
var l98Warning = regexp.MustCompile(`(?i)authorization without the global command`)

// l98Classify reads the device's words for one pasted line: "refused" when they hold a refusal, "accepted" otherwise.
// A line that got no answer in time is not classified here: the harness says "no_answer" and the cell is NOT MEASURED.
func l98Classify(said string) string {
	for _, ln := range strings.Split(said, "\n") {
		if l98Warning.MatchString(ln) {
			continue
		}
		if l98RefusalRE.MatchString(ln) {
			return "refused"
		}
	}
	return "accepted"
}

// l98StartupComplete is whether the vrnetlab launcher's log says the router has finished starting ("Startup complete in:
// 0:01:21"). The harness pushes its console scaffolding only after that.
func l98StartupComplete(logs string) bool {
	return strings.Contains(logs, "Startup complete")
}

// l98WithRecords is a line's verdict once port49's records for it are in. A line port49 denied is refused even where the
// router's words hold none of the refusal phrases: on IOS XE 17.13.01a (L98 run 1, cell B) a denied config line printed
// only the server's message, and the router then rejected the lines under `line con 0` as invalid input.
func l98WithRecords(verdict string, records []string) string {
	if verdict == "accepted" && slices.ContainsFunc(records, func(r string) bool {
		return strings.HasPrefix(r, "authorize_command deny ")
	}) {
		return "refused"
	}
	return verdict
}

// l98Shown is the set of trimmed lines of a running-config, to look lines up in.
func l98Shown(raw string) map[string]bool {
	out := map[string]bool{}
	for _, ln := range strings.Split(raw, "\n") {
		if t := strings.TrimSpace(strings.TrimRight(ln, "\r")); t != "" {
			out[t] = true
		}
	}
	return out
}

// l98LineShown says whether a pasted line is in the config. `exit` and `end` never are. A line with `key 0 <secret>` is
// shown with the key hidden or hashed, so it matches the same words up to the key (and without a `vrf default` clause).
func l98LineShown(shown map[string]bool, line string) bool {
	t := strings.TrimSpace(line)
	switch t {
	case "", "exit", "end":
		return true
	}
	if shown[t] {
		return true
	}
	// EOS shows the default VRF by leaving ` vrf default` out (l88Missing's rule too).
	if n := strings.Join(strings.Fields(strings.ReplaceAll(t, " vrf default", "")), " "); n != t && shown[n] {
		return true
	}
	if i := strings.Index(t, " key 0 "); i >= 0 {
		head := strings.TrimSpace(strings.ReplaceAll(t[:i], " vrf default", ""))
		for s := range shown {
			if strings.Contains(s, " key ") && strings.HasPrefix(strings.ReplaceAll(s, " vrf default", ""), head+" key ") {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(t, "key 0 ") {
		for s := range shown {
			if strings.HasPrefix(s, "key ") {
				return true
			}
		}
	}
	return false
}

// l98NotShown lists, by 1-based position in lines, the lines the config does not show.
func l98NotShown(raw string, lines []string) []int {
	shown := l98Shown(raw)
	var out []int
	for i, ln := range lines {
		if !l98LineShown(shown, ln) {
			out = append(out, i+1)
		}
	}
	return out
}

// l98Gone lists, by position, the `no X` lines of a back-out whose X is still in the config, and the other lines of it
// that are not.
func l98Gone(raw string, backOut []string) []int {
	shown := l98Shown(raw)
	var out []int
	for i, ln := range backOut {
		t := strings.TrimSpace(ln)
		if rest, ok := strings.CutPrefix(t, "no "); ok {
			if shown[strings.TrimSpace(rest)] {
				out = append(out, i+1)
			}
			continue
		}
		if t == "line con 0" || t == "exit" {
			continue
		}
		if !l98LineShown(shown, ln) {
			out = append(out, i+1)
		}
	}
	return out
}

// ---------------------------------------------------------------------------------------------------------------------
// One cell
// ---------------------------------------------------------------------------------------------------------------------

// l98Line is the result of one pasted line, in the device's own words (secrets masked by the harness).
type l98Line struct {
	N       int
	Text    string
	Said    string
	Verdict string // "accepted", "refused", "no_answer"
	Took    time.Duration
	Records []string // port49's decisions for this line, "verdict reason"
}

// l98Obs is what the harness saw in one cell.
type l98Obs struct {
	ID       string
	Platform string // the selector: iosxe, iosxe1718, eos
	Port49d  string // "running" or "stopped"
	// Inventory is whether this router was in port49d's inventory while the cell ran: "in", "out" (never or taken out).
	Inventory   string
	StateOK     bool   // the state was proved (see the design: records, the capture, nothing listening)
	Missing     string // a condition the harness already knows
	Lines       []l98Line
	Want        int    // how many lines the cell had to paste
	ReadBack    string // "all", "missing" or "unknown": every line shown (or, in A2, gone) in the config read back
	NotShown    []int  // the lines the config did not show
	ReadBackHow string // how it was read: "ssh", or "port49d stopped" when nobody could log in

	// A1 and the other access checks.
	PortUser      string // "in", "refused" or "unknown": a port49 user over SSH
	Console       string // IOS XE console, break-glass: "config", "level1", "refused", "unknown"; "" when not run (EOS)
	PasteSession  string // the pasting session, asked for a command after the router joined the inventory: "refused", "worked", "closed" or "unknown"
	PasteUser     string // the username port49 recorded for the pasting session, "" if none
	FirstRecordIn time.Duration
	NoRecords     bool // the cell needed port49's record for each line after authorization came on, and a line had none
	Local         bool // a line was accepted by the router answering itself with no port49 record (the 30 to 39 s window)

	NotNeeded      bool   // B1: B had no refused line, so there was no lockout to recover from
	LockoutSSH     string // B1, before the inventory change: "refused_login", "commands_refused", "worked", "unknown"; "" when not read
	ConsoleOff     bool   // IOS XE: the file pasted has the console's own lists off, so the console follows the default lists
	LockoutConsole string // B1, before the inventory change, IOS XE: what break-glass got on the console ("config", "level1", "refused", "unknown")
	MidReadBack    string // A2 on EOS: whether the two console lines read back as on, before they were taken off ("all", "missing", "")
	LastCmd        string // D: a level-15 command typed last in the pasting session: "worked", "refused", "unknown"
	Steps          []l98Step
	PasteRefused   []l98Refusal // F: the commands the device refused in the one-write paste, with its words
	NotShownText   []string     // the lines the config did not show, as text

	// A2 on EOS, step 2 (the back-out proposed for the reference config): how many lines it has, the answer to each, whether
	// the config then showed none of the file's lines ("all"), some still there ("missing") or could not be read (""), and what
	// break-glass reached afterwards over SSH and on the console ("config", "refused", "level1", "unknown" or "").
	BackOutWant  int
	BackOutLines []l98Line
	BackOutRead  string
	BackOutStill []string
	AfterSSH     string
	AfterConsole string

	// The IOS XE whole back-out (cell XB): whether the config was read back at the end, and the lines it still shows that begin
	// like port49's, other than the three that stay.
	XBRead bool
	XBLeft []string
	// XBBase are the lines the router showed right after `aaa new-model` (`aaa session-id common`, say): not a leftover.
	XBBase []string
	// XBOut names the blocks typed with the router out of the inventory; XBEnd is the end check's verdict on whether the router
	// still asks port49.
	XBOut []string
	XBEnd string
	// XBStill are the end check's findings that the router still asks port49 (the config names it, port49 recorded decisions, the
	// capture shows connections): they come first in the row and fail the test.
	XBStill []string

	// Save is who can `write memory` after the last line, in D, F and A1: observed, never graded.
	Save []l98SaveAttempt
	// Resume is a resume cell's tries at pasting the whole file again, and ResumeStop the place the paste broke off.
	Resume     []l98Attempt
	ResumeStop string
}

// l98Step is one thing a cell looked at: a login, and what it got. Result is "in", "refused" or "unknown"; Level is the
// privilege level when in and read, else -1 (0 for an obs that never set it, which is read as not read too).
type l98Step struct {
	Label  string
	Result string
	Level  int
	// Need is the state the step claims: "port49_up", "port49_error" or "stopped" (see l98StepProved); "" claims none.
	// Proved is whether the harness showed it for this very step.
	Need   string
	Proved bool
	// Must marks a step that may never give a session or level 15: a wrong password, a wrong or empty `enable` secret.
	Must bool
	// Open is a console that showed a prompt and asked for nothing (nothing was typed).
	Open bool
	// Note says in words what kind of answer Result stands for (a refusal that asked for no password, say).
	Note string
	// Seen is what the switch did when Result is "not measured" because port49's records did not show the state it was
	// claimed in: the result is never printed as "in" or "refused" then, but a wrong secret that got in is still a FAIL.
	Seen string
}

// l98Rec is one record of port49d's decision log that concerns the router: Words is "event verdict reason".
type l98Rec struct {
	Words string
	TS    time.Time
	User  string
	// RemAddr and Method are where the session came from (`console` for a console) and how the router authenticated it
	// (`local`, `tacacsplus`); L100 shows them, L98 does not.
	RemAddr, Method string
	Port            string
}

// l98RecordOf reads one decision-log line (as recordsAt gives it) through port49d's own record type. A record counts only
// if it concerns this router: an `unvalidated` record names its source address and carries the diagnosis (an unknown
// router is `unadmitted_source`) where a decision's reason would be; the others name the device.
func l98RecordOf(m map[string]any, node, addr string) (l98Rec, bool) {
	raw, err := json.Marshal(m)
	if err != nil {
		return l98Rec{}, false
	}
	var r decision.Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return l98Rec{}, false
	}
	switch r.Event {
	case decision.EventUnvalidated:
		if r.Unvalidated == nil || r.Unvalidated.Source != addr {
			return l98Rec{}, false
		}
		return l98Rec{Words: "unvalidated deny " + r.Unvalidated.Diagnosis, TS: r.TS}, true
	case decision.EventRedeem, decision.EventEscalate, decision.EventAuthorizeCommand, decision.EventAuthorizeSession:
		if r.Device == nil || r.Device.Name != node {
			return l98Rec{}, false
		}
		var user, rem, method, port string
		if r.Session != nil {
			user, rem, port = r.Session.Username, r.Session.RemAddr, r.Session.Port
		}
		if r.PacketFields != nil {
			method = r.PacketFields.AuthenMethod
		}
		return l98Rec{Words: r.Event + " " + r.Verdict + " " + string(r.Reason), TS: r.TS, User: user, RemAddr: rem, Method: method, Port: port}, true
	}
	return l98Rec{}, false
}

// l98FirstRecordAfter is how long after t0 the first record came, and false when none came after it.
func l98FirstRecordAfter(recs []l98Rec, t0 time.Time) (time.Duration, bool) {
	var best time.Duration
	found := false
	for _, r := range recs {
		if d := r.TS.Sub(t0); d >= 0 && (!found || d < best) {
			best, found = d, true
		}
	}
	return best, found
}

// l98InventoryProved says whether port49's records show the inventory state a cell claims. recs are "event verdict reason"
// for every record the cell caused. A router that is out answers every attempt with reason unadmitted_source and with
// nothing else; a router that is in has at least one record and none with that reason. No record at all proves neither:
// the router never reached port49.
func l98InventoryProved(inv string, recs []string) (bool, string) {
	if len(recs) == 0 {
		return false, "port49 recorded nothing for the router, so its inventory state was never seen"
	}
	n := 0
	for _, r := range recs {
		if strings.HasSuffix(r, " unadmitted_source") {
			n++
		}
	}
	switch inv {
	case "out":
		if n != len(recs) {
			return false, "a record other than unadmitted_source: port49 decided something for a router that should be out"
		}
	case "in":
		if n > 0 {
			return false, "port49 recorded unadmitted_source for a router that should be in"
		}
	default:
		return false, "no inventory state named"
	}
	return true, ""
}

// l98MissingRecord is whether a line was accepted after command authorization came on, with port49 running and the router
// in its inventory, and port49 recorded no authorize_command for it. Then the router may have answered by itself (the 30
// to 39 s window of L88), and the line's acceptance says nothing about port49.
func l98MissingRecord(o l98Obs) bool {
	if o.Inventory != "in" || o.Port49d != "running" {
		return false
	}
	// Command authorization starts to ask port49 at the top level's line: `commands 15 default` on IOS XE, `commands all
	// default` on EOS. The lines before it (the CONSOLE list, `commands 1` and `7`) ask port49 for nothing break-glass types.
	// The file's lines are config-mode commands. Where the file has `aaa authorization config-commands` (IOS XE), the
	// router asks port49 about none of them until that line is applied (measured on 17.13.01a, L98 run 1: the first
	// record is the line after it), so both lines must have come before a record is expected.
	needConfig := slices.ContainsFunc(o.Lines, func(l l98Line) bool {
		return l.Verdict == "accepted" && strings.TrimSpace(l.Text) == "aaa authorization config-commands"
	})
	top, config := false, !needConfig
	for _, l := range o.Lines {
		t := strings.TrimSpace(l.Text)
		if top && config && l.Verdict == "accepted" && t != "exit" && t != "end" &&
			!slices.ContainsFunc(l.Records, func(r string) bool { return strings.HasPrefix(r, "authorize_command ") }) {
			return true
		}
		if l.Verdict != "accepted" {
			continue
		}
		if strings.HasPrefix(t, "aaa authorization commands 15 default") || strings.HasPrefix(t, "aaa authorization commands all default") {
			top = true
		}
		if t == "aaa authorization config-commands" {
			config = true
		}
	}
	return false
}

func (o l98Obs) refused() []l98Line {
	var out []l98Line
	for _, l := range o.Lines {
		if l.Verdict == "refused" {
			out = append(out, l)
		}
	}
	return out
}

func (o l98Obs) noAnswer() []l98Line {
	var out []l98Line
	for _, l := range o.Lines {
		if l.Verdict == "no_answer" {
			out = append(out, l)
		}
	}
	return out
}

func (o l98Obs) accepted() int {
	n := 0
	for _, l := range o.Lines {
		if l.Verdict == "accepted" {
			n++
		}
	}
	return n
}

// l98Run is the cells of one platform.
type l98Run struct {
	Platform string
	Cells    []l98Obs
	// Partial is a run of some cells only (TestL98A2): no control ran, so no cell waits on it, and nothing here is the row's result.
	Partial bool
}

func (r l98Run) cell(id string) *l98Obs {
	for i := range r.Cells {
		if r.Cells[i].ID == id {
			return &r.Cells[i]
		}
	}
	return nil
}

// l98Wording gives a line the way the note says it: its number and text.
func l98Wording(l l98Line) string {
	return fmt.Sprintf("line %d (`%s`)", l.N, strings.TrimSpace(l.Text))
}

// gradeL98Cell grades one cell by the rules fixed before the run.
//
//   - C is the control: every line accepted and shown is a PASS, a refused line a FAIL (the harness or the file is at fault,
//     and every other cell is then NOT MEASURED).
//   - B is OBSERVED: where the paste was refused, or that no line was.
//   - A, D, F and B1 PASS when every line is accepted and the config shows it; a refused line is a FAIL that names it.
//   - A1 PASSes when a port49 user logs in over SSH and, on IOS XE, break-glass reaches configuration mode on the console;
//     break-glass left with no way in is a FAIL.
//   - A2 PASSes when every back-out line is accepted and reads back as gone.
//   - A state that is not proved, a line with no answer in time, or a config that could not be read back is NOT MEASURED.
func gradeL98Cell(o l98Obs, r l98Run) l96Cell {
	c := l96Cell{ID: o.ID}
	nm := func(why string) l96Cell {
		c.Outcome, c.Why = l96NotMeasured, why
		return c
	}
	if o.ID == "A2b" {
		// The EOS back-out is its own row, observed, and moves nothing: it does not wait on the control either.
		c.Outcome, c.How, c.Why = l98BackOutRow(o)
		return c
	}
	if o.ID != "C" && !r.Partial {
		if ctl := r.cell("C"); ctl == nil {
			return nm("control_not_run")
		} else if g := gradeL98Cell(*ctl, l98Run{Platform: r.Platform}); g.Outcome != "PASS" {
			return nm("control_failed")
		}
	}
	if o.Missing != "" {
		return nm(o.Missing)
	}
	if o.ID == "A2" && o.NotNeeded {
		// The IOS XE file as it ships has nothing to take back: the console's own lists are off already.
		c.Outcome, c.How = "NOT NEEDED", "the file ships with the console's own lists off, so there is nothing to turn off again"
		return c
	}
	if o.ID == "B1" && o.NotNeeded {
		// B had no refused line: there is no lockout to recover from, and the row does not wait on it.
		b := r.cell("B")
		switch {
		case b == nil:
			return nm("b_did_not_run")
		case gradeL98B(*b, c).Outcome != "OBSERVED":
			return nm("b_not_measured")
		case len(b.refused()) > 0:
			return nm("b_was_refused_but_b1_was_not_run")
		}
		c.Outcome, c.How = "NOT NEEDED", "B had no refused line, so there was no lockout to recover from"
		return c
	}
	if !o.StateOK {
		return nm("state_not_proved")
	}
	switch o.ID {
	case "A1":
		return gradeL98A1(o, c)
	case "B":
		return gradeL98B(o, c)
	case "G", "Dstop":
		return gradeL98Steps(o, c)
	case "B1":
		switch o.LockoutSSH {
		case "refused_login", "commands_refused":
		case "worked":
			return nm("no_lockout_to_recover_from")
		default:
			return nm("lockout_not_read")
		}
	case "A2":
		if !strings.HasPrefix(o.Platform, "iosxe") {
			switch o.MidReadBack {
			case "all":
			case "missing":
				return nm("console_lines_never_went_on")
			default:
				return nm("console_lines_not_read_back")
			}
		}
	}
	if na := o.noAnswer(); len(na) > 0 {
		return nm(fmt.Sprintf("no_answer_for_line_%d", na[0].N))
	}
	if o.NoRecords || l98MissingRecord(o) {
		return nm("no_port49_record_for_an_accepted_line")
	}
	if o.Local {
		return nm("router_answered_by_itself")
	}
	if len(o.Lines) < o.Want {
		return nm(fmt.Sprintf("paste_stopped_at_line_%d_of_%d", len(o.Lines)+1, o.Want))
	}
	if o.ID == "F" && len(o.PasteRefused) > 0 {
		r0 := o.PasteRefused[0]
		c.Outcome, c.How = "FAIL", fmt.Sprintf("`%s` was refused in the one-write paste: %s", r0.Cmd, oneLineWords(r0.Words))
		return c
	}
	if ref := o.refused(); len(ref) > 0 {
		c.Outcome, c.How = "FAIL", l98Wording(ref[0])+" was refused: "+oneLineWords(ref[0].Said)
		if o.ID == "C" {
			c.How += "; the control failed, so the harness or the file is at fault and no other cell is measured"
		}
		return c
	}
	switch o.ReadBack {
	case "all":
	case "missing":
		if o.ID == "F" {
			// One write is graded line by line against the file: a line that was accepted but is not there was lost.
			c.Outcome, c.How = "FAIL", "the one-write paste lost lines: "+strings.Join(o.NotShownText, "; ")+" are not in the config"
			return c
		}
		return nm(fmt.Sprintf("accepted_but_not_in_the_config_lines_%v", o.NotShown))
	default:
		return nm("config_not_read_back")
	}
	what := "every line was accepted and the config shows it"
	if o.ID == "F" {
		what = "the whole file, with its comments, was pasted in one write in the new order, and the config shows every line"
	}
	if o.ID == "A2" {
		// The IOS XE lines turn the console's own lists off again (run only with them turned on): everything else stays, so
		// this is not a back-out of port49.
		what = fmt.Sprintf("the console's own lists were turned off again (%d lines), and the config shows it. `aaa authorization console`, the servers, the group, the default lists and accounting stay: this doesn't remove port49", o.Want)
		if !strings.HasPrefix(o.Platform, "iosxe") {
			// On EOS A2 only turns the two console lines on and off; the whole back-out is its own row, A2b.
			what = "the two console lines were turned on, read back as on, then taken off, the enable line first, and read back as gone"
		}
	}
	if o.ID == "B1" {
		what = "the paste was finished and the config shows every line"
	}
	c.Outcome = "PASS"
	c.How = fmt.Sprintf("%s (%d lines, %s)", what, len(o.Lines), o.readBackWords())
	if o.ID == "F" {
		// One write is one line to the harness; the file's own line count is in the note's opening facts.
		c.How = fmt.Sprintf("%s (%s)", what, o.readBackWords())
	}
	if o.ID == "B1" {
		c.How += "; before the change break-glass was locked out (SSH: " + strings.ReplaceAll(o.LockoutSSH, "_", " ")
		if o.LockoutConsole != "" {
			c.How += "; console: " + o.LockoutConsole
		}
		c.How += ")"
	}
	if o.ID == "D" || o.ID == "F" {
		a1 := gradeL98A1(o, l96Cell{ID: o.ID})
		if a1.Outcome == "FAIL" {
			a1.How = what + ", but " + a1.How
		}
		if a1.Outcome != "PASS" {
			return a1
		}
		c.How += "; " + a1.How
		switch o.LastCmd {
		case "refused":
			c.How += "; the last command (level 15) typed in the pasting session was refused"
		case "worked":
			c.How += "; the last command (level 15) typed in the pasting session worked"
		default:
			c.How += "; the last command (level 15) typed in the pasting session was not read"
		}
	}
	return c
}

// gradeL98Steps is G and Dstop: logins at a stopping point, observed and never graded. An unclear one is NOT MEASURED.
func gradeL98Steps(o l98Obs, c l96Cell) l96Cell {
	var parts []string
	for _, s := range o.Steps {
		switch s.Result {
		case "in", "refused", "no_prompt":
		default:
			c.Outcome, c.Why = l96NotMeasured, "step_unclear_"+strings.ReplaceAll(strings.ToLower(s.Label), " ", "_")
			if len(c.Why) > 80 {
				c.Why = c.Why[:80]
			}
			return c
		}
		if s.Need != "" && !s.Proved {
			c.Outcome, c.Why = l96NotMeasured, "step_state_not_proved_"+strings.ReplaceAll(strings.ToLower(s.Label), " ", "_")
			if len(c.Why) > 80 {
				c.Why = c.Why[:80]
			}
			return c
		}
		parts = append(parts, s.Label+": "+l98StepWords(s))
	}
	c.Outcome = "OBSERVED"
	c.How = strings.Join(parts, "; ")
	if o.ID == "G" && len(o.Steps) == 4 {
		opened := o.Steps[0].Result == "in" || o.Steps[1].Result == "in"
		later := o.Steps[2].Result == "in" || o.Steps[3].Result == "in"
		switch {
		case !opened:
			c.How += "; no gap: a wrong password was refused on the console after `aaa new-model` alone"
		case later:
			c.How += "; the default login list does not close it"
		default:
			c.How += "; the default login list closes it (`aaa authentication login default group port49 local`)"
		}
	}
	return c
}

// l98ConsoleShape reads what a console shows after it was woken, from the text alone: "question" (a username or password
// prompt: the console asks), "open_user" or "open_priv" (the node's `>` or `#` prompt with no question asked: the console
// is open without a check), "return" (IOS XE's "Press RETURN": wake it again), "silent" (nothing readable), or
// "unreadable" (something, ending at no prompt). Only the last line decides, so an old banner never does.
func l98ConsoleShape(node, text string) string {
	switch l96EndKind(node, text) {
	case "login", "password":
		return "question"
	case ">":
		return "open_user"
	case "#":
		return "open_priv"
	case "return":
		return "return"
	}
	if strings.TrimSpace(l96Clean(text)) == "" {
		return "silent"
	}
	return "unreadable"
}

// l98MaySendPassword is true only when the output the harness just waited for ENDS at a password prompt. Nothing else is a
// reason to type a console password: not a login prompt, not a banner that holds the word, not a prompt higher up.
func l98MaySendPassword(node, tail string) bool { return l96EndKind(node, tail) == "password" }

// l98PromptBefore is the last line the console showed before anything was typed, for the note.
func l98PromptBefore(node, tail string) string {
	if l := l96LastLine(tail); l != "" {
		return l
	}
	return "nothing"
}

// l98FirstRecordWords says when the first port49 record came after port49d was listening again: "under 1 s" for a record that
// came at once, never "0 s", and "none within <wait>" when no record came.
func l98FirstRecordWords(d time.Duration, found bool, wait time.Duration) string {
	switch {
	case !found:
		return fmt.Sprintf("no port49 record for the router came within %s of port49d listening again", wait)
	case d < time.Second:
		return "the first port49 record for the router came under 1 s after port49d was listening again"
	}
	return fmt.Sprintf("the first port49 record for the router came %s after port49d was listening again", d.Round(time.Second))
}

// l98ShowsUserTyped is true when the user name was typed at a login prompt in the step's own text: from the start of the
// line the console stood at when the step began (transcript offset from) to the end, a login or username prompt is followed
// by user. A login that stood at `login:` and got an empty line shows no name.
func l98ShowsUserTyped(transcript string, from int, user string) bool {
	from = min(max(from, 0), len(transcript))
	start := strings.LastIndex(transcript[:from], "\n") + 1
	return regexp.MustCompile(`(?i)(?:login|username):\s*` + regexp.QuoteMeta(user) + `\b`).MatchString(l96Clean(transcript[start:]))
}

func l98StepWords(s l98Step) string {
	if s.Result == "no_prompt" {
		return "no prompt (the switch gave none; port49 recorded store_unavailable)"
	}
	if s.Result != "in" {
		if s.Note != "" {
			return s.Result + " (" + s.Note + ")"
		}
		return s.Result
	}
	words := "in, level not read"
	if s.Level > 0 {
		words = fmt.Sprintf("in at level %d", s.Level)
	}
	if s.Note != "" {
		words += ", " + s.Note
	}
	return words
}

// l98AskedWords says what a console asked for, in order, when a login was made on it. An open console asked for nothing: no
// user name and no password was typed, so a row about "a wrong password" must not claim one was.
func l98AskedWords(asked []string) string {
	switch strings.Join(asked, "|") {
	case "":
		return "the console asked for nothing, so no user name and no password was typed"
	case "a user name|a password":
		return "it asked for a user name and a password, and both were typed"
	case "a user name":
		return "it asked for a user name only"
	}
	return "it asked for " + strings.Join(asked, " and ") + " only"
}

// l98Stop is a place a paste can stop: After lines have been pasted.
type l98Stop struct {
	After int
	Label string
}

// The stops the checks name: the default login list is the first line that asks port49d for a login, and with the console's
// own lists off `aaa authorization console` is all the console block there is.
const (
	l98StopLoginList            = "after the default login list"
	l98StopAuthorizationConsole = "after `aaa authorization console`"
)

// l98EarlyStops counts the stops before the default login list is in: nothing asks port49d for a login there.
func l98EarlyStops(stops []l98Stop) int {
	for i, s := range stops {
		if s.Label == l98StopLoginList {
			return i
		}
	}
	return len(stops)
}

// l98DStopPoints are the places a paste can stop in the new order: eight with the console's own lists in the file, seven in the
// file as it ships (the two stops in the console block become one, after `aaa authorization console`). They are found by the
// lines themselves, so a file that changes shows up as an error. The cells that use them (the console in three states, a wrong password, a level-1
// account, a new SSH login at each) run in the stop-point pass.
func l98DStopPoints(d []string) ([]l98Stop, error) {
	idx := func(pred func(string) bool, last bool) int {
		found := -1
		for i, ln := range d {
			if pred(ln) {
				found = i
				if !last {
					return i
				}
			}
		}
		return found
	}
	prefix := func(p string) func(string) bool { return func(s string) bool { return strings.HasPrefix(s, p) } }
	var out []l98Stop
	add := func(i int, label string) error {
		if i < 0 {
			return fmt.Errorf("order D has no line for the stop %q", label)
		}
		out = append(out, l98Stop{After: i + 1, Label: label})
		return nil
	}
	group := idx(prefix("aaa group server tacacs+ "), false)
	groupEnd := group
	for groupEnd+1 < len(d) && (strings.HasPrefix(d[groupEnd+1], " ") || d[groupEnd+1] == "exit") {
		groupEnd++
	}
	if group < 0 {
		groupEnd = -1
	}
	type at struct {
		at    int
		label string
	}
	places := []at{
		{idx(prefix("aaa new-model"), false), "after `aaa new-model`"},
		{groupEnd, "after the servers and the group"},
	}
	if l98HasConsoleLists(d) {
		places = append(places,
			at{idx(func(s string) bool { return strings.TrimSpace(s) == "login authentication CONSOLE" }, false), "after `login authentication CONSOLE`"},
			at{idx(prefix("aaa authorization console"), false), "after the whole console block, with `aaa authorization console`"})
	} else {
		// The file as it ships: the console's own lists are off, and only `aaa authorization console` stands there.
		places = append(places, at{idx(prefix("aaa authorization console"), false), l98StopAuthorizationConsole})
	}
	for _, s := range append(places, []at{
		{idx(prefix("aaa authentication login default"), false), l98StopLoginList},
		{idx(prefix("aaa authorization exec default"), true), "after the default exec list"},
		{idx(prefix("aaa authentication enable default"), false), "after the enable line"},
		{idx(prefix("aaa authorization commands 7 default"), true), "after `commands 1` and `7`"},
	}...) {
		if err := add(s.at, s.label); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (o l98Obs) readBackWords() string {
	if o.ReadBackHow != "" {
		return "read back with " + o.ReadBackHow
	}
	return "read back over SSH"
}

func gradeL98B(o l98Obs, c l96Cell) l96Cell {
	c.Outcome = "OBSERVED"
	if na := o.noAnswer(); len(na) > 0 {
		c.Outcome, c.Why = l96NotMeasured, fmt.Sprintf("no_answer_for_line_%d", na[0].N)
		return c
	}
	// The router may answer by itself (L88's 30 to 39 s): an acceptance with no port49 record, and a refusal port49
	// did not make, say nothing about port49.
	if l98MissingRecord(o) {
		c.Outcome, c.Why = l96NotMeasured, "no_port49_record_for_an_accepted_line"
		return c
	}
	// Only the first refusal must be port49's: once `line con 0` is refused, the lines under it are typed in the wrong mode
	// and the router rejects them itself. The later ones are observed.
	for _, l := range o.refused()[:min(1, len(o.refused()))] {
		if !slices.ContainsFunc(l.Records, func(r string) bool {
			return strings.HasPrefix(r, "authorize_command ") && !strings.HasPrefix(r, "authorize_command permit")
		}) {
			c.Outcome, c.Why = l96NotMeasured, fmt.Sprintf("refusal_without_a_port49_denial_for_line_%d", l.N)
			return c
		}
	}
	if ref := o.refused(); len(ref) > 0 {
		c.How = fmt.Sprintf("%d lines accepted, then %s was refused: %s", ref[0].N-1, l98Wording(ref[0]), oneLineWords(ref[0].Said))
		return c
	}
	c.How = "no line was refused, so the warning in the files that break-glass is refused once the `commands` lines are in is wrong for this router"
	return c
}

func gradeL98A1(o l98Obs, c l96Cell) l96Cell {
	nm := func(why string) l96Cell {
		c.Outcome, c.Why = l96NotMeasured, why
		return c
	}
	if o.PortUser == "" || o.PortUser == "unknown" {
		return nm("port49_user_not_read")
	}
	if o.PortUser == "in_command_unproved" {
		return nm("port49_user_command_not_recorded")
	}
	if o.PortUser == "in_user_mode_unproved" {
		return nm("port49_user_at_the_user_prompt_without_a_session_permit_record")
	}
	if o.PortUser == "in_no_prompt_first" {
		return nm("port49_user_got_no_prompt_for_terminal_length_0")
	}
	if o.PortUser == "in_no_prompt" {
		return nm("port49_permitted_the_command_but_no_prompt_came_back")
	}
	xe := strings.HasPrefix(o.Platform, "iosxe")
	if xe && (o.Console == "" || o.Console == "unknown") {
		return nm("console_not_read")
	}
	var bad []string
	switch o.PortUser {
	case "in":
	case "in_command_refused":
		bad = append(bad, "a port49 user logged in over SSH but its command was refused")
	case "in_user_mode":
		bad = append(bad, "a port49 user logged in over SSH at the user prompt, not the privileged one, so the file does not give it a working session")
	default:
		bad = append(bad, "a port49 user could not log in over SSH")
	}
	switch {
	case xe && o.ConsoleOff && o.Console != "refused":
		// The file as it ships: the console follows the default lists, so with port49d answering it refuses break-glass.
		bad = append(bad, "break-glass was not refused on the console while port49d answered ("+o.Console+"): with the console's own lists off it follows the default lists")
	case xe && !o.ConsoleOff && o.Console != "config":
		bad = append(bad, "break-glass did not reach configuration mode on the console ("+o.Console+")")
	}
	if len(bad) > 0 {
		c.Outcome, c.How = "FAIL", strings.Join(bad, "; ")
		return c
	}
	c.Outcome = "PASS"
	c.How = "a port49 user logged in over SSH and ran a command port49 recorded as permitted"
	switch {
	case xe && o.ConsoleOff:
		c.How += " and break-glass was refused on the console, as over SSH"
	case xe:
		c.How += " and break-glass reached configuration mode on the console"
	}
	if s := l98SaveSentence(o.Save); s != "" {
		c.How += "; " + s
	}
	return c
}

// oneLineWords squeezes whitespace and cuts a device's words for a sentence.
func oneLineWords(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	if s == "" {
		return "(no words)"
	}
	return s
}

// ---------------------------------------------------------------------------------------------------------------------
// The row and the note's sentences
// ---------------------------------------------------------------------------------------------------------------------

// l98Grade is the graded run.
type l98Grade struct {
	Verdict string
	Why     string
	Cells   []l96Cell
}

func gradeL98(r l98Run) l98Grade {
	var g l98Grade
	for _, o := range r.Cells {
		g.Cells = append(g.Cells, gradeL98Cell(o, r))
	}
	if len(r.Cells) == 0 {
		g.Verdict, g.Why = l96NotMeasured, "no_cell_ran"
		return g
	}
	var fails, nms []string
	for _, id := range l98Required {
		var c *l96Cell
		for i := range r.Cells {
			if r.Cells[i].ID == id {
				c = &g.Cells[i]
			}
		}
		switch {
		case c == nil:
			nms = append(nms, id+" (not_run)")
		case c.Outcome == "FAIL":
			fails = append(fails, id)
		case c.Outcome == l96NotMeasured:
			nms = append(nms, id+" ("+c.Why+")")
		}
	}
	switch {
	case slices.ContainsFunc(g.Cells, func(c l96Cell) bool { return c.ID == "C" && c.Outcome == "FAIL" }):
		g.Verdict, g.Why = l96NotMeasured, "control_failed"
	case len(fails) > 0:
		g.Verdict, g.Why = "FAIL", strings.Join(fails, ", ")
	case len(nms) > 0:
		g.Verdict, g.Why = l96NotMeasured, strings.Join(nms, ", ")
	default:
		g.Verdict = "PASS"
	}
	return g
}

// l98LineTable says what each line of a cell got, in the device's words, one line per pasted line.
func l98LineTable(o l98Obs) string {
	var parts []string
	lines := o.Lines
	if o.ID == "A2b" {
		lines = o.BackOutLines
	}
	for _, l := range lines {
		s := fmt.Sprintf("%d: %s (%.1f s)", l.N, l.Verdict, l.Took.Seconds())
		if w := strings.Join(strings.Fields(l.Said), " "); w != "" {
			if len(w) > 120 {
				w = w[:120] + "..."
			}
			s += ": " + w
		}
		if len(l.Records) > 0 {
			s += " [port49: " + strings.Join(l.Records, ", ") + "]"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " | ")
}

// l98Sentence is the note's sentence about one cell, from the cell alone.
func l98Sentence(o l98Obs, c l96Cell) string {
	switch c.Outcome {
	case l96NotMeasured:
		return o.ID + ": not measured (" + c.Why + ")"
	}
	return o.ID + ": " + strings.ToLower(c.Outcome) + ", " + c.How
}

// l98Answer is what the note tells an operator, from the cells: the first thing that passed, in the design's order.
func l98Answer(r l98Run, g l98Grade) string {
	byID := map[string]l96Cell{}
	for i, o := range r.Cells {
		byID[o.ID] = g.Cells[i]
	}
	is := func(id, outcome string) bool {
		c, ok := byID[id]
		return ok && c.Outcome == outcome
	}
	pass := func(id string) bool { return is(id, "PASS") }
	var out []string
	if g.Why == "control_failed" {
		return "The control (C, port49d stopped) failed, so no other cell is measured: the harness or the file is at fault."
	}
	switch {
	case pass("A") && pass("A1"):
		out = append(out, "Paste first, then add the router to the inventory: measured (A and A1).")
	case pass("A") && is("A1", "FAIL"):
		out = append(out, "The paste finishes while the router is out of the inventory, but not everything works once the router is added: "+byID["A1"].How+".")
	case pass("A"):
		out = append(out, "The paste finishes while the router is out of the inventory; what happens once it is added is not measured.")
	case is("A", "FAIL"):
		out = append(out, "The paste does not finish with port49d running and the router not in the inventory ("+byID["A"].How+"), so the order must change before release.")
	case is("A", l96NotMeasured):
		out = append(out, "A is not measured ("+byID["A"].Why+"), so this note does not say whether the paste finishes with the router out of the inventory.")
	}
	switch {
	case pass("B1"):
		out = append(out, "Locked out partway? Take the router out of the inventory on every port49d it uses, and make sure each one has loaded the change. Then log in with break-glass and paste the whole file again: measured (B1, with one port49d, restarted to load the change). A port49d that has a policy also loads the file by itself or at SIGHUP, unless the change removes more than `inventory.max_removed_percent` of the devices (10 by default); that was not measured here. If the router is the only device, stop port49d instead (not measured in B1; cell C pastes the file with port49d stopped).")
	case is("B1", "NOT NEEDED"):
		out = append(out, "B was not refused at any line, so there was no lockout to recover from (B1 not needed).")
	}
	if pass("D") {
		out = append(out, "The new order finished with the router in the inventory from the start, a port49 user could log in, and the finished state held ("+byID["D"].How+"); where a paste can stop in it is measured separately.")
	}
	switch {
	case pass("F"):
		out = append(out, "Pasting the whole file in the new order, comments included, in one write with the router in the inventory and port49d running, finished ("+byID["F"].How+").")
	case is("F", "FAIL"):
		out = append(out, "Pasting the whole file in one write, with its comments, in the new order, with the router in the inventory and port49d running, did not finish cleanly: "+byID["F"].How+".")
	case is("F", l96NotMeasured):
		out = append(out, "The one-write paste (F) is not measured ("+byID["F"].Why+").")
	}
	// The EOS back-out is a proposal, its own row, and moves nothing. A lockout is said first.
	if c, ok := byID["A2b"]; ok {
		if c.Outcome == "OBSERVED" {
			s := "The proposed whole back-out for EOS (A2b, not part of this result): " + c.How
			if strings.HasPrefix(c.How, "LOCKED OUT") {
				out = append([]string{"LOCKED OUT after the proposed EOS back-out (A2b): " + strings.TrimPrefix(c.How, "LOCKED OUT: ")}, out...)
				s = ""
			}
			if s != "" {
				out = append(out, s)
			}
		} else {
			out = append(out, "The proposed whole back-out for EOS (A2b) is not measured ("+c.Why+").")
		}
	}
	return strings.Join(out, " ")
}
