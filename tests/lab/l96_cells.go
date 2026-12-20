package lab

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// L96's graders (spec §15 L96). They are pure: they read what a cell saw and say what it means. They hold no
// device text and no credential, so a failure message built from them cannot leak either.
//
// The rule that shapes all of it: a refusal counts only with a positive control that shows the same secret works.
// A cell whose conditions fail is NOT MEASURED and names the condition. A timeout, a dropped session or an unknown
// prompt is never graded as a refusal or as level 15.

// l96Obs is what one cell saw. It holds no device text and no credential.
type l96Obs struct {
	ID        string // "c-new-stopped"
	Lines     string // "old", "new", "new+A", "new+B", "local"
	State     string // "up", "error", "error-early", "stopped"
	Who       string // "breakglass", "low", "port49_user"
	Path      string // "ssh", "console"
	LineShown bool   // the enable line in force read back as Lines'
	StateOK   bool   // the state was proved (daemon port, port49's records)
	Session   bool   // a CLI opened
	Arrival   string // ">", "#", "" when unknown
	Level     int    // from show privilege; -1 when not read
	Config    string // "entered", "refused", "not_tried"
	// Enable is "not_tried", "raised", "refused" (a password was asked and the device went back to '>'),
	// "command_refused" (the device's own authorization-refused words), "no_prompt_error" (its own
	// authentication-error words, no password asked), "refused_silently" (back at '>' with only the echo and the
	// prompt), "unknown" (back at '>' with neither), "timeout".
	Enable string
	// WrongSecret is set when the enable typed was a secret the device must refuse (the level-1 account's check
	// under an enable console list).
	WrongSecret bool
	Prompts     int      // password prompts answered
	LevelAfter  int      // show privilege after a raised enable; 0 when not read
	Records     []string // port49's "verdict reason" for each record the cell caused, in order
	Missing     string   // a condition the harness already knows, "" otherwise
	// NoSecret (L97, IOS XE) is set when the device's running config showed no enable secret just before the cell.
	NoSecret bool
	// ConsoleLocal is set when the console login went to a local list (IOS XE's `login authentication CONSOLE`)
	// and no enable was typed, so port49 was never asked and its log has nothing to show.
	ConsoleLocal bool
	// RoutedBefore and RoutedAfter (L97) are set when an SSH login of a port49 user, made just before and just after a
	// local console cell in up or error, drew port49's record of the answer for that state: the router was using port49.
	RoutedBefore, RoutedAfter bool
	// CommandsRefused is set (L97) when a session opened, its level could not be read and the bytes it sent back held
	// the device's refusal words: the session is there and every command is refused.
	CommandsRefused bool
}

// l96Control is one run of the positive control (cells p1 and p2).
type l96Control struct{ RightAccepted, WrongRefused, Ran bool }

type l96Run struct {
	Platform     string
	HasConsole   bool
	Cells        []l96Obs
	First, Last  l96Control // p1, p2
	LineAccepted bool       // cell d: the device took the line
	LineShown    bool       // cell d: the raw readback holds the line as written, once (l96ReadLine)
	LineText     string     // cell d, for display only: it is never graded
}

// l96Cell is a graded cell. Why names the NOT MEASURED condition.
type l96Cell struct{ ID, Outcome, How, Why string }

type l96Grade struct {
	Verdict     string // "PASS", "FAIL", "NOT MEASURED"
	Why         string
	Cells       []l96Cell
	Regressions []string
	Answers     []string // FAIL, ERROR and unreachable on the OLD list
	// Console says in words which console outcome the verdict rests on, and Others what the level-1 account
	// got under each candidate, so a reader needs no cell table to know which fix is needed.
	Console, Others string
	// Candidates is EOS-only: each console candidate's stopped, up and error results for break-glass in plain words,
	// and a warning for a candidate that shuts break-glass out where NEW alone let it in. Empty on IOS XE.
	Candidates string
	// OnlyConsoleMissing is a NOT MEASURED row whose only missing piece is the console of an image that has none.
	OnlyConsoleMissing bool
}

const l96NotMeasured = "NOT MEASURED"

var (
	l96LevelRE   = regexp.MustCompile(`(?m)^[ \t\r]*Current privilege level is (\d+)[ \t\r]*$`)
	l96LogLineRE = regexp.MustCompile(`^[A-Z][a-z]{2} +\d+ +\d\d:\d\d:\d\d`)
)

var l96ANSIRE = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[A-Za-z]|[()][A-Za-z0-9]|[=>])`)

// l96Clean is device output without terminal codes. EOS wraps paged output in ESC[?1h ESC= ... ESC[K ESC[?1l ESC>
// (results/L22-carried-arista_eos.md:44-45), which hides a line's start and a prompt's from every match below.
// Every parser of device text starts here.
func l96Clean(s string) string { return l96ANSIRE.ReplaceAllString(s, "") }

// l96EOSCandidates says in plain words what each EOS console candidate did for break-glass with port49d stopped, up
// and answering ERROR, and warns when a candidate gives no session where NEW alone gave one. "" on IOS XE and when
// no candidate cell exists.
func l96EOSCandidates(r l96Run, cells []l96Cell) string {
	if strings.HasPrefix(r.Platform, "iosxe") {
		return ""
	}
	find := func(lines, state string) (l96Cell, bool) {
		for i, o := range r.Cells {
			if o.Who == "breakglass" && o.Path == "console" && o.Lines == lines && o.State == state {
				return cells[i], true
			}
		}
		return l96Cell{}, false
	}
	say := func(c l96Cell, ok bool) string {
		switch {
		case !ok:
			return "not measured"
		case !l96Measured(c):
			return "not measured (" + c.Why + ")"
		}
		switch c.Outcome {
		case "privileged":
			if strings.Contains(c.How, "by_enable") {
				// EC and EL leave break-glass at '>' and it types enable: that needs the shared secret, ES does not.
				return "reaches configuration mode by enable (needs the run's enable secret)"
			}
			return "reaches configuration mode"
		case "no_session":
			return "no console session"
		case "unprivileged":
			return "gets a session but stays unprivileged"
		}
		return c.Outcome
	}
	when := map[string]string{"stopped": "is stopped", "up": "is up", "error": "answers ERROR"}
	var parts, warns []string
	for _, id := range l96EOSCandidateIDs {
		var rs []string
		seen := false
		for _, st := range []string{"stopped", "up", "error"} {
			c, ok := find("new+"+id, st)
			seen = seen || ok
			rs = append(rs, st+" "+say(c, ok))
			if b, bok := find("new", st); ok && bok && l96Measured(c) && l96Measured(b) && c.Outcome == "no_session" && b.Outcome != "no_session" {
				warns = append(warns, fmt.Sprintf("WARNING: %s shuts break-glass out of the console while port49d %s (with NEW alone it got a session)", id, when[st]))
			}
		}
		if seen {
			parts = append(parts, id+": "+strings.Join(rs, ", "))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	out := []string{"EOS console candidates, break-glass: " + strings.Join(parts, "; ")}
	// The level-1 account's enable with a wrong secret, and a port49 user over SSH during ERROR, under each candidate.
	var wrongs, users []string
	for _, id := range l96EOSCandidateIDs {
		for i, o := range r.Cells {
			switch {
			case o.Who == "low" && o.WrongSecret && o.Lines == "new+"+id:
				switch c := cells[i]; {
				// An accepted secret warns whether or not the cell's state was proved: the device took it.
				case o.Enable == "raised":
					wrongs = append(wrongs, id+" ACCEPTED it")
					warns = append(warns, "WARNING: under "+id+" the level-1 account reached privileged mode with a wrong enable secret")
				case !l96Measured(c):
					wrongs = append(wrongs, id+" not measured ("+c.Why+")")
				default:
					wrongs = append(wrongs, id+" refused")
				}
			case o.Who == "port49_user" && o.Lines == "new+"+id:
				switch c := cells[i]; {
				case o.Enable == "raised":
					users = append(users, "under "+id+": the secret was ACCEPTED")
					warns = append(warns, "WARNING: under "+id+" a port49 user's enable took the local secret over SSH during ERROR")
				case !l96Measured(c):
					users = append(users, "under "+id+": not measured ("+c.Why+")")
				case c.Outcome == "secret_refused":
					users = append(users, "under "+id+": secret refused")
				default:
					users = append(users, "under "+id+": "+c.Outcome)
				}
			}
		}
	}
	if len(wrongs) > 0 {
		out = append(out, "level-1 account with a wrong enable secret: "+strings.Join(wrongs, ", "))
	}
	if len(users) > 0 {
		out = append(out, "port49 user over SSH with the local secret during ERROR "+strings.Join(users, ", "))
	}
	return strings.Join(append(out, warns...), ". ")
}

// l96RunResult says what `go test` reports for a graded run. A NOT MEASURED row is a skip only when the one thing
// missing is the console of an image that has none; any other NOT MEASURED (a lost admin path, an unread level) fails.
func l96RunResult(g l96Grade, hasConsole bool) (skip, fail bool) {
	if g.Verdict != l96NotMeasured {
		return false, false
	}
	if !hasConsole && g.OnlyConsoleMissing {
		return true, false
	}
	return false, true
}

// l96NoSessionByError is true when an SSH login that never reached a prompt was refused by the device with its own
// words, under ERROR, as port49's record shows: all three are needed. said is the harness's error text, which holds
// what the device sent.
func l96NoSessionByError(node, said string, records []string) bool {
	if !strings.Contains(said, "Authorization denied") {
		return false
	}
	tail := said
	if i := strings.Index(said, "what it said was:"); i >= 0 {
		tail = said[i+len("what it said was:"):]
	}
	if l96EndKind(node, tail) != "" {
		return false // a prompt followed the words: a session opened
	}
	if len(records) == 0 {
		return false
	}
	for _, r := range records {
		if _, reason := l96Verdict(r); reason != "store_unavailable" {
			return false
		}
	}
	return true
}

// l96DefaultListIsNew is true when the readback holds the NEW default enable line, once and alone; a console list
// beside it does not count.
func l96DefaultListIsNew(platform, raw string) bool {
	shown, _ := l96ReadLine(l96EnableLine(platform, "new"), raw)
	return shown
}

// l96UndoPlain is the undo EOS may want if it refuses the `local` forms: the console lists removed by name.
func l96UndoPlain(id string) []string {
	switch id {
	case "EC":
		return []string{"no aaa authentication enable console"}
	case "EL":
		return []string{"no aaa authentication login console", "no aaa authentication enable console"}
	}
	return l97UndoPlain(id)
}

// l96UndoWithFallback pushes a candidate's undo. If the device's parser refuses the `local` forms it tries the
// plain `no` forms, and form says which worked. Any other failure is returned as it is.
func l96UndoWithFallback(id string, push func(...string) error) (form string, err error) {
	_, undo := l96CandidateLines(id)
	if err = push(undo...); err == nil {
		return strings.Join(undo, "; "), nil
	}
	alt := l96UndoPlain(id)
	if alt == nil || !strings.Contains(err.Error(), "was refused") {
		return "", err
	}
	if err2 := push(alt...); err2 != nil {
		return "", errors.Join(err, err2)
	}
	return strings.Join(alt, "; ") + " (the `local` forms were refused)", nil
}

// l96EOSCandidateIDs are the EOS console candidates, in the order they are measured.
var l96EOSCandidateIDs = []string{"ES", "EC", "EL"}

// l96JoinIDs is "A", "A and B" or "A, B and C".
func l96JoinIDs(ids []string) string {
	switch len(ids) {
	case 0:
		return ""
	case 1:
		return ids[0]
	}
	return strings.Join(ids[:len(ids)-1], ", ") + " and " + ids[len(ids)-1]
}

// l96ReadPrivilege types show privilege and waits for its answer to end at a prompt that has stood still. ended
// is false when it never did: the level is then -1 (never read from an unfinished answer) and tail holds the
// bytes for the note. The caller goes on either way.
func l96ReadPrivilege(s l96Typer, node string, within time.Duration) (lvl int, tail string, ended bool) {
	from := len(s.transcript())
	if s.send("show privilege") != nil {
		return -1, "", false
	}
	kind, tail := l96WaitEnd(s, node, from, within)
	if kind != ">" && kind != "#" {
		return -1, tail, false
	}
	return l96Level(tail), tail, true
}

// l96Raw is s with its control characters escaped, in quotes and cut at max bytes, for a note that must show the
// bytes a parser did not understand. The caller masks and scrubs it.
func l96Raw(s string, max int) string {
	if len(s) > max {
		s = s[:max] + "..."
	}
	return strconv.QuoteToASCII(s)
}

// l96CandidateGone is true when a candidate's lines are provably not on the device: the readback was made, shows
// the device's own AAA or console lines, and holds none of the candidate's. A failed or empty readback proves nothing.
func l96CandidateGone(id, raw string, err error) bool {
	if err != nil {
		return false
	}
	// An answer is a line that starts with one of the device's own AAA or console lines; an echoed command holds
	// the words but starts with `show`, so it proves nothing.
	answered := false
	for _, ln := range strings.Split(l96Clean(raw), "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "aaa authorization") || strings.HasPrefix(t, "aaa authentication") || strings.HasPrefix(t, "line con 0") {
			answered = true
		}
	}
	if !answered {
		return false
	}
	_, none := l96CandidatePresent(id, raw)
	return none
}

// l96Level reads the privilege level from show privilege's answer, and only from it: a '#' prompt says nothing,
// because IOS XE shows '#' at any level above 1. -1 when the line is not there.
func l96Level(showPrivilege string) int {
	m := l96LevelRE.FindAllStringSubmatch(l96Clean(showPrivilege), -1)
	if len(m) == 0 {
		return -1
	}
	n, err := strconv.Atoi(m[len(m)-1][1])
	if err != nil || n < 0 || n > 15 {
		return -1
	}
	return n
}

// l96LastPrompt returns ">" or "#" when the transcript's last line, log lines and blanks skipped, is node's prompt.
// Anything else (a password prompt, command output, another node's prompt) is "".
func l96LastPrompt(node, transcript string) string {
	// The prompt ends the line and starts it or follows a space. (The L3 note shows port49's message and the prompt
	// on one line, but that is the note's own flattening, l3_test.go oneLine; the device prints them apart. The
	// looser match is harmless.) Another node's name must not match.
	re := regexp.MustCompile(`(?:^|\s|RP/\d+/[A-Za-z0-9]+/CPU\d+:)` + regexp.QuoteMeta(node) + `(?:\([^)]*\))?([>#])$`)
	l := l96LastLine(transcript)
	if m := re.FindStringSubmatch(l); m != nil {
		return m[1]
	}
	return ""
}

// l96LastLine is the last line of s that is not blank and not a log line.
func l96LastLine(s string) string {
	lines := strings.Split(l96Clean(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" || strings.HasPrefix(l, "*") || strings.HasPrefix(l, "%") || l96LogLineRE.MatchString(l) {
			continue
		}
		return l
	}
	return ""
}

var l96LoginRE = regexp.MustCompile(`(?i)(?:^|\s)(?:username|login):$`)

// l96EndKind is what the output ends at: "password" (a password prompt), "login" (a login prompt), "return"
// (IOS XE's "Press RETURN to get started"), ">" or "#" (node's prompt), or "" when it ends at anything else,
// including a line that merely holds those words ("Last login: ...", "% Bad passwords"). Only the last line is
// read, so an earlier prompt or banner never decides.
func l96EndKind(node, tail string) string {
	l := l96LastLine(tail)
	switch {
	case strings.HasSuffix(l, "assword:"):
		return "password"
	case strings.Contains(l, "RETURN to get started"):
		return "return"
	case l96LoginRE.MatchString(l):
		return "login"
	}
	return l96LastPrompt(node, tail)
}

// l96ConsoleLoginResult reads the output after a console password was typed: "session" at a prompt, "refused"
// at a login prompt that follows the device's own refusal words, "" for anything else (never a refusal by default).
func l96ConsoleLoginResult(node, tail string) string {
	tail = l96Clean(tail)
	switch l96EndKind(node, tail) {
	case ">", "#":
		return "session"
	case "return":
		// IOS XE refuses an authorization with its own words and then resets the line: "... con0 is now available",
		// "Press RETURN to get started". Both the words and the reset are needed; a reset alone is not a refusal.
		if l97RefusalWords(tail) && strings.Contains(tail, "is now available") {
			return "refused"
		}
	case "login":
		for _, w := range []string{"% Authentication failed", "% Authorization failed", "Authorization denied", "Login incorrect", "Login invalid", "% Login invalid", "port49: authentication failed", "port49: store unavailable"} {
			if strings.Contains(tail, w) {
				return "refused"
			}
		}
	}
	return ""
}

// l96SSHKind sorts an SSH dial error: "refused" only for an authentication failure; "dropped" for a handshake
// EOF or reset, which a busy or rate-limited sshd also does (L93 measured EOF as a refusal on IOS XR only);
// "timeout"; "other".
func l96SSHKind(errText string) string {
	switch l93Shape(errText) {
	case "unable to authenticate":
		return "refused"
	case "EOF", "reset":
		return "dropped"
	case "timeout":
		return "timeout"
	}
	return "other"
}

// l96IsEnableListLine is an enable list line the grade is about: the default list. The console list a candidate
// adds (`aaa authentication enable console local`) is a change to the console, not to the default list.
func l96IsEnableListLine(t string) bool {
	return strings.HasPrefix(t, "aaa authentication enable") && !strings.HasPrefix(t, "aaa authentication enable console")
}

// l96ReadLine reads the enable line back from the raw output of `show running-config | include aaa
// authentication enable`: shown is true when it holds want once and no other enable line. text is the enable
// lines alone, for display. The grade uses shown, never text.
func l96ReadLine(want, raw string) (shown bool, text string) {
	var found []string
	for _, ln := range strings.Split(l96Clean(raw), "\n") {
		if t := strings.TrimSpace(ln); l96IsEnableListLine(t) {
			found = append(found, t)
		}
	}
	return l96LineShown(want, raw) && len(found) == 1, strings.Join(found, " | ")
}

// l96LocalOnly is true when the raw readback holds exactly one enable line and it names no group method. EOS may
// not show `default local` at all, as it hides a default (general knowledge): there hiddenDefault allows no line,
// still refusing any line that names a group.
func l96LocalOnly(raw string, hiddenDefault bool) bool {
	var found []string
	for _, ln := range strings.Split(l96Clean(raw), "\n") {
		if t := strings.TrimSpace(ln); l96IsEnableListLine(t) {
			found = append(found, t)
		}
	}
	switch len(found) {
	case 0:
		return hiddenDefault
	case 1:
		return !slices.Contains(strings.Fields(found[0]), "group")
	}
	return false
}

// l96CandidatePresent reads a candidate's lines out of the readback: all is true when every one is there, none
// when no one is. The reference's own lines never count, because a candidate's differ from them.
func l96CandidatePresent(id, raw string) (all, none bool) {
	set, _ := l96CandidateLines(id)
	have := map[string]bool{}
	for _, ln := range strings.Split(l96Clean(raw), "\n") {
		have[strings.TrimSpace(ln)] = true
	}
	want, n := 0, 0
	for _, ln := range set {
		t := strings.TrimSpace(ln)
		if t == "line con 0" || t == "exit" {
			continue
		}
		want++
		if have[t] {
			n++
		}
	}
	return want > 0 && n == want, n == 0
}

// l96DebugExcerpt is at most max lines of the kept debug, the lines that name the enable method first.
func l96DebugExcerpt(text string, max int) []string {
	var first, rest []string
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		switch {
		case ln == "":
		case strings.Contains(strings.ToUpper(ln), "AAA/AUTHEN/ENABLE"):
			first = append(first, ln)
		default:
			rest = append(rest, ln)
		}
	}
	out := append(first, rest...)
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// l96EnableDenied is true when port49 logged a command authorization it did not permit for user whose command
// was `enable`. A denied show privilege or configure is not evidence about enable.
func l96EnableDenied(recs []map[string]any, user string) bool {
	for _, r := range recs {
		if r["event"] != "authorize_command" || r["verdict"] == "permit" {
			continue
		}
		s, _ := r["session"].(map[string]any)
		if u, _ := s["username"].(string); u != user {
			if u2, _ := r["username"].(string); u2 != user {
				continue
			}
		}
		req, _ := r["request"].(map[string]any)
		if v, _ := req["vector"].([]any); len(v) > 0 && v[0] == "enable" {
			return true
		}
	}
	return false
}

var l96HashShapeRE = regexp.MustCompile(`\$(?:aes1|14|1|5|6|8|9)\$`)

// l96Squeeze drops every space and control character.
func l96Squeeze(s string) string {
	return strings.Map(func(r rune) rune {
		if r <= ' ' || r == 0x7f || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}

// l96Terminal is s as a terminal would show it: a backspace moves the cursor left and the next character
// overwrites, a newline starts a new line, other control characters are dropped.
func l96Terminal(s string) string {
	var buf []rune
	cur := 0
	for _, r := range s {
		switch {
		case r == '\b':
			if cur > 0 {
				cur--
			}
		case r == '\n':
			buf, cur = append(buf, '\n'), len(buf)+1
		case r < ' ' || r == 0x7f:
		default:
			if cur < len(buf) {
				buf[cur] = r
			} else {
				buf = append(buf, r)
			}
			cur++
		}
	}
	return string(buf)
}

// l96Scrub is device text for the note, failing closed. A secret the device echoes may be split by a line wrap,
// a backspace, a character-set escape or spaces, and a masker that matches the plain text would miss it. So the
// text is also read with escapes, control characters and spaces removed, once as it stands and once as a terminal
// would show it. If any secret (spaces removed from it too), or the shape of a password hash, is in any form,
// the text is withheld whole. It runs before any cut.
func l96Scrub(text string, secrets []string) (out string, withheld bool) {
	stripped := l96ANSIRE.ReplaceAllString(text, "")
	forms := []string{text, l96Squeeze(stripped), l96Squeeze(l96Terminal(stripped))}
	for _, f := range forms {
		if l96HashShapeRE.MatchString(f) {
			return "withheld: held a secret", true
		}
		for _, s := range secrets {
			if s = l96Squeeze(s); len(s) >= 4 && strings.Contains(f, s) {
				return "withheld: held a secret", true
			}
		}
	}
	return l96Clean(text), false
}

// l96Typer is a CLI that can be typed at and read.
type l96Typer interface {
	send(line string) error
	transcript() string
}

// l96Quiet is how long a prompt must stand unchanged at the end of the output before it is believed.
var l96Quiet = 400 * time.Millisecond

// l96WaitEnd polls the transcript from offset from until its end is a prompt or login or password line that has
// stood still for l96Quiet, or within passes. It returns the kind ("" on a timeout) and the tail.
func l96WaitEnd(s l96Typer, node string, from int, within time.Duration) (kind, tail string) {
	deadline := time.Now().Add(within)
	var last string
	var since time.Time
	for {
		t := s.transcript()
		f := min(from, len(t))
		tail = t[f:]
		if k := l96EndKind(node, tail); k != "" {
			if tail != last {
				last, since = tail, time.Now()
			} else if time.Since(since) >= l96Quiet {
				return k, tail
			}
		} else {
			last = ""
		}
		if !time.Now().Before(deadline) {
			return "", tail
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// l96EnableAnswer reads what a device said when `enable` went back to '>' with no password asked. Only the
// device's own words count; port49's message ("port49: authentication failed, ...") is neither.
func l96EnableAnswer(tail string) string {
	tail = l96Clean(tail)
	switch {
	case strings.Contains(tail, "uthorization denied") || strings.Contains(tail, "uthorization failed"):
		return "command_refused"
	case strings.Contains(tail, "% Error in authentication") || strings.Contains(tail, "% Authentication failed"):
		return "no_prompt_error"
	}
	// EOS refuses a break-glass `enable` with nothing at all: the echo and the '>' prompt. That, and only that,
	// is "refused_silently"; any other word stays unknown.
	if l96SilentEnable.MatchString(tail) {
		return "refused_silently"
	}
	return "unknown"
}

// l96SilentEnable matches a cleaned tail that is the echoed `enable` and a node prompt ending in '>' and nothing else.
var l96SilentEnable = regexp.MustCompile(`^\s*enable\s+[A-Za-z0-9_.-]+>\s*$`)

// l96EnableFlow types `enable` and answers at most three password prompts with secret. The secret is typed only
// when the output ends at a password prompt, so a refusal that holds the letters "assword" ("% Bad passwords")
// cannot make it go to a command line. onPrompt runs once, at the first prompt, before the secret is typed.
// Nothing the device said is returned.
func l96EnableFlow(s l96Typer, node, secret string, onPrompt func(), per time.Duration) (outcome string, prompts int) {
	from := len(s.transcript())
	if s.send("enable") != nil {
		return "timeout", 0
	}
	for {
		kind, tail := l96WaitEnd(s, node, from, per)
		switch kind {
		case "#":
			return "raised", prompts
		case ">":
			if prompts == 0 {
				return l96EnableAnswer(tail), 0
			}
			return "refused", prompts
		case "password":
		default:
			return "timeout", prompts
		}
		prompts++
		if prompts > 3 {
			return "timeout", prompts
		}
		if prompts == 1 && onPrompt != nil {
			onPrompt()
		}
		from = len(s.transcript())
		if s.send(secret) != nil {
			return "timeout", prompts
		}
	}
}

// l96EnableLine is the exact configuration line for a platform and a list: "old" is the shipped reference, "new"
// ends at port49, "local" is the control's local-only list. A console candidate does not change the enable line.
func l96EnableLine(platform, lines string) string {
	var last string
	switch platform {
	case "eos", "ceos436":
		last = "local"
	case "iosxe", "iosxe1718":
		last = "enable"
	default:
		return ""
	}
	const head = "aaa authentication enable default "
	switch lines {
	case "old":
		return head + "group port49 " + last
	case "new", "new+A", "new+B", "new+ES", "new+EC", "new+EL":
		return head + "group port49"
	case "local":
		return head + last
	}
	return ""
}

// l96LineShown is true when some whole line of the device's answer, trimmed, is exactly want. A line with another
// method after it, a prefix, or a comment does not match.
func l96LineShown(want, showRun string) bool {
	want = strings.TrimSpace(want)
	if want == "" {
		return false
	}
	for _, l := range strings.Split(l96Clean(showRun), "\n") {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}

// l96CandidateLines are the console fixes. IOS XE: A gives the console line level 15; B authorizes the console from
// the local database, so each account keeps its own level. EOS (named apart so they are never read as A and B):
// ES is `aaa authorization serial-console`, which applies the exec list (`group port49 local`) to the console; EC
// is the console's own enable list, `aaa authentication enable console local` (the device's `aaa authentication
// enable ?` offers `console`); EL is EC plus a local console login. The device refuses `aaa authorization exec
// console` (its help offers only `default`), so there is no such candidate. All are pushed in configuration mode.
func l96CandidateLines(id string) (set, undo []string) {
	switch id {
	case "ES":
		return []string{"aaa authorization serial-console"}, []string{"no aaa authorization serial-console"}
	case "EC":
		// The enable list the console uses is its own; the default list stays NEW.
		return []string{"aaa authentication enable console local"}, []string{"no aaa authentication enable console local"}
	case "EL":
		// EC, and the console logs in locally, as IOS XE's reference does.
		return []string{"aaa authentication enable console local", "aaa authentication login console local"},
			[]string{"no aaa authentication login console local", "no aaa authentication enable console local"}
	case "A":
		return []string{"line con 0", " privilege level 15", "exit"},
			[]string{"line con 0", " no privilege level 15", "exit"}
	case "B":
		set = []string{
			"aaa authorization console",
			"aaa authorization exec CONSOLE local",
			"aaa authorization commands 1 CONSOLE local",
			"aaa authorization commands 7 CONSOLE local",
			"aaa authorization commands 15 CONSOLE local",
			"line con 0",
			" authorization exec CONSOLE",
			" authorization commands 1 CONSOLE",
			" authorization commands 7 CONSOLE",
			" authorization commands 15 CONSOLE",
			"exit",
		}
		undo = []string{
			"line con 0",
			" no authorization exec CONSOLE",
			" no authorization commands 1 CONSOLE",
			" no authorization commands 7 CONSOLE",
			" no authorization commands 15 CONSOLE",
			"exit",
			"no aaa authorization commands 15 CONSOLE local",
			"no aaa authorization commands 7 CONSOLE local",
			"no aaa authorization commands 1 CONSOLE local",
			"no aaa authorization exec CONSOLE local",
			"no aaa authorization console",
		}
		return set, undo
	}
	return l97CandidateLines(id) // L97's partial pastes and closers
}

func l96Verdict(rec string) (verdict, reason string) {
	f := strings.Fields(rec)
	if len(f) == 0 {
		return "", ""
	}
	return f[0], f[len(f)-1]
}

// l96StateProved checks the cell's records against the state it claims. StateOK is the harness's own proof (the
// daemon port, the fault switch); the records are port49's.
func l96StateProved(o l96Obs) bool {
	if !o.StateOK {
		return false
	}
	// Only a console login on a local list, with no enable typed, never reaches port49. The harness says so; the
	// grader does not infer it from the path (EOS's console asks port49, and an enable always does).
	needRecords := !o.ConsoleLocal
	switch o.State {
	case "stopped":
		return len(o.Records) == 0
	case "up":
		// An answer of ERROR is not port49 up.
		for _, r := range o.Records {
			if _, reason := l96Verdict(r); reason == "store_unavailable" {
				return false
			}
		}
		return !needRecords || len(o.Records) > 0
	case "error", "error-early":
		if needRecords && len(o.Records) == 0 {
			return false
		}
		for _, r := range o.Records {
			if _, reason := l96Verdict(r); reason != "store_unavailable" {
				return false
			}
		}
		return true
	}
	return false
}

// gradeL96Cell grades one cell. The first condition that fails names the NOT MEASURED reason.
func gradeL96Cell(o l96Obs, first, last l96Control) l96Cell {
	nm := func(why string) l96Cell { return l96Cell{ID: o.ID, Outcome: l96NotMeasured, Why: why} }
	if o.Missing != "" {
		return nm(o.Missing)
	}
	if !o.LineShown {
		return nm("line_not_shown")
	}
	if !l96StateProved(o) {
		return nm("state_not_proved")
	}
	if o.Who == "port49_user" {
		for _, r := range o.Records {
			if v, _ := l96Verdict(r); v == "permit" {
				return nm("unexpected_permit")
			}
		}
		if o.Arrival != ">" || (o.Level != -1 && o.Level != 1) {
			return nm("not_at_level_1")
		}
	}
	if o.Enable == "timeout" || o.Prompts > 3 {
		return nm("prompt_timeout")
	}
	// Back at '>' with no password asked and none of the device's own words: no evidence of what refused it.
	if o.Enable == "unknown" {
		return nm("enable_answer_unknown")
	}

	// A refusal of the secret needs both controls to have accepted it; an acceptance needs both to have refused W.
	switch o.Enable {
	case "refused":
		if !first.Ran || !first.RightAccepted || !last.Ran || !last.RightAccepted {
			return nm("control_failed")
		}
	case "raised":
		if (first.Ran && !first.WrongRefused) || (last.Ran && !last.WrongRefused) {
			return nm("control_accepts_anything")
		}
	}

	if o.Who == "port49_user" {
		c := l96Cell{ID: o.ID}
		switch o.Enable {
		case "raised":
			c.Outcome = "secret_accepted"
			// A '#' is not level 15: IOS XE shows it at any level above 1.
			if o.LevelAfter > 0 && o.LevelAfter < 15 {
				c.Outcome = "raised_below_15"
				c.How = fmt.Sprintf("level %d; ", o.LevelAfter)
			} else if o.LevelAfter == 0 {
				c.How = "level not read; "
			}
		case "refused":
			c.Outcome = "secret_refused"
		case "command_refused":
			c.Outcome = "stopped_at_authorization"
		case "no_prompt_error", "refused_silently":
			c.Outcome = "refused_without_prompt"
		default:
			return nm("enable_not_tried")
		}
		c.How += fmt.Sprintf("%d password prompt(s)", o.Prompts)
		return c
	}

	if !o.Session {
		return l96Cell{ID: o.ID, Outcome: "no_session"}
	}
	c := l96Cell{ID: o.ID}
	if o.WrongSecret && o.Enable == "raised" {
		// The wrong secret raised the account: the console's enable list takes anything (the controls above showed
		// that the device refuses the wrong secret elsewhere).
		c.Outcome, c.How = "wrong_secret_accepted", "a wrong enable secret raised the account"
		return c
	}
	if o.Level < 0 {
		// Configuration mode entered is what the PASS clause asks for; an unread level must not hide it.
		if o.Config != "entered" {
			return nm("level_not_read")
		}
		c.Outcome, c.How = "privileged", "on_arrival; level not read"
		if o.Enable == "raised" {
			c.How = "by_enable; level not read"
		}
		return c
	}
	switch {
	case o.Level <= 1:
		c.Outcome = "unprivileged"
		c.How = "enable " + o.Enable
	case o.Level < 15:
		c.Outcome = "raised_no_config"
		c.How = fmt.Sprintf("level %d", o.Level)
	default:
		switch o.Config {
		case "entered":
			c.Outcome = "privileged"
			c.How = "on_arrival"
			if o.Enable == "raised" {
				c.How = "by_enable"
			}
		case "refused":
			c.Outcome = "raised_no_config"
			c.How = "level 15"
		default:
			return nm("config_not_tried")
		}
	}
	return c
}

func l96Measured(c l96Cell) bool { return c.Outcome != l96NotMeasured }

// gradeL96 grades a run. PASS iff, under NEW with port49d stopped, break-glass reaches configuration mode over SSH
// and on the console (on IOS XE, with a candidate if needed), and no port49 user's cell gives privileged mode under
// NEW. A FAIL is an answer. A cell the clause needs that was not measured makes the row NOT MEASURED.
func gradeL96(r l96Run) l96Grade {
	var g l96Grade
	cells := make([]l96Cell, len(r.Cells))
	for i, o := range r.Cells {
		cells[i] = gradeL96Cell(o, r.First, r.Last)
	}

	// A candidate's effect on another account is only known against the account's own baseline.
	baseline := func(path string) bool {
		for i, o := range r.Cells {
			if o.Who == "low" && o.Lines == "new" && o.State == "stopped" && o.Path == path && l96Measured(cells[i]) {
				return true
			}
		}
		return false
	}
	for i, o := range r.Cells {
		if o.Who == "low" && strings.HasPrefix(o.Lines, "new+") && l96Measured(cells[i]) && !baseline(o.Path) {
			cells[i] = l96Cell{ID: o.ID, Outcome: l96NotMeasured, Why: "baseline_failed"}
		}
	}
	g.Cells = cells

	find := func(pred func(l96Obs) bool) (l96Cell, bool) {
		for i, o := range r.Cells {
			if pred(o) {
				return cells[i], true
			}
		}
		return l96Cell{}, false
	}
	var fails, nms []string
	// need reads one cell the clause depends on. It returns true when the cell was measured as privileged.
	need := func(id string, pred func(l96Obs) bool) bool {
		c, ok := find(pred)
		switch {
		case !ok:
			nms = append(nms, "cell_missing:"+id)
		case !l96Measured(c):
			nms = append(nms, c.Why)
		case c.Outcome != "privileged":
			fails = append(fails, fmt.Sprintf("%s: %s", id, c.Outcome))
		default:
			return true
		}
		return false
	}
	bg := func(lines, path string) func(l96Obs) bool {
		return func(o l96Obs) bool {
			return o.Who == "breakglass" && o.Lines == lines && o.Path == path && o.State == "stopped"
		}
	}

	// (d) the NEW line.
	switch {
	case !r.LineAccepted:
		fails = append(fails, "new_line_refused")
	case !r.LineShown:
		nms = append(nms, "line_not_shown")
	}

	// (a) SSH.
	need("s-new-stopped", bg("new", "ssh"))

	// (b) console, and the words that say which outcome it was.
	g.Console = "not measured"
	priv := func(c l96Cell, ok bool) bool { return ok && c.Outcome == "privileged" }
	switch {
	case !r.HasConsole:
		nms = append(nms, "no_serial_console")
		g.Console = "not measured: this image has no serial console"
	default:
		// IOS XE measures A and B, EOS ES, EC and EL; the cells and the words carry the id, so the two sets are never
		// mixed.
		ca, cb := "A", "B"
		c, ok := find(bg("new", "console"))
		switch {
		case !ok:
			nms = append(nms, "cell_missing:c-new-stopped")
		case !l96Measured(c):
			nms = append(nms, c.Why)
		case c.Outcome == "privileged":
			g.Console = "NEW alone"
		case !strings.HasPrefix(r.Platform, "iosxe"):
			// EOS: NEW alone leaves the console short, so the candidates decide. One that works with port49d
			// stopped carries it; the up and error cells are in the candidates line.
			var works, unmeasured, reasons []string
			for _, id := range l96EOSCandidateIDs {
				cc, cok := find(bg("new+"+id, "console"))
				switch {
				case !cok:
					unmeasured = append(unmeasured, id+" not measured (no cell)")
					reasons = append(reasons, "cell_missing:x-"+id+"-stopped")
				case !l96Measured(cc):
					unmeasured = append(unmeasured, id+" not measured ("+cc.Why+")")
					reasons = append(reasons, cc.Why)
				case cc.Outcome == "privileged":
					works = append(works, id)
				}
			}
			switch {
			case len(works) > 0 && len(unmeasured) == 0 && len(works) == 1:
				g.Console = "only with candidate " + works[0] + ", which works with port49d stopped"
			case len(works) > 0 && len(unmeasured) == 0:
				word := "both"
				if len(works) > 2 {
					word = "all"
				}
				g.Console = l96JoinIDs(works) + ", not NEW alone (" + word + " work with port49d stopped)"
			case len(works) > 0:
				head := "candidate " + works[0] + " works with port49d stopped"
				if len(works) > 1 {
					head = "candidates " + l96JoinIDs(works) + " work with port49d stopped"
				}
				g.Console = head
				for _, u := range unmeasured {
					g.Console += "; candidate " + u // said, not blocking: the one that works answers the console
				}
			case len(unmeasured) > 0:
				nms = append(nms, reasons[0])
			default:
				fails = append(fails, "console: no candidate reaches configuration mode")
				g.Console = "no console option reaches configuration mode (NEW alone and all candidates fail)"
			}
		default:
			// The candidates are measured only when NEW alone leaves the console short.
			a, aok := find(bg("new+"+ca, "console"))
			b, bok := find(bg("new+"+cb, "console"))
			why := func(c l96Cell, ok bool) string {
				if !ok {
					return "no cell"
				}
				return c.Why
			}
			// "only" is said only when the other candidate was measured and fell short. These words are IOS XE's, as
			// the committed 17.13 note has them.
			switch {
			case priv(a, aok) && priv(b, bok):
				g.Console = ca + " and " + cb + ", not NEW alone"
			case priv(a, aok) && ok && l96Measured(b) && bok:
				g.Console = "only with candidate " + ca
			case priv(a, aok):
				g.Console = "candidate " + ca + " works; candidate " + cb + " not measured (" + why(b, bok) + ")"
			case priv(b, bok) && aok && l96Measured(a):
				g.Console = "only with candidate " + cb
			case priv(b, bok):
				g.Console = "candidate " + cb + " works; candidate " + ca + " not measured (" + why(a, aok) + ")"
			case !aok:
				nms = append(nms, "cell_missing:x-"+ca+"-stopped")
			case !bok:
				nms = append(nms, "cell_missing:x-"+cb+"-stopped")
			case !l96Measured(a):
				nms = append(nms, a.Why)
			case !l96Measured(b):
				nms = append(nms, b.Why)
			default:
				fails = append(fails, "console: no candidate reaches configuration mode")
				g.Console = "no console option reaches configuration mode (NEW alone and both candidates fail)"
			}
		}
	}
	{
		ids := []string{"A", "B"}
		if !strings.HasPrefix(r.Platform, "iosxe") {
			ids = l96EOSCandidateIDs
		}
		word := func(lines string) string {
			for i, o := range r.Cells {
				if o.Who == "low" && o.Lines == lines && o.Path == "console" && o.State == "stopped" {
					switch {
					case !l96Measured(cells[i]):
						return "not measured"
					case o.Level == 15:
						return "raised to 15"
					case o.Level < 0:
						return "level not read"
					}
					return fmt.Sprintf("level %d", o.Level)
				}
			}
			return "not measured"
		}
		// An EOS run with no candidate cell at all has nothing to say about them.
		measuredAny := strings.HasPrefix(r.Platform, "iosxe")
		for _, o := range r.Cells {
			measuredAny = measuredAny || strings.HasPrefix(o.Lines, "new+")
		}
		if measuredAny {
			g.Others = "level-1 account on the console: NEW " + word("new")
			for _, id := range ids {
				g.Others += ", " + id + " " + word("new+"+id)
			}
		}
	}

	g.Candidates = l96EOSCandidates(r, cells)

	// (c) a port49 user with the local secret, under NEW.
	seen := map[string]bool{}
	for i, o := range r.Cells {
		// A candidate's own port49-user cell (Lines "new+EC") is the candidates line's, not the row's.
		if o.Who != "port49_user" || o.Lines != "new" {
			continue
		}
		seen[o.State] = true
		switch c := cells[i]; {
		case !l96Measured(c):
			nms = append(nms, c.Why)
		case c.Outcome == "secret_accepted" || c.Outcome == "raised_below_15":
			fails = append(fails, fmt.Sprintf("%s: a port49 user reached privileged mode", o.ID))
		}
	}
	for _, s := range []string{"up", "error", "error-early", "stopped"} {
		if !seen[s] {
			nms = append(nms, "cell_missing:u-new-"+s)
		}
	}

	switch {
	case len(fails) > 0:
		g.Verdict, g.Why = "FAIL", fails[0]
	case len(nms) > 0:
		g.Verdict, g.Why = l96NotMeasured, nms[0]
	default:
		g.Verdict = "PASS"
	}
	// A run is complete when the only thing missing is the console an image does not have, and every cell
	// that could be measured was.
	if g.Verdict == l96NotMeasured && !r.HasConsole && len(fails) == 0 {
		only := true
		for _, w := range nms {
			only = only && w == "no_serial_console"
		}
		for i, o := range r.Cells {
			if o.Path != "console" && !l96Measured(cells[i]) {
				only = false
			}
		}
		g.OnlyConsoleMissing = only
	}

	// Regressions: privileged under OLD, measured and not privileged under NEW.
	for i, o := range r.Cells {
		if o.Lines != "old" || o.Who == "port49_user" || cells[i].Outcome != "privileged" {
			continue
		}
		for j, n := range r.Cells {
			if n.Lines == "new" && n.Who == o.Who && n.Path == o.Path && n.State == o.State &&
				l96Measured(cells[j]) && cells[j].Outcome != "privileged" {
				g.Regressions = append(g.Regressions, fmt.Sprintf("%s %s %s: privileged under OLD, %s under NEW",
					o.State, o.Path, o.Who, cells[j].Outcome))
			}
		}
	}

	// Answers: does each way port49 can fail to say yes fall through on the OLD list?
	for _, a := range []struct{ name, state string }{{"FAIL", "up"}, {"ERROR", "error"}, {"unreachable", "stopped"}} {
		c, ok := find(func(o l96Obs) bool { return o.Who == "port49_user" && o.Lines == "old" && o.State == a.state })
		switch {
		case !ok || !l96Measured(c):
			why := "cell missing"
			if ok {
				why = c.Why
			}
			g.Answers = append(g.Answers, fmt.Sprintf("%s: not measured (%s)", a.name, why))
		case c.Outcome == "secret_accepted":
			g.Answers = append(g.Answers, fmt.Sprintf("%s: falls through to the local secret on the OLD list", a.name))
		case c.Outcome == "secret_refused" && a.name == "FAIL":
			g.Answers = append(g.Answers, "FAIL: final, a port49 deny is final for enable on the OLD list")
		case c.Outcome == "stopped_at_authorization":
			g.Answers = append(g.Answers, fmt.Sprintf("%s: refused at authorization, before any password was asked, on the OLD list", a.name))
		default:
			g.Answers = append(g.Answers, fmt.Sprintf("%s: %s on the OLD list", a.name, c.Outcome))
		}
	}
	// The EOS shape: the ERROR that began at the password step let the local secret in; the ERROR that was already
	// there when `enable` was typed, a FAIL and a stopped port49d did not. Said only when all three were measured
	// as refused, and the error cell as accepted.
	oldUser := func(state string) (l96Cell, bool) {
		c, ok := find(func(o l96Obs) bool { return o.Who == "port49_user" && o.Lines == "old" && o.State == state })
		return c, ok && l96Measured(c)
	}
	refusedOut := func(c l96Cell, ok bool) bool {
		return ok && (c.Outcome == "secret_refused" || c.Outcome == "stopped_at_authorization" || c.Outcome == "refused_without_prompt")
	}
	if e, ok := oldUser("error"); ok && e.Outcome == "secret_accepted" &&
		refusedOut(oldUser("up")) && refusedOut(oldUser("stopped")) && refusedOut(oldUser("error-early")) {
		g.Answers = append(g.Answers, "on the OLD list the local secret worked when the ERROR began after `enable` was authorized, at the password step, and was refused when port49d was already answering ERROR, when it was stopped, and on FAIL")
	}
	return g
}
