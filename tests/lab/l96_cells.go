package lab

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// L96's graders (spec §15 L96). They are pure: they read what a cell saw and say what it means. They hold no
// device text and no credential, so a failure message built from them cannot leak either.
//
// The rule that shapes all of it: a refusal counts only with a positive control that shows the same secret works.
// A cell whose conditions fail is NOT MEASURED and names the condition. A timeout, a dropped session or an unknown
// prompt is never graded as a refusal or as level 15.

// l96Obs is what one cell saw. It holds no device text and no credential.
type l96Obs struct {
	ID        string   // "c-new-stopped"
	Lines     string   // "old", "new", "new+A", "new+B", "local"
	State     string   // "up", "error", "error-early", "stopped"
	Who       string   // "breakglass", "low", "port49_user"
	Path      string   // "ssh", "console"
	LineShown bool     // the enable line in force read back as Lines'
	StateOK   bool     // the state was proved (daemon port, port49's records)
	Session   bool     // a CLI opened
	Arrival   string   // ">", "#", "" when unknown
	Level     int      // from show privilege; -1 when not read
	Config    string   // "entered", "refused", "not_tried"
	Enable    string   // "not_tried", "raised", "refused", "command_refused", "timeout"
	Prompts   int      // password prompts answered
	Records   []string // port49's "verdict reason" for each record the cell caused, in order
	Missing   string   // a condition the harness already knows, "" otherwise
}

// l96Control is one run of the positive control (cells p1 and p2).
type l96Control struct{ RightAccepted, WrongRefused, Ran bool }

type l96Run struct {
	Platform     string
	HasConsole   bool
	Cells        []l96Obs
	First, Last  l96Control // p1, p2
	LineAccepted bool       // cell d
	LineText     string     // cell d, as the device shows it
}

// l96Cell is a graded cell. Why names the NOT MEASURED condition.
type l96Cell struct{ ID, Outcome, How, Why string }

type l96Grade struct {
	Verdict     string // "PASS", "FAIL", "NOT MEASURED"
	Why         string
	Cells       []l96Cell
	Regressions []string
	Answers     []string // FAIL, ERROR and unreachable on the OLD list
}

const l96NotMeasured = "NOT MEASURED"

var (
	l96LevelRE   = regexp.MustCompile(`(?m)^[ \t]*Current privilege level is (\d+)[ \t]*\r?$`)
	l96LogLineRE = regexp.MustCompile(`^[A-Z][a-z]{2} +\d+ +\d\d:\d\d:\d\d`)
)

// l96Level reads the privilege level from show privilege's answer, and only from it: a '#' prompt says nothing,
// because IOS XE shows '#' at any level above 1. -1 when the line is not there.
func l96Level(showPrivilege string) int {
	m := l96LevelRE.FindAllStringSubmatch(showPrivilege, -1)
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
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(node) + `(?:\([^)]*\))?([>#])$`)
	lines := strings.Split(transcript, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" || strings.HasPrefix(l, "*") || strings.HasPrefix(l, "%") || l96LogLineRE.MatchString(l) {
			continue
		}
		if m := re.FindStringSubmatch(l); m != nil {
			return m[1]
		}
		return ""
	}
	return ""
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
	case "new", "new+A", "new+B":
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
	for _, l := range strings.Split(showRun, "\n") {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}

// l96CandidateLines are the IOS XE console fixes: A gives the console line level 15; B authorizes the console from
// the local database, so each account keeps its own level. Both are pushed in configuration mode.
func l96CandidateLines(id string) (set, undo []string) {
	switch id {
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
	return nil, nil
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
	// A console login on a device whose console list is local never reaches port49, so there is nothing to see.
	needRecords := !(o.Path == "console" && o.Who != "port49_user")
	switch o.State {
	case "stopped":
		return len(o.Records) == 0
	case "up":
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
		case "refused":
			c.Outcome = "secret_refused"
		case "command_refused":
			c.Outcome = "stopped_at_authorization"
		default:
			return nm("enable_not_tried")
		}
		c.How = fmt.Sprintf("%d password prompt(s)", o.Prompts)
		return c
	}

	if !o.Session {
		return l96Cell{ID: o.ID, Outcome: "no_session"}
	}
	if o.Level < 0 {
		return nm("level_not_read")
	}
	c := l96Cell{ID: o.ID}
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
	switch want := l96EnableLine(r.Platform, "new"); {
	case !r.LineAccepted:
		fails = append(fails, "new_line_refused")
	case !l96LineShown(want, r.LineText):
		nms = append(nms, "line_not_shown")
	}

	// (a) SSH.
	need("s-new-stopped", bg("new", "ssh"))

	// (b) console.
	switch {
	case !r.HasConsole:
		nms = append(nms, "no_serial_console")
	case strings.HasPrefix(r.Platform, "iosxe"):
		c, ok := find(bg("new", "console"))
		switch {
		case !ok:
			nms = append(nms, "cell_missing:c-new-stopped")
		case !l96Measured(c):
			nms = append(nms, c.Why)
		case c.Outcome == "privileged":
		default:
			// The candidates are measured only when NEW alone leaves the console short.
			a, aok := find(bg("new+A", "console"))
			b, bok := find(bg("new+B", "console"))
			switch {
			case aok && a.Outcome == "privileged", bok && b.Outcome == "privileged":
			case !aok:
				nms = append(nms, "cell_missing:x-A-stopped")
			case !bok:
				nms = append(nms, "cell_missing:x-B-stopped")
			case !l96Measured(a):
				nms = append(nms, a.Why)
			case !l96Measured(b):
				nms = append(nms, b.Why)
			default:
				fails = append(fails, "console: no candidate reaches configuration mode")
			}
		}
	default:
		need("c-new-stopped", bg("new", "console"))
	}

	// (c) a port49 user with the local secret, under NEW.
	seen := map[string]bool{}
	for i, o := range r.Cells {
		if o.Who != "port49_user" || !strings.HasPrefix(o.Lines, "new") {
			continue
		}
		seen[o.State] = true
		switch c := cells[i]; {
		case !l96Measured(c):
			nms = append(nms, c.Why)
		case c.Outcome == "secret_accepted":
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
		default:
			g.Answers = append(g.Answers, fmt.Sprintf("%s: %s on the OLD list", a.name, c.Outcome))
		}
	}
	return g
}
