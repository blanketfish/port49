package lab

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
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
	if sel == "iosxe" {
		ids = append(ids, "F")
	}
	return ids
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
// matches. Blocks with the same position keep the file's order. It is decided by the run, not by this table: D moves the
// stopping points L97 measured, so if it wins they are measured before it ships. A block no pattern matches is an error,
// so a line added to the file shows up here and is not silently dropped.
//
// The order: the servers and the group; the console block; the enable line; the login and exec lists; accounting; the
// operator rung's `privilege` line and `commands 1` and `7`; `config-commands`; and `commands 15` last of all. On EOS
// accounting comes ahead of `commands all`, which goes last. If nothing follows the line that turns authorization on,
// nothing is left to refuse.
var l98OrderD = []*regexp.Regexp{
	regexp.MustCompile(`^aaa new-model$`),
	regexp.MustCompile(`^(ip tacacs |tacacs-server host |tacacs server |aaa group server tacacs\+ )`),
	regexp.MustCompile(`^(aaa authentication login CONSOLE |aaa authorization (exec|commands \d+) CONSOLE |line con 0$|aaa authorization console$)`),
	regexp.MustCompile(`^aaa authentication enable default `),
	regexp.MustCompile(`^aaa (authentication login default |authorization exec default )`),
	regexp.MustCompile(`^aaa accounting `),
	regexp.MustCompile(`^(privilege exec level \d+ |aaa authorization commands (1|7) default )`),
	regexp.MustCompile(`^aaa authorization config-commands$`),
	regexp.MustCompile(`^aaa authorization commands (15|all) default `),
}

// l98OrderDFor returns the lines in order D. An error names the first line no pattern places.
func l98OrderDFor(lines []string) ([]string, error) {
	blocks := l98Blocks(lines)
	type placed struct {
		pos int
		b   l98Block
	}
	var ps []placed
	for _, b := range blocks {
		pos := -1
		for i, re := range l98OrderD {
			if re.MatchString(b[0]) {
				pos = i
				break
			}
		}
		if pos < 0 {
			return nil, fmt.Errorf("order D places no line like %q: the file has a line the order table does not know", b[0])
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

// l98BackOutLines reads the back-out out of the IOS XE file's comments: the lines indented eight spaces after "To back
// this out", in order, with the eight spaces taken off and the rest (a single space under `line con 0`) kept. A file
// that has none is an error, so the test notices a file that changed its comment.
func l98BackOutLines(raw string) ([]string, error) {
	return l98CommentBlock(raw, "To back this out")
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
	Reload        string // port49d's reload line for an inventory change
	NoRecords     bool   // the cell needed port49's record for each line after authorization came on, and a line had none
	Local         bool   // a line was accepted by the router answering itself with no port49 record (the 30 to 39 s window)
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
	on := false
	for _, l := range o.Lines {
		if on && l.Verdict == "accepted" && !slices.ContainsFunc(l.Records, func(r string) bool { return strings.HasPrefix(r, "authorize_command ") }) {
			return true
		}
		if l.Verdict == "accepted" && strings.HasPrefix(strings.TrimSpace(l.Text), "aaa authorization commands ") {
			on = true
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
	if o.ID != "C" {
		if ctl := r.cell("C"); ctl == nil {
			return nm("control_not_run")
		} else if g := gradeL98Cell(*ctl, l98Run{Platform: r.Platform}); g.Outcome != "PASS" {
			return nm("control_failed")
		}
	}
	if o.Missing != "" {
		return nm(o.Missing)
	}
	if !o.StateOK {
		return nm("state_not_proved")
	}
	switch o.ID {
	case "A1":
		return gradeL98A1(o, c)
	case "B":
		return gradeL98B(o, c)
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
		return nm(fmt.Sprintf("accepted_but_not_in_the_config_lines_%v", o.NotShown))
	default:
		return nm("config_not_read_back")
	}
	what := "every line was accepted and the config shows it"
	if o.ID == "A2" {
		what = "every back-out line was accepted and reads back as gone"
	}
	if o.ID == "B1" {
		what = "the paste was finished and the config shows every line"
	}
	c.Outcome = "PASS"
	c.How = fmt.Sprintf("%s (%d lines, %s)", what, len(o.Lines), o.readBackWords())
	return c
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
	xe := strings.HasPrefix(o.Platform, "iosxe")
	if xe && (o.Console == "" || o.Console == "unknown") {
		return nm("console_not_read")
	}
	var bad []string
	if o.PortUser != "in" {
		bad = append(bad, "a port49 user could not log in over SSH")
	}
	if xe && o.Console != "config" {
		bad = append(bad, "break-glass did not reach configuration mode on the console ("+o.Console+")")
	}
	if len(bad) > 0 {
		c.Outcome, c.How = "FAIL", strings.Join(bad, "; ")
		return c
	}
	c.Outcome = "PASS"
	c.How = "a port49 user logged in over SSH"
	if xe {
		c.How += " and break-glass reached configuration mode on the console"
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
	for _, l := range o.Lines {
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
	pass := func(id string) bool { return byID[id].Outcome == "PASS" }
	var out []string
	switch {
	case g.Why == "control_failed":
		return "The control (C, port49d stopped) failed, so no other cell is measured: the harness or the file is at fault."
	case pass("A") && pass("A1"):
		out = append(out, "Paste first, then add the router to the inventory: measured (A and A1).")
	case pass("C") && !pass("A"):
		out = append(out, "Only the control passed: the paste with port49d running does not finish on a router that is not in the inventory, so the order must change before release.")
	}
	if pass("B1") {
		out = append(out, "Locked out partway? Take the router out of the inventory, and finish the paste: measured (B1).")
	}
	if pass("D") {
		out = append(out, "Order D finished with the router in the inventory from the start; its stopping points still have to be measured before it ships.")
	}
	return strings.Join(out, " ")
}
