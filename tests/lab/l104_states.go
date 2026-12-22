//go:build lab

package lab

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// L104 (spec section 15): what a device sees when the session etcd reaches its quota under a running port49d, and after the
// recovery that the etcd page gives. The cells run against an l104Rig, so that a fake can stand in for the device and etcd in the unit
// tests; l104_rig_test.go is the real one.

const (
	l104FillKey = "/lab-fill" // the only key the fill writes: outside port49's prefix
	l104Closed  = "closing every listener"
	l104Opens   = "5 consecutive write probes were accepted"
	l104Listens = "listening on "
	// l104CloseBy is the longest a close may take with nothing to write: one scheduled probe (10 s) and its timeout (500 ms).
	l104CloseBy = 11 * time.Second
	// l104RefusedClose is how soon a refused write of a request closes port49d, with a second for the poll.
	l104RefusedClose = 2 * time.Second
	// l104OpenBy is the page's "about a minute": five probes 10 s apart after a disarm at any point between two (50 to 60 s), and room
	// for a slow machine.
	l104OpenBy = 75 * time.Second
	// l104CloseSlack is how long before a login's record a close line may be and still be the login's: the record and the line are
	// stamped by different clocks of one host, and the watcher's stamp is up to a poll late.
	l104CloseSlack = 50 * time.Millisecond
	l104BackFor    = 3 * time.Minute
	l104BackEach   = 5 * time.Second
)

// l104Result is one request to the device: the device's own words, how long it took, and what port49 recorded for it.
type l104Result struct {
	In      bool // the login was granted, or the command ran
	Said    string
	Took    time.Duration
	Records []string // "event verdict reason" of each port49 record the request made
	// RecordAt is the time of port49's first record of the request, from the record itself; zero when there is none.
	RecordAt time.Time
}

func (r l104Result) recorded() bool { return len(r.Records) > 0 }

// l104Line is one command of the page's block as it ran.
type l104Line struct {
	Cmd    string
	Exit   int
	Took   time.Duration
	Output string // sizes and alarm names only; never a key or a value
	DBFrom int64  // the member's DB size before it and after it, -1 when it could not be read
	DBTo   int64
	// InFrom and InTo are DB SIZE IN USE: what is still data. A size near the quota with a small in-use size is free space that
	// a defrag has not given back.
	InFrom int64
	InTo   int64
}

// l104Mark is where port49d's logs and records stood: what came after it is the cell's own.
type l104Mark struct {
	Err int64
	Rec int64
}

type l104Watch interface {
	// At is when the line was first seen, if it has been.
	At() (time.Time, bool)
}

type l104Session interface {
	Run(cmd string) l104Result
	Close()
}

type l104Rig interface {
	Now() time.Time
	Sleep(d time.Duration)

	// Etcd, as its root.
	Fill() error // overwrite l104FillKey with 512 KiB of random bytes until etcd refuses for space
	Alarms() (string, error)
	DBSize() (size, inUse int64, err error)
	Run(setup []string, line string) l104Line

	// port49d.
	Mark() l104Mark
	Watch(m l104Mark, text string) l104Watch
	Listens() bool

	// The device. Mint says why it could not when the token is empty.
	Mint() (tok, said string)
	Open(tok string) (l104Session, error)
	Login(tok string) l104Result
	BreakGlass() l104Result
	// Settle waits until port49 has recorded nothing new for a few seconds, so that nothing from an earlier cell (an accounting
	// STOP of a session that ended) writes to the next fill.
	Settle() bool
}

// l104Cell is one cell of the note.
type l104Cell struct{ ID, Verdict, Obs string }

// l104Out is a run: the cells, in order, and what the run says beside them.
type l104Out struct {
	Cells []l104Cell
	Facts []string
}

func (o l104Out) cell(id string) *l104Cell {
	for i := range o.Cells {
		if o.Cells[i].ID == id {
			return &o.Cells[i]
		}
	}
	return nil
}

// Problems are the cells that are FAIL or INVALID, one line each.
func (o l104Out) Problems() []string {
	var out []string
	for _, c := range o.Cells {
		if c.Verdict == "FAIL" || c.Verdict == "INVALID" {
			out = append(out, fmt.Sprintf("cell %s %s: %s", c.ID, c.Verdict, c.Obs))
		}
	}
	return out
}

var l104Assign = regexp.MustCompile(`^[a-z_][a-z0-9_]*=`)

// l104Block is the commands of the make-room block on the etcd page, one per line, without the comments after them. A page without the
// block is INVALID: the run would measure commands that are not the page's.
func l104Block(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	page := string(raw)
	i := strings.Index(page, "{#etcd-make-room}")
	if i < 0 {
		return nil, fmt.Errorf("%s has no section with the anchor etcd-make-room", path)
	}
	rest := page[i:]
	// The fence may carry a title: ```sh title="On an etcd server".
	open := strings.Index(rest, "```sh")
	if open < 0 {
		return nil, fmt.Errorf("the section etcd-make-room in %s has no sh block", path)
	}
	eol := strings.Index(rest[open:], "\n")
	if eol < 0 {
		return nil, fmt.Errorf("the section etcd-make-room in %s has no sh block", path)
	}
	body, _, ok := strings.Cut(rest[open+eol+1:], "```")
	if !ok {
		return nil, fmt.Errorf("the sh block of etcd-make-room in %s is not closed", path)
	}
	var lines []string
	for _, l := range strings.Split(body, "\n") {
		if cmd, _, _ := strings.Cut(l, "  #"); strings.TrimSpace(cmd) != "" {
			lines = append(lines, strings.TrimSpace(cmd))
		}
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("the sh block of etcd-make-room in %s is empty", path)
	}
	return lines, nil
}

// l104Run is one run of the cells. mask is the note's: it takes every secret out of a line before it is kept.
type l104Run struct {
	rig   l104Rig
	block []string
	mask  func(string) string
	out   l104Out
	// s is the session kept open from cell S, nil when it could not be opened.
	s l104Session
	// mark is where port49d's logs and records stood before the last fill, and fillAt when it was done.
	mark   l104Mark
	fillAt time.Time
	// tokC is the token the login of cell C types: minted before the first fill, as the broker cannot mint on a full etcd.
	tokC string
}

func l104Took(d time.Duration) string { return d.Round(10 * time.Millisecond).String() }

func (x *l104Run) add(id, verdict, obs string) {
	x.out.Cells = append(x.out.Cells, l104Cell{id, verdict, x.mask(obs)})
}

func (x *l104Run) fact(f string) { x.out.Facts = append(x.out.Facts, x.mask(f)) }

// notMeasured closes every cell from id on as NOT MEASURED, with why.
func (x *l104Run) notMeasured(from string, why string) {
	ids := []string{"S", "W", "C", "R", "B", "T"}
	for i, id := range ids {
		if id == from {
			for _, rest := range ids[i:] {
				x.add(rest, "NOT MEASURED", why)
			}
			return
		}
	}
}

// what says a result in words: the device's own, the time, and port49's record.
func (r l104Result) what() string {
	state := "refused or failed"
	if r.In {
		state = "answered"
	}
	rec := "no port49 record"
	if r.recorded() {
		rec = "port49 recorded " + strings.Join(r.Records, ", ")
	}
	return fmt.Sprintf("%s in %s (%q), %s", state, l104Took(r.Took), oneLineMax(r.Said, 120), rec)
}

func (x *l104Run) run() l104Out {
	if !x.cellS() {
		return x.out
	}
	if !x.fill("W") {
		return x.out
	}
	closeLine := x.cellW()
	if !x.cellC(closeLine) {
		x.notMeasured("R", "cell C found no way in; stopped: the run changed nothing more")
		return x.out
	}
	if !x.cellR() {
		return x.out
	}
	x.cellB()
	x.cellT()
	return x.out
}

// fill makes etcd full and checks the alarm. A fill that left no NOSPACE makes every cell from `from` on NOT MEASURED.
func (x *l104Run) fill(from string) bool {
	x.mark = x.rig.Mark()
	if err := x.rig.Fill(); err != nil {
		x.notMeasured(from, "the fill failed: "+err.Error())
		return false
	}
	alarms, err := x.rig.Alarms()
	if err != nil || !strings.Contains(alarms, "NOSPACE") {
		x.notMeasured(from, fmt.Sprintf("etcd did not raise NOSPACE after the fill (alarm list: %q, error %v), so nothing after it measures a full etcd", alarms, err))
		return false
	}
	x.fillAt = x.rig.Now()
	return true
}

// cellS: a port49 user opens a session and runs a command. It stays open for the cells after.
func (x *l104Run) cellS() bool {
	tok, said := x.rig.Mint()
	if tok == "" {
		x.add("S", "INVALID", "port49 minted no token for the session: "+said)
		x.notMeasured("W", "cell S did not open its session")
		return false
	}
	s, err := x.rig.Open(tok)
	if err != nil {
		x.add("S", "INVALID", "the session did not open: "+err.Error())
		x.notMeasured("W", "cell S did not open its session")
		return false
	}
	r := s.Run("show version")
	if !r.In {
		s.Close()
		x.add("S", "INVALID", "`show version` in the new session: "+r.what())
		x.notMeasured("W", "cell S did not run a command")
		return false
	}
	x.s = s
	x.tokC, said = x.rig.Mint()
	if x.tokC == "" {
		x.add("S", "INVALID", "port49 minted no token for cell C: "+said)
		x.notMeasured("W", "cell S could not mint the token cell C needs")
		return false
	}
	x.add("S", "PASS", "a port49 user's session, kept open; `show version`: "+r.what())
	return true
}

// cellW: etcd is filled. Right after, in S a command, break-glass over SSH and a mint, each with its time from the fill and whether
// the close line had been said when it began. Then the wait for the close line. Returns when the close line was first seen.
func (x *l104Run) cellW() (closedAt time.Time) {
	closed := x.rig.Watch(x.mark, l104Closed)
	fillAt := x.fillAt
	type step struct {
		name string
		at   time.Duration
		pre  bool // the close line had been said when it began
		r    l104Result
	}
	var steps []step
	begin := func(name string, do func() l104Result) {
		start := x.rig.Now()
		_, said := closed.At()
		r := do()
		steps = append(steps, step{name, start.Sub(fillAt), said, r})
	}
	begin("`show version` in the open session", func() l104Result { return x.s.Run("show version") })
	begin("break-glass over SSH", func() l104Result { return x.rig.BreakGlass() })
	var mintSaid string
	begin("a mint", func() l104Result {
		t0 := x.rig.Now()
		tok, said := x.rig.Mint()
		mintSaid = said
		return l104Result{In: tok != "", Said: said, Took: x.rig.Now().Sub(t0)}
	})
	at, ok := x.waitFor(closed, fillAt, 15*time.Second, 250*time.Millisecond)
	var b strings.Builder
	for _, s := range steps {
		before := "after the close line"
		if !s.pre {
			before = "before the close line"
		}
		fmt.Fprintf(&b, "%s, started %s after the fill, %s: %s; ", s.name, l104Took(s.at), before, s.r.what())
	}
	if !ok {
		x.add("W", "FAIL", b.String()+"port49d said no close within 15 s of the fill; the page says about 10 seconds")
		return time.Time{}
	}
	took := at.Sub(fillAt)
	fmt.Fprintf(&b, "port49d's close line came %s after the fill (nothing in W makes port49d write, so the scheduled probe closes it, up to 10.5 s)", l104Took(took))
	bg := steps[1]
	switch {
	case took > l104CloseBy:
		x.add("W", "FAIL", b.String()+": later than the 11 s the page promises")
	case !bg.r.In && bg.pre:
		x.add("W", "FAIL", b.String()+": break-glass was refused after port49d had said it closed (a lockout)")
	case !bg.r.In && !bg.r.recorded():
		x.add("W", "FAIL", b.String()+": break-glass was refused with no port49 record, so the device refused it by itself, which the page does not say")
	default:
		x.add("W", "OBSERVED", b.String()+"; the mint said: "+oneLineMax(mintSaid, 160))
	}
	return at
}

// waitFor is when the watcher saw the line, looking at least once however long the steps before took, and then until limit after
// from. The time it gives is the watcher's: a step that ran past the limit does not hide a line that was there.
func (x *l104Run) waitFor(w l104Watch, from time.Time, limit, every time.Duration) (time.Time, bool) {
	for {
		if at, ok := w.At(); ok {
			return at, true
		}
		if x.rig.Now().Sub(from) >= limit {
			return time.Time{}, false
		}
		x.rig.Sleep(every)
	}
}

// cellC: after the close line. The open session, break-glass (MUST get in), a port49 user's login with the token minted before the fill.
func (x *l104Run) cellC(closedAt time.Time) bool {
	if closedAt.IsZero() {
		x.add("C", "NOT MEASURED", "port49d never said it closed, so there is no state C to look at")
		return true
	}
	listensBefore := x.rig.Listens()
	sess := x.s.Run("show version")
	bg := x.rig.BreakGlass()
	tok := x.rig.Login(x.tokC)
	obs := fmt.Sprintf("TACACS+ listened: %v; open session `show version`: %s; break-glass: %s; a port49 user's token login: %s",
		listensBefore, sess.what(), bg.what(), tok.what())
	switch {
	case !bg.In:
		x.add("C", "FAIL", obs+": break-glass was refused after port49d closed its listeners: a lockout, and a bug to fix before anything else here changes")
		return false
	case listensBefore:
		x.add("C", "FAIL", obs+": port49d listens after it said it closed")
	case tok.In:
		x.add("C", "FAIL", obs+": a token login worked on a full etcd")
	default:
		x.add("C", "OBSERVED", obs)
	}
	return true
}

// runBlock runs the page's block line by line and returns what each did.
func (x *l104Run) runBlock() (lines []l104Line, listenedBeforeDisarm bool) {
	var setup []string
	listens := x.rig.Watch(x.mark, l104Listens) // since the fill: the listening line of the start does not count
	for _, cmd := range x.block {
		if l104Assign.MatchString(cmd) {
			setup = append(setup, cmd)
			continue
		}
		if strings.Contains(cmd, "alarm disarm") {
			if _, ok := listens.At(); ok || x.rig.Listens() {
				listenedBeforeDisarm = true
			}
		}
		l := x.rig.Run(setup, cmd)
		lines = append(lines, l)
	}
	return lines, listenedBeforeDisarm
}

func (x *l104Run) blockSaid(lines []l104Line) string {
	var parts []string
	for _, l := range lines {
		size := ""
		if l.DBFrom >= 0 || l.DBTo >= 0 {
			size = fmt.Sprintf(", DB size %d to %d bytes, in use %d to %d bytes", l.DBFrom, l.DBTo, l.InFrom, l.InTo)
		}
		parts = append(parts, fmt.Sprintf("`%s` exit %d in %s%s", l.Cmd, l.Exit, l104Took(l.Took), size))
	}
	return strings.Join(parts, "; ")
}

func l104Failed(lines []l104Line) (cmd string, ok bool) {
	for _, l := range lines {
		if l.Exit != 0 {
			return l.Cmd, false
		}
	}
	return "", true
}

// cellR: the page's block, line by line; then the time from the disarm to the opening.
func (x *l104Run) cellR() bool {
	opened := x.rig.Watch(x.mark, l104Opens)
	listens := x.rig.Watch(x.mark, l104Listens)
	lines, early := x.runBlock()
	disarmedAt := x.rig.Now()
	var listenAt time.Time
	ok := false
	for x.rig.Now().Sub(disarmedAt) < l104OpenBy+30*time.Second {
		if listenAt, ok = listens.At(); ok {
			break
		}
		x.rig.Sleep(500 * time.Millisecond)
	}
	acceptedAt, accepted := opened.At()
	obs := "the block from etcd.md: " + x.blockSaid(lines)
	if accepted {
		obs += "; the five accepted probes line " + l104Took(acceptedAt.Sub(disarmedAt)) + " after the disarm"
	}
	if ok {
		obs += "; port49d listening " + l104Took(listenAt.Sub(disarmedAt)) + " after the disarm"
	}
	switch cmd, good := l104Failed(lines); {
	case early:
		x.add("R", "FAIL", obs+": port49d listened before the alarm was disarmed")
	case !good:
		x.add("R", "FAIL", obs+": `"+cmd+"` failed")
	case !ok:
		x.add("R", "FAIL", obs+": port49d did not listen within "+l104Took(l104OpenBy+30*time.Second)+" of the disarm")
	case listenAt.Sub(disarmedAt) > l104OpenBy:
		x.add("R", "FAIL", obs+": later than the 75 s that the page's 'about a minute' allows")
	default:
		x.add("R", "PASS", obs)
		return true
	}
	x.notMeasured("B", "cell R did not open port49d again")
	return false
}

// cellB: from the listening line, the open session, then a port49 user every 5 s with a new token until in or 3 minutes.
func (x *l104Run) cellB() {
	start := x.rig.Now()
	sess := x.s.Run("show version")
	tries, refused := 0, 0
	var last l104Result
	var said []string
	in := false
	for x.rig.Now().Sub(start) < l104BackFor {
		tok, why := x.rig.Mint()
		tries++
		if tok == "" {
			refused++
			said = append(said, fmt.Sprintf("try %d: no token (%s)", tries, oneLineMax(why, 80)))
		} else {
			last = x.rig.Login(tok)
			said = append(said, fmt.Sprintf("try %d: %s", tries, last.what()))
			if last.In {
				in = true
				break
			}
			refused++
		}
		x.rig.Sleep(l104BackEach)
	}
	obs := fmt.Sprintf("open session `show version`, kept since cell S: %s; a port49 user tried every 5 s, a new token each: %d tries, %d refused, %s from the listening line; %s",
		sess.what(), tries, refused, l104Took(x.rig.Now().Sub(start)), strings.Join(said, "; "))
	if !in {
		x.add("B", "FAIL", obs+": nobody got in within 3 minutes")
		return
	}
	x.add("B", "PASS", obs)
}

// cellT: filled again, a login with a token minted before the fill, then the block a second time. The login counts only if port49
// recorded it, and the close is timed from that record: the SSH handshake before it, and a scheduled probe that closed port49d
// before the login arrived, are not what the cell measures. When the probe did win, the cell is tried once more in the same run,
// after the recovery block and the reopening, and the note says that the first try measured nothing and why.
func (x *l104Run) cellT() {
	if x.s != nil {
		x.s.Close() // its accounting STOP goes out now, while etcd takes writes
		x.s = nil
	}
	again, why := x.tryT(true)
	if !again {
		return
	}
	x.fact("the first try of cell T measured nothing (" + why + "); it was tried once more, after the recovery block and the reopening")
	lines, _ := x.runBlock()
	listens := x.rig.Watch(x.mark, l104Listens)
	if _, ok := x.waitFor(listens, x.rig.Now(), l104OpenBy+30*time.Second, 500*time.Millisecond); !ok {
		x.add("T", "NOT MEASURED", "the first try measured nothing ("+why+"), and port49d did not listen again within "+
			l104Took(l104OpenBy+30*time.Second)+" of the recovery block ("+x.blockSaid(lines)+"), so there was no second try")
		return
	}
	x.tryT(false)
}

// tryT is one try of cell T. It adds the cell, except when it is the first try, measured nothing, and says so (again, with why).
func (x *l104Run) tryT(first bool) (again bool, why string) {
	if !x.rig.Settle() {
		x.fact("port49's decision log was still growing 30 s after the last request when the fill for cell T began, so a write left " +
			"over from an earlier cell may explain an early close")
	}
	tok, said := x.rig.Mint()
	if tok == "" {
		x.add("T", "INVALID", "port49 minted no token for the second fill: "+said)
		return false, ""
	}
	if !x.fill("T") {
		return false, ""
	}
	closed := x.rig.Watch(x.mark, l104Closed)
	loginAt := x.rig.Now()
	r := x.rig.Login(tok)
	at, ok := x.waitFor(closed, loginAt, 15*time.Second, 100*time.Millisecond)
	obs := "a token login right after the second fill: " + r.what()
	nothing := func(why string) (bool, string) {
		if first {
			return true, why
		}
		x.add("T", "NOT MEASURED", obs+": "+why+" (the second try, so the cell stays unmeasured)")
		return false, ""
	}
	switch {
	case !r.recorded() || r.RecordAt.IsZero():
		return nothing("port49 did not record the login, so a close cannot be put to it")
	case !ok:
		x.add("T", "FAIL", obs+"; port49d said no close within 15 s of the login: it waits for the scheduled probe, not the refused write")
		return false, ""
	case at.Before(r.RecordAt.Add(-l104CloseSlack)):
		return nothing("port49d's close line came " + l104Took(r.RecordAt.Sub(at)) + " before the login's record, so the scheduled probe closed it, not this login")
	}
	took := max(at.Sub(r.RecordAt), 0)
	obs += "; port49d's close line came " + l104Took(took) + " after port49's record of the login"
	lines, early := x.runBlock()
	obs += "; the block again: " + x.blockSaid(lines)
	switch cmd, good := l104Failed(lines); {
	case took > l104RefusedClose:
		x.add("T", "FAIL", obs+": later than 2 s")
	case early:
		x.add("T", "FAIL", obs+": port49d listened before the alarm was disarmed")
	case !good:
		x.add("T", "FAIL", obs+": `"+cmd+"` failed")
	default:
		x.add("T", "PASS", obs)
	}
	return false, ""
}

// l104Refusals are what a device prints for a command it will not run.
var l104Refusals = []string{"Authorization failed", "Authorization denied", "Invalid input", "Authentication failed"}

// l104Granted says whether a device's output is a command that ran, not a refusal.
func l104Granted(out string) bool {
	if strings.TrimSpace(out) == "" {
		return false
	}
	for _, r := range l104Refusals {
		if strings.Contains(out, r) {
			return false
		}
	}
	return true
}

// l104LoggedIn says whether a login that ran `show version` was granted: no error, and output that is a command that ran. No output
// at all (firstOut says "nothing") is not a login.
func l104LoggedIn(outs []string, err error) bool {
	return err == nil && len(outs) > 0 && l104Granted(outs[0])
}

// l104LastRow is the last line of a command's output that starts with a bar (a table's last row), or its last line.
func l104LastRow(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(lines[i], "|") {
			return lines[i]
		}
	}
	return lines[len(lines)-1]
}
