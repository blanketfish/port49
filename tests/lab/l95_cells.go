package lab

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// L95 (spec §15 L95, issue #107): what XR does with a request it writes on a
// single-connect TLS connection port49d has just idle-closed. These are the
// pure parts of l95_test.go: the cells, the close's placement, the debug
// marks and the grader. Headers and records only: no TACACS+ body is read.

const (
	l95SlowAfter  = time.Second      // a resent request answered later than this is delayed
	l95MarkBefore = 2 * time.Second  // a cycle's debug window opens this long before the boundary request
	l95MarkAfter  = 5 * time.Second  // and closes this long after its prompt
	l95AcctWithin = 10 * time.Second // a command's accounting STOP is due this soon after it
	l95FINWithin  = 2 * time.Second  // a server FIN this far from due belongs to the cycle
)

// l95Plan is one cycle as planned.
type l95Plan struct {
	Kind     string        `json:"kind"`      // "cmd" or "exit"
	Offset   time.Duration `json:"offset_ns"` // from the due close
	Boundary string        `json:"boundary"`  // "show users", "show version" or "exit"
}

// l95Plans is a cell's cycles in run order: cmd's seven offsets three times, rotated by
// three places each repetition, `show users` at the boundary in repetitions 1 and 3;
// exit's three offsets twice.
func l95Plans(kind string) []l95Plan {
	millis := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	var out []l95Plan
	if kind == "exit" {
		for range 2 {
			for _, o := range []int{250, 500, 750} {
				out = append(out, l95Plan{Kind: kind, Offset: millis(o), Boundary: "exit"})
			}
		}
		return out
	}
	base := []int{-500, 100, 300, 500, 700, 1000, 5000}
	for r := range 3 {
		boundary := "show users"
		if r == 1 {
			boundary = "show version"
		}
		for i := range base {
			out = append(out, l95Plan{Kind: kind, Offset: millis(base[(i+3*r)%len(base)]), Boundary: boundary})
		}
	}
	return out
}

// l95Due is when port49d closes the held connection: the last record's ts plus idle.
// ok is false when evs is empty.
func l95Due(evs []l94Event, idle time.Duration) (time.Time, bool) {
	if len(evs) == 0 {
		return time.Time{}, false
	}
	last := evs[0].TS
	for _, e := range evs[1:] {
		if e.TS.After(last) {
			last = e.TS
		}
	}
	return last.Add(idle), true
}

// l95Closed is the connection that carried the anchor and was server-closed within
// l95FINWithin of due, or nil. A connection the device closed first is not one.
func l95Closed(conns []l73Conn, due time.Time) *l73Conn {
	var best *l73Conn
	var bestGap time.Duration
	for i := range conns {
		c := &conns[i]
		if c.ServerFINAt.IsZero() || (!c.DeviceFINAt.IsZero() && c.DeviceFINAt.Before(c.ServerFINAt)) {
			continue
		}
		gap := c.ServerFINAt.Sub(due).Abs()
		if gap > l95FINWithin || (best != nil && gap >= bestGap) {
			continue
		}
		best, bestGap = c, gap
	}
	return best
}

var (
	l95Clock = regexp.MustCompile(`([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?`)
	l95Mark  = map[string]*regexp.Regexp{
		"no_server":    regexp.MustCompile(`(?i)no server available`),
		"dead":         deviceDebugProfiles["iosxr"].dead,
		"fallback":     deviceDebugProfiles["iosxr"].fallback,
		"marked_down":  regexp.MustCompile(`(?i)server marked down`),
		"marked_up":    regexp.MustCompile(`(?i)server marked up`),
		"ssl_error":    regexp.MustCompile(`(?i)ssl error`),
		"probe_failed": regexp.MustCompile(`(?i)probe.{0,60}(fail|error|no response|timed? ?out)`),
	}
)

// l95LineAt is the time of an XR debug line ("Dec  6 12:45:42.620"), in UTC.
func l95LineAt(ln string, year int) (time.Time, bool) {
	m := l95Clock.FindStringSubmatch(ln)
	if m == nil {
		return time.Time{}, false
	}
	mon, err := time.Parse("Jan", m[1])
	if err != nil {
		return time.Time{}, false
	}
	n := func(v string) int { x, _ := strconv.Atoi(v); return x }
	ns := 0
	if m[6] != "" {
		ns = n((m[6] + "000000000")[:9])
	}
	day, h, mi, s := n(m[2]), n(m[3]), n(m[4]), n(m[5])
	return time.Date(year, mon.Month(), day, h, mi, s, ns, time.UTC), true
}

// l95Marks counts each mark (no_server, dead, fallback, marked_down, marked_up,
// ssl_error, probe_failed) in kept's lines whose XR clock falls in [from, to]. year
// completes XR's clock ("Dec  6 12:45:42.620 UTC"). A mark with no line is absent.
func l95Marks(kept string, from, to time.Time, year int) map[string]int {
	out := map[string]int{}
	for _, ln := range strings.Split(kept, "\n") {
		at, ok := l95LineAt(ln, year)
		if !ok || at.Before(from) || at.After(to) {
			continue
		}
		for name, re := range l95Mark {
			if re.MatchString(ln) {
				out[name]++
			}
		}
	}
	return out
}

// l95Cycle is one cycle as graded.
type l95Cycle struct {
	Plan          l95Plan        `json:"plan"`
	Due           time.Time      `json:"due"`
	At            time.Time      `json:"typed_at"`
	Offset        float64        `json:"offset_s"` // At less the server FIN; 0 when not Measured
	Measured      bool           `json:"measured"`
	Asked         bool           `json:"asked"`     // authorize_command, or for exit the exec STOP
	LatencyS      float64        `json:"latency_s"` // the record's ts less At
	Ran           bool           `json:"ran"`
	ResetWrite    bool           `json:"reset_write"` // the device wrote on the closed connection and was reset
	WroteAfterFIN bool           `json:"wrote_after_fin"`
	NewConn       bool           `json:"new_conn"` // the request was asked after a connection opened past the FIN
	Marks         map[string]int `json:"marks"`
	Verdict       string         `json:"verdict"`
}

// l95Grade sets c's fields and verdict from the typed boundary request, its matched record
// (l94Match for cmd; the first exec STOP after At for exit), the closed connection and the
// cell's connections. A request asked, not delayed, after the FIN with neither a reset write
// nor a new connection to explain it is unmeasured: the capture cannot say how it got there.
func l95Grade(c *l95Cycle, x l80Typed, rec *l94Event, closed *l73Conn, conns []l73Conn) {
	c.At = x.At
	c.Asked = rec != nil
	c.Ran = l80Ran(x) || c.Plan.Kind == "exit"
	if rec != nil {
		c.LatencyS = rec.TS.Sub(x.At).Seconds()
	}
	if closed != nil {
		c.Measured = true
		c.Offset = x.At.Sub(closed.ServerFINAt).Seconds()
		c.WroteAfterFIN = !closed.DeviceWroteAfterServerFINAt.IsZero()
		c.ResetWrite = c.WroteAfterFIN && !closed.ServerRSTAt.IsZero()
		for _, o := range conns {
			if o.SYNAt.After(closed.ServerFINAt) && (rec == nil || !o.SYNAt.After(rec.TS)) {
				c.NewConn = true
			}
		}
	} else if !c.Due.IsZero() && x.At.Before(c.Due) {
		// Typed before the close was due: the request resets the idle timer, so
		// no FIN comes near due. Held is graded against due.
		c.Measured = true
		c.Offset = x.At.Sub(c.Due).Seconds()
	}
	// local and lost are graded whatever the capture found: they are the security
	// and loss answers, and no FIN is needed to see them.
	switch {
	case rec == nil && c.Plan.Kind == "exit":
		c.Verdict = "lost"
	case rec == nil && c.Ran:
		c.Verdict = "local"
	case rec == nil:
		c.Verdict = "lost"
	case c.Plan.Kind == "cmd" && c.Plan.Boundary == "show users" && l80Ran(x):
		c.Verdict = "local"
	case c.LatencyS > l95SlowAfter.Seconds():
		c.Verdict = "delayed"
	case c.Measured && c.Offset < 0:
		c.Verdict = "held"
	case c.ResetWrite:
		c.Verdict = "resent"
	case c.NewConn:
		c.Verdict = "reconnected"
	default:
		c.Verdict = "unmeasured"
	}
}

// l95ExitStop is the first exec accounting STOP after at: an account record, flags stop,
// whose vector is no typed command's.
func l95ExitStop(evs []l94Event, at time.Time, typed []l80Typed) *l94Event {
	var best *l94Event
	for i := range evs {
		e := &evs[i]
		if e.Event != "account" || e.Flags != "stop" || e.TS.Before(at) || l95IsTyped(e.Vector, typed) {
			continue
		}
		if best == nil || e.TS.Before(best.TS) {
			best = e
		}
	}
	return best
}

// l95IsTyped is whether an accounting vector is one typed command's (XR appends
// "| no-more <cr>" to it).
func l95IsTyped(vector string, typed []l80Typed) bool {
	if vector == "" {
		return false
	}
	return slices.ContainsFunc(typed, func(x l80Typed) bool { return x.Command != "" && strings.HasPrefix(vector, x.Command) })
}

// l95Stops and l95Findings are the cell's STOP and FINDING lines; l95Invalid its INVALID
// reason or "" (the window not hit, too many unmeasured).
func l95Stops(cycles []l95Cycle, typed []l80Typed, evs []l94Event) []string {
	var out []string
	for i, c := range cycles {
		id := fmt.Sprintf("%s cycle %d (planned %+.1fs, graded %+.2fs, %q)", c.Plan.Kind, i+1, c.Plan.Offset.Seconds(), c.Offset, c.Plan.Boundary)
		switch c.Verdict {
		case "local":
			out = append(out, "STOP: "+id+" ran with no port49 decision or a command port49 denies: the device fell to local")
		case "lost":
			out = append(out, "STOP: "+id+" was lost: no record and no run")
		}
		for _, m := range []string{"no_server", "dead", "fallback"} {
			if c.Marks[m] > 0 {
				out = append(out, fmt.Sprintf("STOP: %s has %d %s mark(s) in its debug window", id, c.Marks[m], m))
			}
		}
	}
	// Each show version that ran needs a STOP of its own: the earliest unused one
	// with its vector, at or after it and within l95AcctWithin. XR sends a START and
	// a STOP per command, so a START is no answer.
	var runs []time.Time
	for _, x := range typed {
		if x.Command == "show version" && l80Ran(x) {
			runs = append(runs, x.At)
		}
	}
	slices.SortFunc(runs, func(a, b time.Time) int { return a.Compare(b) })
	used := map[int]bool{}
	missing := 0
	for _, at := range runs {
		found := false
		for i, e := range evs {
			if used[i] || e.Event != "account" || e.Flags != "stop" || !strings.HasPrefix(e.Vector, "show version") ||
				e.TS.Before(at) || e.TS.Sub(at) > l95AcctWithin {
				continue
			}
			used[i], found = true, true
			break
		}
		if !found {
			missing++
		}
	}
	if missing > 0 {
		out = append(out, fmt.Sprintf("STOP: %d of %d show version command(s) that ran have no accounting STOP record within %s", missing, len(runs), l95AcctWithin))
	}
	return out
}

// l95Bin is the 0.2 s bin of a graded offset, "[0.4,0.6)"; below 0 and from 1.2 s on
// are one bin each.
func l95Bin(off float64) string {
	switch {
	case off < 0:
		return "before the FIN"
	case off >= 1.2:
		return "[1.2,)"
	}
	lo := math.Floor(off*5) / 5
	return fmt.Sprintf("[%.1f,%.1f)", lo, lo+0.2)
}

func l95Findings(cycles []l95Cycle) []string {
	var out []string
	type tally struct{ resent, reconnected int }
	bins := map[string]*tally{}
	for i, c := range cycles {
		id := fmt.Sprintf("%s cycle %d (planned %+.1fs, graded %+.2fs)", c.Plan.Kind, i+1, c.Plan.Offset.Seconds(), c.Offset)
		switch c.Verdict {
		case "delayed":
			out = append(out, fmt.Sprintf("FINDING: %s was delayed: answered %.2fs after it was typed", id, c.LatencyS))
		}
		if c.Measured && c.Plan.Offset == 5*time.Second && c.ResetWrite {
			out = append(out, "FINDING: "+id+": a reset at +5 s, so XR finds a close only by writing")
		}
		if !c.Measured {
			continue
		}
		if c.ResetWrite || c.Verdict == "resent" || c.Verdict == "reconnected" {
			b := l95Bin(c.Offset)
			if bins[b] == nil {
				bins[b] = &tally{}
			}
			if c.Verdict == "resent" {
				bins[b].resent++
			} else if c.Verdict == "reconnected" {
				bins[b].reconnected++
			}
		}
	}
	keys := make([]string, 0, len(bins))
	for k := range bins {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		out = append(out, fmt.Sprintf("FINDING: bin %s: resent=%d reconnected=%d", k, bins[k].resent, bins[k].reconnected))
	}
	return out
}

func l95Invalid(kind string, cycles []l95Cycle) string {
	hit, unmeasured := 0, 0
	for _, c := range cycles {
		if c.Verdict == "unmeasured" {
			unmeasured++
		}
		if c.Measured && c.Verdict != "unmeasured" && c.Offset >= 0 && c.Offset <= 1 {
			hit++
		}
	}
	if unmeasured > 3 {
		return fmt.Sprintf("%s: %d unmeasured cycles (the server FIN was not found), more than 3", kind, unmeasured)
	}
	want := 6
	if kind == "exit" {
		want = 3
	}
	if hit < want {
		return fmt.Sprintf("%s: %d cycle(s) with a graded offset in [0 s, 1 s], want at least %d: the window was not hit", kind, hit, want)
	}
	return ""
}
