package lab

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// L106: closing a revoked person's open SSH session on Junos and SR Linux. These are the pure
// parts of the entry: which commands are tried and how a run is judged. The device work is in
// l106_test.go.

// l106Closed is what the client saw of one session after the close command.
type l106Closed struct {
	Ended         bool          // the session's channel ended
	TransportDown bool          // the SSH connection was gone too (a keepalive got no answer); an observation, not a grade
	After         time.Duration // from the command's Enter to the channel's end
	// TransportAfter is from the Enter to the first keepalive the SSH connection did not answer.
	TransportAfter time.Duration
}

// l106Run is everything one platform's run observed.
type l106Run struct {
	Platform         string
	RevokeText       string // what `port49 revoke --principal` printed
	ARunsAfterRevoke bool   // cell a: A's open session still ran a show command
	Cmd              string // cell b: the command that closed A, "" when none did
	A                l106Closed
	BSurvives        bool // B's own session ran a show command after the close
	AReloginRefused  bool // cell c
	DA1, DA2         l106Closed
	DCmd             string      // the command that closed A's first of two sessions (cell d)
	DRest            string      // the command that closed A's other one, when a second command did
	DC               l106Closed  // C's session after the command named A
	DCRuns           bool        // C's session still ran a show command
	E                l106Closed  // cell e, with break-glass and port49d stopped
	EUsed            string      // who ran the command in cell e
	ECmd             string      // what was typed in cell e when no fix plan was needed
	EFix             string      // the fix plan break-glass used in cell e
	CStaysB          bool        // the unrelated user's session still ran after cell b
	MatchForm        string      // the `match` that listed only A's login (Junos), "" when none did
	F                l106NewChan // cell f: new channels on the connection that outlived the session
	FFix             string      // what ended the connection itself, when the documented command did not
	FFixed           l106NewChan // cell f again after FFix
}

// l106NewChan is what a revoked person got when they opened a new channel on the SSH connection
// that outlived their closed session: a pty shell, an exec, and a channel on an OpenSSH
// ControlMaster connection.
type l106NewChan struct {
	Tried                   bool
	PtyOpened, PtyRan       bool
	ExecOpened, ExecRan     bool
	MuxOpened, MuxRan       bool
	UpAfter60, MuxUpAfter60 bool // the connection still answered 60 s later
	Records                 []string
	// OthersKept is whether the admin's own session and an unrelated user's still ran a command after the round.
	OthersKept bool
	// SimilarKept is whether the session of a login whose name starts with A's still ran a command.
	SimilarKept bool
	// ListChecked is whether the listing was read again after the last command, and LeftAfter how
	// many lines of A's it still held.
	ListChecked bool
	LeftAfter   int
}

// Ran is whether any new channel ran a command.
func (n l106NewChan) Ran() bool { return n.PtyRan || n.ExecRan || n.MuxRan }

// Open is whether any new channel opened.
func (n l106NewChan) Open() bool { return n.PtyOpened || n.ExecOpened || n.MuxOpened }

// Summary is the cell's observation in words.
func (n l106NewChan) Summary() string {
	one := func(name string, opened, ran bool) string {
		switch {
		case ran:
			return name + " opened and ran `show version`"
		case opened:
			return name + " opened but did not run `show version`"
		}
		return name + " refused"
	}
	return strings.Join([]string{one("pty shell", n.PtyOpened, n.PtyRan), one("exec", n.ExecOpened, n.ExecRan),
		one("ControlMaster channel", n.MuxOpened, n.MuxRan)}, "; ")
}

// l106RecordLines is user's records as "event verdict reason", with nothing else from them.
func l106RecordLines(recs []map[string]any, user string) []string {
	var out []string
	for _, r := range recs {
		s, _ := r["session"].(map[string]any)
		if u, _ := s["username"].(string); u != user {
			continue
		}
		ev, _ := r["event"].(string)
		if ev != "authorize_session" && ev != "authorize_command" && ev != "redeem" {
			continue
		}
		v, _ := r["verdict"].(string)
		re, _ := r["reason"].(string)
		out = append(out, strings.TrimSpace(ev+" "+v+" "+re))
	}
	return out
}

// l106DocumentedMatch is the `match` form the operator page carries, typed for the lab's A (slice01).
const l106DocumentedMatch = `show system processes | match "sshd: slice01 \[priv"`

// l106Similar is the login of a fourth person whose name starts with A's: no command that names A may touch it.
const l106Similar = "slice012"

// similarEmail is that person's certificate identity.
const similarEmail = "dave@slice.port49.test"

// l106NotReached is whether the revoke answer lists a session as one it could not reach.
func l106NotReached(text string) bool {
	return strings.Contains(strings.ToLower(text), "not reached")
}

// l106Candidates are the Junos commands to try, in order, for user's sessions; tty is a session's
// terminal from `show system users`. Other platforms have none: SR Linux closes a session by its id
// (l106Steps).
func l106Candidates(platform, user, tty string) []string {
	if !strings.HasPrefix(platform, "juniper_") {
		return nil
	}
	c := []string{"request system logout user " + user}
	if tty != "" {
		c = append(c, "request system logout terminal "+tty)
	}
	return c
}

// l106Step is one SR Linux close command: the verb, run on the session-table row whose service is
// Service. SR Linux lists one login twice, as an sshd row and as a srlinux-cli row.
type l106Step struct{ Service, Verb string }

// l106Steps are SR Linux's commands in the order they are tried, each only if the session's channel
// is still up after the one before: `stop` on the sshd row (the device's help: the process belonging
// to the session is terminated), then `disconnect` on the CLI row ("disconnect the cli session").
// `disconnect` alone ends the CLI session but leaves the SSH connection, on which a new shell opens
// (cell f), so `stop` comes first.
var l106Steps = []l106Step{{"sshd", "stop"}, {"srlinux-cli", "disconnect"}}

// l106StepCmd is step's command for session id.
func l106StepCmd(st l106Step, id string) string {
	return "tools system aaa authentication session " + id + " " + st.Verb
}

// l106Rows are the ids of user's session-table rows with the given service, in table order.
func l106Rows(out, user, service string) []string {
	var ids []string
	for _, s := range l76Sessions(out) {
		if s.User == user && s.Service == service {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// l106SessionIDs are the ids of user's rows in SR Linux's session table.
func l106SessionIDs(out, user string) []string {
	var ids []string
	for _, s := range l76Sessions(out) {
		if s.User == user {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// l106Grade is what failed, in plain words. An empty list is a PASS.
func l106Grade(r l106Run) []string {
	var f []string
	add := func(format string, args ...any) { f = append(f, fmt.Sprintf(format, args...)) }
	if !l106NotReached(r.RevokeText) {
		add("(a) the revoke answer did not list the open session as not reached")
	}
	if !r.ARunsAfterRevoke {
		add("(a) A's open session did not still run a command after the revocation")
	}
	switch {
	case r.Cmd == "":
		add("(b) no command closed A's session")
	default:
		if !r.A.Ended {
			add("(b) A's session did not end after `%s`", r.Cmd)
		}
	}
	if !r.BSurvives {
		add("(b) the admin's own session did not survive")
	}
	if !r.AReloginRefused {
		add("(c) A's new login was not refused")
	}
	if !r.DA1.Ended && !r.DA2.Ended {
		add("(d) neither of A's two sessions ended")
	}
	if r.DC.Ended || !r.DCRuns {
		add("(d) the unrelated user's session did not survive the command")
	}
	if !r.E.Ended {
		add("(e) break-glass with port49d stopped did not close A's session")
	}
	if !r.CStaysB {
		add("(b) the unrelated user's session did not survive")
	}
	g := r.graded()
	cmd := r.Cmd
	if r.F.Ran() {
		cmd = r.FFix
	}
	switch {
	case !r.F.Tried:
		add("(f) not measured")
	case r.F.Ran() && r.FFix == "":
		add("(f) a new channel on A's surviving SSH connection ran commands, and no command was found that ends the connection")
	case r.F.Ran() && !r.FFixed.Tried:
		add("(f) the fix round was not run")
	default:
		if g.Open() {
			add("(f) a new channel still opened on A's connection after `%s`", cmd)
		}
		if g.UpAfter60 || g.MuxUpAfter60 {
			add("(f) A's SSH connection was still up 60 s after `%s`", cmd)
		}
		if !g.OthersKept {
			add("(f) `%s` ended the admin's own session or the unrelated user's", cmd)
		}
		if !g.SimilarKept {
			add("(f) `%s` ended the session of a login whose name starts with A's", cmd)
		}
		if !g.ListChecked || g.LeftAfter != 0 {
			add("(f) the listing still held lines of A's after `%s` (or was not read again)", cmd)
		}
	}
	if strings.HasPrefix(r.Platform, "juniper_") && r.MatchForm != l106DocumentedMatch {
		add("(f) no `match` form singled out A's login: the documented `%s` did not list only A", l106DocumentedMatch)
	}
	if !r.E.Ended || !r.E.TransportDown {
		if r.E.Ended {
			add("(e) break-glass ended A's session but not the SSH connection")
		}
	}
	switch {
	case r.FFix != "" && r.EFix != r.FFix:
		add("(e) break-glass used another command than `%s`", r.FFix)
	case r.FFix == "" && l106Shape(r.ECmd) != l106Shape(r.Cmd):
		add("(e) break-glass used another command than `%s`", r.Cmd)
	}
	return f
}

// graded is the round whose result decides cell f: the one after the fix when the documented command
// left the connection usable, else the first.
func (r l106Run) graded() l106NewChan {
	if r.F.Ran() {
		return r.FFixed
	}
	return r.F
}

// l106Answer is the one-line finding the note leads with.
func l106Answer(r l106Run) string {
	if r.Cmd == "" {
		return "no candidate command closed the session"
	}
	ans := fmt.Sprintf("`%s` closed A's session (its channel ended %s after Enter)", r.Cmd, r.A.After.Round(100*time.Millisecond))
	switch {
	case r.DCmd != "" && l106Shape(r.DCmd) != l106Shape(r.Cmd):
		ans += fmt.Sprintf("; with two of A's sessions open that command did not work as typed and `%s` closed one", r.DCmd)
	case r.DA1.Ended && r.DA2.Ended:
		ans += "; with two open it closed both of A's sessions"
	default:
		ans += "; with two open it closed one of A's two sessions"
	}
	if r.DRest != "" {
		ans += fmt.Sprintf(", and `%s` the other", r.DRest)
	}
	ans += "; the unrelated user's session stayed"
	switch {
	case r.F.Ran() && r.FFix != "":
		ans += fmt.Sprintf("; that left A's SSH connection up and a new channel on it ran commands, so `%s` ends the connection too", r.FFix)
	case r.F.Tried && !r.F.Open():
		ans += "; the connection refused a new channel"
	case r.F.Tried && !r.F.Ran():
		ans += "; a new channel opened on the connection but ran nothing"
	}
	return ans
}

// l106Clean is device output fit for a note: no line that mentions a credential word, and a long
// run of token characters masked.
func l106Clean(s string) string {
	var keep []string
	for _, ln := range strings.Split(strings.ReplaceAll(l106ANSI.ReplaceAllString(s, ""), "\r", ""), "\n") {
		low := strings.ToLower(ln)
		if strings.Contains(low, "password") || strings.Contains(low, "token") || strings.Contains(low, "secret") ||
			strings.Contains(ln, "eyJ") || strings.Contains(low, "payload") {
			continue
		}
		keep = append(keep, l106Long.ReplaceAllString(ln, "<LONG>"))
	}
	return strings.TrimSpace(strings.Join(keep, "\n"))
}

var l106ANSI = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

var l106Long = regexp.MustCompile(`[A-Za-z0-9_+/=.-]{24,}`)

// l106JunosTTYs are the terminals of user's rows in Junos's `show system users`.
func l106JunosTTYs(out, user string) []string {
	var ttys []string
	for _, ln := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		f := strings.Fields(ln)
		if len(f) >= 2 && f[0] == user {
			ttys = append(ttys, f[1])
		}
	}
	return ttys
}

// l106Err is an error's text with the credential words respelled, so a log filter that drops every
// line naming one does not drop the whole message.
func l106Err(err error) string {
	if err == nil {
		return ""
	}
	r := strings.NewReplacer("password", "pw", "Password", "pw", "token", "tk", "Token", "tk", "secret", "sk")
	return l106Long.ReplaceAllString(r.Replace(err.Error()), "<LONG>")
}

// l106Say is a command's or tool's own words for a note, with the credential words respelled so a
// line that merely names a token is kept.
func l106Say(s string) string {
	r := strings.NewReplacer("password", "pw", "Password", "pw", "token", "tk", "Token", "tk", "secret", "sk")
	return l106Clean(r.Replace(s))
}

// l106Shape is cmd with any all-digit word (an SR Linux session id) replaced by <id>, so the same
// command on another session compares equal.
func l106Shape(cmd string) string {
	f := strings.Fields(cmd)
	for i, w := range f {
		if strings.Trim(w, "0123456789") == "" {
			f[i] = "<id>"
		}
	}
	return strings.Join(f, " ")
}

// l106PrivPids are the pids on lines of `show system processes` titled "sshd: <user> ": the root
// process that holds a login, named for the login.
func l106PrivPids(out, user string) []string {
	var pids []string
	for _, ln := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if strings.Contains(ln, "sshd: "+user+" [priv]") {
			if f := strings.Fields(ln); len(f) > 0 && strings.Trim(f[0], "0123456789") == "" {
				pids = append(pids, f[0])
			}
		}
	}
	return pids
}

// l106ChildPids are the pids of "sshd: remote@N" lines for the terminals ttys ("pts/N"): the
// template user's process that serves a session on that terminal.
func l106ChildPids(out string, ttys []string) []string {
	var pids []string
	for _, tty := range ttys {
		n := strings.TrimPrefix(tty, "pts/")
		for _, ln := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
			if strings.Contains(ln, "sshd: remote@"+n+" ") {
				if f := strings.Fields(ln); len(f) > 0 && strings.Trim(f[0], "0123456789") == "" && strings.Contains(ln, "sshd: ") {
					pids = append(pids, f[0])
				}
			}
		}
	}
	return pids
}

// l106ListsOnly is whether out lists user's [priv] process and not other's: a `match` that is safe to
// act on without reading each line.
func l106ListsOnly(out, user, other string) bool {
	return len(l106PrivPids(out, user)) > 0 && len(l106PrivPids(out, other)) == 0
}
