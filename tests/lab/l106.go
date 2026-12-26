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
	DCmd             string     // the command that closed A's first of two sessions (cell d)
	DRest            string     // the command that closed A's other one, when a second command did
	DC               l106Closed // C's session after the command named A
	DCRuns           bool       // C's session still ran a show command
	E                l106Closed // cell e, with break-glass and port49d stopped
	EUsed            string     // who ran the command in cell e
}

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

// l106Steps are SR Linux's commands in the order they are tried, each only if the connection is
// still up after the one before: `disconnect` on the CLI row (the device's help calls it "disconnect the
// cli session"), then `stop` on the sshd row (its help: the process belonging to the session is
// terminated).
var l106Steps = []l106Step{{"srlinux-cli", "disconnect"}, {"sshd", "stop"}}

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
	return f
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
	return ans + "; the unrelated user's session stayed"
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
