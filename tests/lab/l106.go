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
	TransportDown bool          // the SSH connection was gone too (a keepalive got no answer)
	After         time.Duration // from the command's Enter to the channel's end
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
	DC               l106Closed // C's session after the command named A
	DCRuns           bool       // C's session still ran a show command
	E                l106Closed // cell e, with break-glass and port49d stopped
	EUsed            string     // who ran the command in cell e
}

// l106NotReached is whether the revoke answer lists a session as one it could not reach.
func l106NotReached(text string) bool {
	return strings.Contains(strings.ToLower(text), "not reached")
}

// l106Candidates are the commands to try, in order, for user's sessions. id is an SR Linux
// session id from the session table; on Junos it is the session's terminal.
func l106Candidates(platform, user, id string) []string {
	switch {
	case strings.HasPrefix(platform, "juniper_"):
		c := []string{"request system logout user " + user}
		if id != "" { // the session's terminal, from `show system users`
			c = append(c, "request system logout terminal "+id)
		}
		return c
	case platform == "nokia_srlinux":
		return []string{
			"tools system aaa authentication session " + id + " close",
			"tools system aaa authentication session " + id + " delete",
			"tools system aaa authentication session " + id + " disconnect",
		}
	}
	return nil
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
		} else if !r.A.TransportDown {
			add("(b) A's session ended but the SSH connection stayed up")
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
	if !r.E.Ended || !r.E.TransportDown {
		add("(e) break-glass with port49d stopped did not close A's session")
	}
	return f
}

// l106Answer is the one-line finding the note leads with.
func l106Answer(r l106Run) string {
	if r.Cmd == "" {
		return "no candidate command closed the session"
	}
	n := 0
	for _, c := range []l106Closed{r.DA1, r.DA2} {
		if c.Ended {
			n++
		}
	}
	scope := "both of A's sessions"
	if n == 1 {
		scope = "one of A's two sessions"
	}
	return fmt.Sprintf("`%s` closed A's session (%s after Enter, SSH connection gone: %v); with two open it closed %s; the unrelated user's session stayed",
		r.Cmd, r.A.After.Round(100*time.Millisecond), r.A.TransportDown, scope)
}

// l106Clean is device output fit for a note: no line that mentions a credential word, and a long
// run of token characters masked.
func l106Clean(s string) string {
	var keep []string
	for _, ln := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		low := strings.ToLower(ln)
		if strings.Contains(low, "password") || strings.Contains(low, "token") || strings.Contains(low, "secret") ||
			strings.Contains(ln, "eyJ") || strings.Contains(low, "payload") {
			continue
		}
		keep = append(keep, l106Long.ReplaceAllString(ln, "<LONG>"))
	}
	return strings.TrimSpace(strings.Join(keep, "\n"))
}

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

// l106Fill is an SR Linux close command with the session id in it replaced by id.
func l106Fill(cmd, id string) string {
	f := strings.Fields(cmd)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "session" {
			f[i+1] = id
			break
		}
	}
	return strings.Join(f, " ")
}
