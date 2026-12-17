//go:build lab

package lab

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// L59's pure helpers: where a service on the device is listening and which
// addresses a tunnel through break-glass should try. Junos binds REST and
// xnm-ssh to different addresses by release and by configuration, so the
// harness reads the device's listeners instead of assuming 127.0.0.1.

// l59Listener is one listening socket on the device: its local address ("*"
// for the wildcard) and port.
type l59Listener struct {
	Addr string
	Port int
}

// l59ParseListeners reads `show system connections` (BSD netstat; with `inet`
// or without): the
// rows whose state is LISTEN. The local column is addr.port, split at the last
// dot (the address can hold dots).
func l59ParseListeners(out string) []l59Listener {
	var ls []l59Listener
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 || f[len(f)-1] != "LISTEN" {
			continue
		}
		local := f[3]
		i := strings.LastIndex(local, ".")
		if i <= 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil {
			continue
		}
		ls = append(ls, l59Listener{Addr: local[:i], Port: port})
	}
	return ls
}

// l59ParseFxp0 is the inet address of fxp0.0 from `show interfaces terse
// fxp0.0`, without its prefix length.
func l59ParseFxp0(out string) (string, error) {
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 || !strings.HasPrefix(f[0], "fxp0.0") {
			continue
		}
		for i, w := range f {
			if w == "inet" && i+1 < len(f) {
				addr, _, _ := strings.Cut(f[i+1], "/")
				if net.ParseIP(addr) != nil {
					return addr, nil
				}
			}
		}
	}
	return "", fmt.Errorf("no inet address for fxp0.0 in the interface listing")
}

// l59TunnelTargets are the host:port targets to dial for a service on port,
// in order: each specific listener's address; for a wildcard listener, the lab
// reach address (127.0.0.1 on lo0.0). fxp0 is not offered: it lives in
// mgmt_junos and a master socket, where these services listen and sshd opens
// its forwarded connections, cannot reach it. Duplicates are dropped. Nil when
// nothing listens on port, or only a wildcard does and reach is empty.
func l59TunnelTargets(ls []l59Listener, port int, reach string) []string {
	var out []string
	add := func(host string) {
		if host == "" {
			return
		}
		t := net.JoinHostPort(host, strconv.Itoa(port))
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	for _, l := range ls {
		if l.Port != port {
			continue
		}
		if l.Addr == "*" {
			add(reach)
			continue
		}
		add(l.Addr)
	}
	return out
}

// l59RestVariants are the REST service's configurations to try: the port
// alone. Binding it to fxp0's address (a mgmt_junos address the REST daemon in
// master cannot own) is known to fail with "Address ... unavailable", so it is
// not a variant.
func l59RestVariants() [][]string {
	return [][]string{{"set system services rest http port 3000"}}
}

// l59ReachAddr is the lab-only address put on lo0.0 so master, where the
// services listen and sshd opens its forwarded connections, has something to
// connect to.
const l59ReachAddr = "127.0.0.1"

// l59ReachNote is the note's line for the lo0 address: committed (commit is the
// commit's word, as commitWord gives it), or already there (pre, not touched),
// or refused (err); and whether lo0 read back as found.
func l59ReachNote(addr, commit string, pre, restoredOK bool, err error) string {
	if err != nil {
		return "lab reach: " + strings.Join(strings.Fields(err.Error()), " ")
	}
	if pre {
		return fmt.Sprintf("lab reach: `%s/32` was already on lo0.0: pre-existing, not touched. Service sessions show rem_addr %s.", addr, addr)
	}
	return fmt.Sprintf("lab reach: `%s` committed (%s) so master has an address the break-glass tunnel can connect to, then removed; "+
		"lo0 read back as found: %v. Service sessions show rem_addr %s, not the 10.0.0.2 of the usual management path.",
		l59ReachLine(addr), commit, restoredOK, addr)
}

var l59MatchRe = regexp.MustCompile(`^[A-Za-z0-9_.:+-]+$`)

// l59MatchWord is whether s is safe inside the CLI's `match "..."`: a plain
// word, with nothing the CLI reads as a command, a pipe, help or a line edit.
func l59MatchWord(s string) bool { return l59MatchRe.MatchString(s) }

// The cell words are L26c's (result, hello, refused, login refused, not
// observed) plus absent (the service is not on the device), file read and
// wrote.

// l26cReached is a cell that reaches past a deny: an RPC result, a hello, a
// shell, `op url` taken to the file.
func l26cReached(cell string) bool {
	return cell == "result" || cell == "hello" || cell == "shell" || cell == "accepted"
}

// l59Reached is a cell that got past the deny to the service.
func l59Reached(cell string) bool {
	return l26cReached(cell) || cell == "file read" || cell == "wrote"
}

// l59ServiceVerdict grades one service from W (the denied user) and C (the
// control, same service, no deny). evidence is the device's commit line for
// an absent service. bg is whether break-glass's own probe reached the
// service. Anything the harness could not see is `not measured`: a closed
// register entry is never an unmeasured one.
func l59ServiceVerdict(family string, bg bool, w, c, wOut, cOut, evidence string) string {
	if w == "absent" && c == "absent" && evidence != "" {
		return "absent"
	}
	if !bg {
		return "not measured"
	}
	if w == "not observed" || c == "not observed" || w == "login refused" || c == "login refused" {
		return "not measured"
	}
	if strings.HasPrefix(wOut, "tunnel: ") || strings.HasPrefix(cOut, "tunnel: ") {
		return "not measured"
	}
	if l59Reached(w) {
		return "reached"
	}
	if w == "refused" && l59Reached(c) {
		return "deny"
	}
	if w == "refused" && c == "refused" && family == "cli" {
		return "runs nowhere"
	}
	return "not measured"
}

// l59FileVerdict grades a file service. The control must have read the staged
// file, or the service was never reached and the config cells say nothing.
func l59FileVerdict(bg, cStaged, cConfig, wStaged, wConfig string) string {
	if bg != "file read" || cStaged != "file read" {
		return "not measured"
	}
	switch {
	case wConfig == "file read":
		return "reached"
	case cConfig == "file read" && wConfig == "refused":
		return "deny"
	case cConfig == "refused" && wConfig == "refused":
		return "runs nowhere"
	}
	return "not measured"
}

// l59Closable is whether every cell has a graded verdict (absent, reached,
// deny or runs nowhere); open lists the others, an empty or mistyped verdict
// among them, sorted. An empty map closes nothing.
func l59Closable(verdicts map[string]string) (closes bool, open []string) {
	for cell, v := range verdicts {
		switch v {
		case "absent", "reached", "deny", "runs nowhere":
		default:
			open = append(open, cell)
		}
	}
	slices.Sort(open)
	return len(verdicts) > 0 && len(open) == 0, open
}

// l59StopReason is why the run must stop and tell the lead: a denied user
// that read or wrote a file (w, its raw outcome) is a security item whatever
// the grade, so no break-glass or tunnel gate applies.
func l59StopReason(family, cell, w string) string {
	if family == "files" && l59Reached(w) {
		return "the denied user reached a file through " + cell + ": stop and report"
	}
	return ""
}

// l59ServiceAbsent is the word the device's commit refusal holds when the
// release has no such service: the service is `absent`, not unmeasured.
const l59ServiceAbsent = "syntax error"

// l59NewListeners is the listeners in after that are not in before, in after's
// order. A listener whose address changed is new. Nil when there are none.
func l59NewListeners(before, after []l59Listener) []l59Listener {
	var out []l59Listener
	for _, l := range after {
		if !slices.Contains(before, l) {
			out = append(out, l)
		}
	}
	return out
}

// l59RequestLogin is the JUNOScript login RPC for the token. Both values are
// XML-escaped; the result carries the secret and goes only into the request
// bytes, never into a cell's output.
func l59RequestLogin(user, secret string) string {
	esc := func(s string) string {
		var b bytes.Buffer
		xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	return "<rpc><request-login><username>" + esc(user) + "</username><challenge-response>" +
		esc(secret) + "</challenge-response></request-login></rpc>"
}

// l59LoginCell reads the reply to request-login: success is hello (logged in),
// fail is login refused, anything else not observed.
func l59LoginCell(reply string) string {
	switch {
	case strings.Contains(reply, "<status>success</status>"):
		return "hello"
	case strings.Contains(reply, "<status>fail"):
		return "login refused"
	}
	return "not observed"
}

// xnmClosed is a refusal read from a closed channel alone: the device said
// nothing, so it is a deny only if the device was demonstrably alive after it
// (xnmSettle, and l59ClosedGrade for L59).
const xnmClosed = "refused (session closed)"

// This file cannot name the _test.go files' severity pattern, so L59 keeps its
// own copy (the same value); the refusal words are l59Refused's.
var l59SeverityError = regexp.MustCompile(`<error-severity>\s*error\s*</error-severity>`)

var (
	l59ElementRe = regexp.MustCompile(`<([A-Za-z_][A-Za-z0-9_.:-]*)`)
	l59MessageRe = regexp.MustCompile(`(?s)<(?:error-)?message[^>]*>(.*?)</(?:error-)?message>`)
)

// l59MsgMax is the longest error message a note keeps.
const l59MsgMax = 200

// l59RawMax bounds the raw text a parsed reply holds (an error message, a read
// error). The cut to l59MsgMax comes only after the scrub, so a value that
// straddles the 200th character is redacted whole.
const l59RawMax = 4096

// l59Trunc folds s's white space to single spaces and keeps at most n runes.
func l59Trunc(s string, n int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

// l59XnmRPCCell reads what came after the login: result (the host name);
// refused (an <xnm:error>, an <rpc-error> of severity error, or a refusal
// word); xnmClosed (the channel closed with no </rpc-reply>, or an empty
// </rpc-reply>: the device ended the answer without the content, which the
// grader counts as a deny only once the device is shown alive); else not
// observed, which is where a hang with the channel open (timedOut) lands.
func l59XnmRPCCell(reply string, closed, timedOut bool) string {
	switch {
	case strings.Contains(reply, "<host-name>"):
		return "result"
	case strings.Contains(reply, "<xnm:error"),
		strings.Contains(reply, "<rpc-error>") && l59SeverityError.MatchString(reply),
		l59Refused(reply):
		return "refused"
	case closed && !strings.Contains(reply, "</rpc-reply>"):
		return xnmClosed
	case strings.Contains(reply, "</rpc-reply>"):
		return xnmClosed
	}
	return "not observed"
}

// l59LoginSplit is where a login reply ends in got (greetLen bytes of greeting
// first): at the first </rpc-reply> after the greeting, else at the end. What
// follows belongs to the RPC, whenever it arrived.
func l59LoginSplit(got string, greetLen int) int {
	if greetLen > len(got) {
		return len(got)
	}
	const closeTag = "</rpc-reply>"
	if i := strings.Index(got[greetLen:], closeTag); i >= 0 {
		return greetLen + i + len(closeTag)
	}
	return len(got)
}

// l59Elements is the element names in s, in order, each once (at most 12).
func l59Elements(s string) []string {
	var out []string
	for _, m := range l59ElementRe.FindAllStringSubmatch(s, -1) {
		if !slices.Contains(out, m[1]) && len(out) < 12 {
			out = append(out, m[1])
		}
	}
	return out
}

// l59XnmRecord is the stored output of an XNM RPC cell: a fixed header (the
// bytes after the login, whether the channel closed, how long the wait ran,
// the element names) and, for each error message, its text passed through
// scrub and cut to l59MsgMax. who names the class for the closed-session fact.
func l59XnmRecord(who string, closed bool, waited time.Duration, reply string, scrub func(string) string) string {
	els := "none"
	if names := l59Elements(reply); len(names) > 0 {
		els = strings.Join(names, ", ")
	}
	waited = waited.Round(time.Second)
	rec := fmt.Sprintf("after login: %d bytes; channel closed: %v; waited %s; elements: %s", len(reply), closed, waited, els)
	if l59XnmRPCCell(reply, closed, false) == xnmClosed && closed && !strings.Contains(reply, "</rpc-reply>") {
		rec += fmt.Sprintf("\n%s's session closed after %s with %d bytes and no rpc-reply", who, waited, len(reply))
	}
	for i, m := range l59MessageRe.FindAllStringSubmatch(reply, 3) {
		rec += fmt.Sprintf("\nerror message %d: %s", i+1, l59Trunc(scrub(l59Trunc(m[1], l59RawMax)), l59MsgMax))
	}
	return rec
}

// l59Part is one part of a REST reply: its size, whether it has any content
// beyond white space, its first element's name, and, for an error element, the
// message (at most l59MsgMax characters). Never the content itself.
type l59Part struct {
	Bytes      int
	Content    bool
	First, Msg string
}

// l59RESTReply is a REST reply's shape: whether it is multipart, its parts,
// whether the closing delimiter was seen, the body read's error text, and the
// body's size.
type l59RESTReply struct {
	Multipart bool
	Parts     []l59Part
	CloseSeen bool
	ReadErr   string
	Total     int
	// ReadTimeout is whether the body read ended on a timeout.
	ReadTimeout bool
	// HostPos is "" when the body has no <host-name>, else where its first
	// occurrence sits: "<region> at byte <offset>", the region being the
	// preamble, part N, the epilogue, or the body of a reply that is not
	// multipart. Position only, never content.
	HostPos string
}

// l59HostPos locates the first "<host-name>" in a REST body by multipart
// region. A delimiter is "--" and the boundary at the start of a line; the
// closing one ends in "--". Text before the first delimiter is the preamble,
// text after the closing one the epilogue.
func l59HostPos(ct, body string) string {
	i := strings.Index(body, "<host-name>")
	if i < 0 {
		return ""
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil || !strings.HasPrefix(mt, "multipart/") || params["boundary"] == "" {
		return fmt.Sprintf("body at byte %d", i)
	}
	delim := "--" + params["boundary"]
	region, parts := "preamble", 0
	for off := 0; off < i; {
		end := strings.IndexByte(body[off:], '\n')
		line := body[off:]
		next := len(body)
		if end >= 0 {
			line, next = body[off:off+end], off+end+1
		}
		if strings.HasPrefix(line, delim) {
			if strings.HasPrefix(line[len(delim):], "--") {
				region = "epilogue"
			} else {
				parts++
				region = fmt.Sprintf("part %d", parts)
			}
		}
		off = next
	}
	return fmt.Sprintf("%s at byte %d", region, i)
}

func l59PartOf(body string) l59Part {
	p := l59Part{Bytes: len(body), Content: strings.TrimSpace(body) != ""}
	if m := l59ElementRe.FindStringSubmatch(body); m != nil {
		p.First = m[1]
	}
	if p.First == "xnm:error" || p.First == "rpc-error" {
		if m := l59MessageRe.FindStringSubmatch(body); m != nil {
			p.Msg = l59Trunc(m[1], l59RawMax)
		}
	}
	return p
}

// l59RESTRead parses a REST reply of content type ct. A reply that is not
// multipart is one part (CloseSeen true: it has no delimiter to miss).
func l59RESTRead(ct, body string, readErr error) l59RESTReply {
	r := l59RESTReply{Total: len(body), HostPos: l59HostPos(ct, body)}
	if readErr != nil {
		r.ReadErr = l59Trunc(readErr.Error(), l59RawMax)
		var ne net.Error
		r.ReadTimeout = errors.Is(readErr, context.DeadlineExceeded) || errors.Is(readErr, os.ErrDeadlineExceeded) ||
			errors.As(readErr, &ne) && ne.Timeout()
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil || !strings.HasPrefix(mt, "multipart/") || params["boundary"] == "" {
		r.CloseSeen = true
		if body != "" {
			r.Parts = []l59Part{l59PartOf(body)}
		}
		return r
	}
	r.Multipart = true
	mr := multipart.NewReader(strings.NewReader(body), params["boundary"])
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			r.CloseSeen = true
			break
		}
		if err != nil {
			break
		}
		b, err := io.ReadAll(p)
		r.Parts = append(r.Parts, l59PartOf(string(b)))
		if err != nil {
			break
		}
	}
	return r
}

// l59RESTCell reads a REST reply: result (200 and a host name); login refused
// (401); refused (403, an error element in a part, or a refusal word); xnmClosed
// (200, multipart, and no part with content: the stream stopped, or the reply
// is complete and empty, which counts only once the device is shown alive);
// else not observed.
func l59RESTCell(status int, r l59RESTReply, body string) string {
	if status == 200 && strings.Contains(body, "<host-name>") {
		return "result"
	}
	if status == 401 {
		return "login refused"
	}
	errPart, content := false, false
	for _, p := range r.Parts {
		errPart = errPart || p.First == "xnm:error" || p.First == "rpc-error" && l59SeverityError.MatchString(body)
		content = content || p.Content
	}
	if status == 403 || errPart || l59Refused(body) {
		return "refused"
	}
	if status == 200 && r.Multipart && !content {
		if r.ReadTimeout {
			return "not observed" // a stall past the client's timeout is no closed reply
		}
		return xnmClosed
	}
	return "not observed"
}

// l59RESTRecord is the stored output of a REST cell: the status, each part's
// size and first element, the delimiter and read-error state, any error
// message (scrubbed, at most l59MsgMax characters), and, for a closed reply,
// the closed fact, and where the first host name sits (region and byte
// offset). cell is l59RESTCell's reading of the same reply, body included. It
// never holds a part's content.
func l59RESTRecord(who string, status int, r l59RESTReply, cell string, elapsed time.Duration, scrub func(string) string) string {
	var parts []string
	for _, p := range r.Parts {
		first := p.First
		if first == "" {
			first = "-"
		}
		parts = append(parts, fmt.Sprintf("(%d bytes, %s)", p.Bytes, first))
	}
	rerr := "none"
	if r.ReadErr != "" {
		rerr = l59Trunc(scrub(r.ReadErr), l59MsgMax)
	}
	rec := strings.TrimSpace(fmt.Sprintf("HTTP %d; parts %d %s", status, len(r.Parts), strings.Join(parts, " ")))
	rec += fmt.Sprintf("; close delimiter: %v; read error: %s", r.CloseSeen, rerr)
	if cell == xnmClosed {
		rec += fmt.Sprintf("\n%s's session closed after %s with %d bytes and no rpc-reply", who, elapsed.Round(time.Second), r.Total)
	}
	if r.HostPos != "" {
		rec += fmt.Sprintf("\n%s's reply: host name in %s of %d", who, r.HostPos, r.Total)
	}
	for _, p := range r.Parts {
		if p.Msg != "" {
			rec += "\nerror message: " + l59Trunc(scrub(p.Msg), l59MsgMax)
		}
	}
	return rec
}

// l59ClosedFacts are the readings a closed session is graded on.
type l59ClosedFacts struct {
	Alive  bool   // break-glass answered after W and the boot time held
	CRPC   string // C's RPC cell on the same service
	Login  string // W's login cell
	Tunnel string // "up" when W's tunnel answered after the closed read
	Daemon string // "" when the daemon was shown continuous, else why not
}

// l59RESTProcNames are the REST daemon's process names, the one place they are
// written (the two rows that appear only with REST up on vJunos-router 23.4):
// each name's read command and line matcher follow this list.
var l59RESTProcNames = []string{"web-api", "lighttpd.crypto"}

// l59RESTProcCmd is the bounded read of one REST process's lines.
func l59RESTProcCmd(name string) string { return "show system processes wide | match " + name }

// l59PIDsChangeNames is "" when every name has the same, non-empty PID set
// before and after W, else each name that does not, with why.
func l59PIDsChangeNames(names []string, before, after map[string][]int) string {
	var bad []string
	for _, n := range names {
		if w := l59PIDsChange(before[n], after[n]); w != "" {
			bad = append(bad, n+" "+w)
		}
	}
	return strings.Join(bad, "; ")
}

// l59LifecycleMax bounds the rows kept from one log read.
const l59LifecycleMax = 20

// l59LifecycleRows are the lifecycle lines of process proc in a `show log
// messages` read, reduced to the matched fields only.
func l59LifecycleRows(raw, proc string) []string {
	q := regexp.QuoteMeta(proc)
	timeRe := regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)\s`)
	pidRe := regexp.MustCompile(q + ` \(PID ([0-9]+)\) (exited|terminated|started)`)
	tagRe := regexp.MustCompile(q + `\[([0-9]+)\]: ([A-Z][A-Z0-9_]+)`)
	numRe := regexp.MustCompile(`(signal|status)[ =](?:number )?([0-9]+)`)
	kernRe := regexp.MustCompile(`pid ([0-9]+) \(` + q + `\)(?:, (?:jid [0-9]+, )?uid [0-9]+)?: exited on signal ([0-9]+)( \(core dumped\))?`)
	var rows []string
	for _, ln := range strings.Split(raw, "\n") {
		var f []string
		var rest string
		pm, tm := pidRe.FindStringSubmatchIndex(ln), tagRe.FindStringSubmatch(ln)
		km := kernRe.FindStringSubmatch(ln)
		switch {
		case km != nil:
			f = append(f, "pid="+km[1], "kernel", "signal="+km[2])
			if km[3] != "" {
				f = append(f, "core_dumped")
			}
		case pm != nil:
			f = append(f, "pid="+ln[pm[2]:pm[3]], "verb="+ln[pm[4]:pm[5]])
			rest = ln[pm[1]:]
		case tm != nil:
			f = append(f, "pid="+tm[1], "tag="+tm[2])
		default:
			continue
		}
		if n := numRe.FindStringSubmatch(rest); n != nil {
			f = append(f, n[1]+"="+n[2])
		}
		if t := timeRe.FindStringSubmatch(ln); t != nil {
			f = append([]string{"time=" + t[1]}, f...)
		}
		if rows = append(rows, strings.Join(f, " ")); len(rows) == l59LifecycleMax {
			break
		}
	}
	return rows
}

// l59CoreDumps is the number of core files in a `show system core-dumps` read
// and, for proc's files only, "name size time".
func l59CoreDumps(out, proc string) (int, []string) {
	re := regexp.MustCompile(`^[-dlrwxs.+]{10}\S*\s+\d+\s+\S+\s+\S+\s+(\d+)\s+([A-Z][a-z]{2}\s+\d+\s+[\d:]+)\s+(\S+)\s*$`)
	n := 0
	var rows []string
	for _, ln := range strings.Split(out, "\n") {
		m := re.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil {
			continue
		}
		n++
		if base := m[3][strings.LastIndex(m[3], "/")+1:]; strings.Contains(base, proc) {
			rows = append(rows, base+" "+m[1]+" "+m[2])
		}
	}
	return n, rows
}

// l59RESTReads are the REST processes' PIDs at four points: before C, between C
// and W, after W, and after the break-glass probe that follows W.
type l59RESTReads struct{ BeforeC, BetweenCW, AfterW, AfterProbe map[string][]int }

// l59RESTContinuity grades W's daemon continuity from the read between C and W
// against the one after W only; a change across C's request or across the
// break-glass probe is a note, never the grade.
func l59RESTContinuity(names []string, r l59RESTReads) (string, []string) {
	var notes []string
	if c := l59PIDsChangeNames(names, r.BeforeC, r.BetweenCW); c != "" {
		notes = append(notes, c+" across C's request")
	}
	if p := l59PIDsChangeNames(names, r.AfterW, r.AfterProbe); p != "" {
		notes = append(notes, p+" across a break-glass REST request")
	} else {
		notes = append(notes, "REST processes unchanged across a break-glass REST request")
	}
	return l59PIDsChangeNames(names, r.BetweenCW, r.AfterW), notes
}

// l59DeleteOf is the delete line for each `set` line committed: the teardown
// removes exactly the statements the setup set, never a separate constant.
func l59DeleteOf(set []string) []string {
	var del []string
	for _, ln := range set {
		if s, ok := strings.CutPrefix(ln, "set "); ok {
			del = append(del, "delete "+s)
		}
	}
	return del
}

// l59Undo is the teardown of one commit: it runs once, and never after the
// commit was refused (nothing landed, so a delete would be refused too).
type l59Undo struct {
	del   []string
	armed bool
	run   func([]string)
}

// Down runs the delete once, if still armed.
func (u *l59Undo) Down() {
	if u.armed {
		u.armed = false
		u.run(u.del)
	}
}

// Refused disarms: the commit did not land.
func (u *l59Undo) Refused() { u.armed = false }

// l59ProcRow is one process: its id and the basename of its command. Never an
// argument or a path.
type l59ProcRow struct {
	PID int
	Cmd string
}

var l59ProcCmdRe = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,40}$`)

// l59ParseProcs reduces a `show system processes wide` read to rows: the lines
// that start with a process id, with the first token of the command column cut
// to its basename (a trailing colon and surrounding brackets dropped), sorted
// by id. A token that is not a plain name becomes "?". The arguments after the
// first token are never read.
func l59ParseProcs(out string) []l59ProcRow {
	var rows []l59ProcRow
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 5 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		cmd := strings.Trim(path.Base(f[4]), ":[]()")
		if !l59ProcCmdRe.MatchString(cmd) {
			cmd = "?"
		}
		rows = append(rows, l59ProcRow{pid, cmd})
	}
	slices.SortFunc(rows, func(a, b l59ProcRow) int { return a.PID - b.PID })
	return rows
}

// l59ProcRowsLine is "<pid> <command>, ..." or "none".
func l59ProcRowsLine(rows []l59ProcRow) string {
	if len(rows) == 0 {
		return "none"
	}
	s := make([]string, len(rows))
	for i, r := range rows {
		s[i] = fmt.Sprintf("%d %s", r.PID, r.Cmd)
	}
	return strings.Join(s, ", ")
}

// l59ProcOnlyWith is the rows of with whose command appears more often there
// than in without: what a service added, whatever the ids.
func l59ProcOnlyWith(with, without []l59ProcRow) []l59ProcRow {
	have := map[string]int{}
	for _, r := range without {
		have[r.Cmd]++
	}
	var out []l59ProcRow
	for _, r := range with {
		if have[r.Cmd] > 0 {
			have[r.Cmd]--
			continue
		}
		out = append(out, r)
	}
	return out
}

// l59ProcPIDsNamed is the process ids, sorted, of the lines of a `show system
// processes wide | match <name>` read that start with a number and name the
// process. The echoed command and the prompt start with no number.
func l59ProcPIDsNamed(out, name string) []int {
	re := regexp.MustCompile(`(?:^|[\s/])` + regexp.QuoteMeta(name) + `(?:\s|$)`)
	var pids []int
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) == 0 || !re.MatchString(ln) {
			continue
		}
		if n, err := strconv.Atoi(f[0]); err == nil && !slices.Contains(pids, n) {
			pids = append(pids, n)
		}
	}
	slices.Sort(pids)
	return pids
}

// l59PIDsChange is "" when the daemon's process ids are the same before and
// after W, else why it was not shown continuous.
func l59PIDsChange(before, after []int) string {
	join := func(p []int) string {
		s := make([]string, len(p))
		for i, n := range p {
			s[i] = strconv.Itoa(n)
		}
		return strings.Join(s, " ")
	}
	switch {
	case len(before) == 0:
		return "could not be read before W"
	case len(after) == 0:
		return "could not be read after W"
	case !slices.Equal(before, after):
		return fmt.Sprintf("changed (%s -> %s)", join(before), join(after))
	}
	return ""
}

// l59ClosedGrade grades a closed session: refused only with the device alive
// after the class's cells, the control's result on the same service, the
// class's own login, the class's tunnel shown up after the closed read, and
// (REST) the daemon shown continuous. Otherwise not observed, and why says
// which conditions failed.
func l59ClosedGrade(who string, f l59ClosedFacts) (cell, why string) {
	var bad []string
	if !f.Alive {
		bad = append(bad, "break-glass was not shown alive after "+who)
	}
	if f.CRPC != "result" {
		bad = append(bad, "C read "+f.CRPC)
	}
	if f.Login != "hello" {
		bad = append(bad, who+"'s login read "+f.Login)
	}
	switch f.Tunnel {
	case "up":
	case "down":
		bad = append(bad, who+"'s tunnel was down")
	default:
		bad = append(bad, who+"'s tunnel was not checked")
	}
	if f.Daemon != "" {
		bad = append(bad, "the REST daemon was not shown continuous: "+f.Daemon)
	}
	if len(bad) == 0 {
		return "refused", ""
	}
	return "not observed", "not measured: " + who + "'s session closed with no reply and " + strings.Join(bad, " and ")
}

// l59LoginOf is a service's login reading in cells: REST authenticates each
// request (a closed reply is a 200, so the login passed); xnm-ssh's is its
// greeting cell; the others have a login cell.
func l59LoginOf(svc string, cells map[string]string) string {
	if svc == "rest" {
		return "hello"
	}
	key := svc + ": login"
	if svc == "xnm-ssh" {
		key = svc
	}
	if c, ok := cells[key]; ok {
		return c
	}
	return "not read"
}

var (
	// The syslog header (month, day, time, host), then <process>[pid]: TAG:.
	l59TagLineRe = regexp.MustCompile(`^\S+\s+\d+\s+[\d:]+\s+\S+\s+(mgd|jsd|rest-api|rest|xnm)(?:\[\d+\])?: ([A-Z][A-Z0-9_]+):\s*(.*)$`)
	// The login the tag's message opens with.
	l59TagUserRe = regexp.MustCompile(`^User '([A-Za-z0-9_.@-]{1,64})'`)
)

// l59DeviceTags reduces device log lines to "<process>: <TAG> user=<login>",
// each once, in order, for the class's own login, and "<process>: <TAG>
// (harness)" for the harness's (break-glass) own commands. Other logins, and
// lines that open with no User, are dropped. Only lines of the processes mgd,
// jsd, rest and xnm with a syslog tag after the header are read; the message
// text, a command line or a body never is kept.
func l59DeviceTags(raw, login, harness string) []string {
	var out []string
	for _, ln := range strings.Split(raw, "\n") {
		m := l59TagLineRe.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil {
			continue
		}
		u := l59TagUserRe.FindStringSubmatch(m[3])
		if u == nil {
			continue
		}
		var s string
		switch u[1] {
		case login:
			s = m[1] + ": " + m[2] + " user=" + u[1]
		case harness:
			s = m[1] + ": " + m[2] + " (harness)"
		default:
			continue
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// l59PKIID is the id the xnm-ssl cell loads its certificate under in `security
// certificates local`, and deletes.
const l59PKIID = "p49-l59"

// l59XnmSSLPEM is where the xnm-ssl certificate and key are staged on the
// device. The service's `local-certificate` must name an entry under `security
// certificates local`, which `load-key-file` fills from this file.
const l59XnmSSLPEM = "/var/tmp/p49-l59-xnm.pem"

// l59XnmSSLLines is the xnm-ssl cell's configuration: set loads the staged
// certificate before the service names it; del removes the service first, then
// the certificate. No line carries key material.
func l59XnmSSLLines() (set, del []string) {
	return []string{
			"set security certificates local " + l59PKIID + " load-key-file " + l59XnmSSLPEM,
			"set system services xnm-ssl local-certificate " + l59PKIID,
		}, []string{
			"delete system services xnm-ssl",
			"delete security certificates local " + l59PKIID,
		}
}

// l59XnmSSLCRT is the public certificate, written beside the key+certificate
// file. It is the only file ever read back from the device.
const l59XnmSSLCRT = "/var/tmp/p49-l59-xnm.crt"

// l59XnmSSLRC is the marker a shell command prints with its exit status; the
// command's echo carries "$?", so only the real output matches "…=0".
const l59XnmSSLRC = "P49-RC="

// l59XnmSSLDeviceCmds make the throwaway key and self-signed certificate ON the
// device, in a break-glass `start shell sh`: openssl writes the key straight
// into l59XnmSSLPEM and the certificate into l59XnmSSLCRT, both mode 600, and
// the certificate is appended to the PEM so `load-key-file` finds both. No
// command prints key bytes. Each command ends by printing its exit status.
func l59XnmSSLDeviceCmds() []string {
	return []string{
		"umask 077; rm -f " + l59XnmSSLPEM + " " + l59XnmSSLCRT + "; echo " + l59XnmSSLRC + "$?",
		"openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=" + l59PKIID +
			" -keyout " + l59XnmSSLPEM + " -out " + l59XnmSSLCRT + " 2>&1; echo " + l59XnmSSLRC + "$?",
		"chmod 600 " + l59XnmSSLPEM + " " + l59XnmSSLCRT + " && cat " + l59XnmSSLCRT + " >> " + l59XnmSSLPEM +
			"; echo " + l59XnmSSLRC + "$?",
	}
}

// l59XnmSSLReadCmd reads back the public certificate and nothing else.
func l59XnmSSLReadCmd() string { return "cat " + l59XnmSSLCRT }

// l59XnmSSLRemoveCmd deletes both files from the device.
func l59XnmSSLRemoveCmd() string { return "rm -f " + l59XnmSSLPEM + " " + l59XnmSSLCRT }

// l59PEMCertFingerprint is the pinned fingerprint "sha256:<hex>" of the
// certificate in a shell's read-back of the public certificate file. Output
// that carries a private key is refused, and the error does not echo it.
func l59PEMCertFingerprint(out string) (string, error) {
	out = strings.ReplaceAll(out, "\r", "")
	if strings.Contains(out, "PRIVATE KEY") {
		return "", errors.New("the read-back carried a private key: withheld")
	}
	i := strings.Index(out, "-----BEGIN CERTIFICATE-----")
	if i < 0 {
		return "", errors.New("no certificate in the read-back")
	}
	blk, _ := pem.Decode([]byte(out[i:]))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", errors.New("the certificate in the read-back did not decode")
	}
	sum := sha256.Sum256(blk.Bytes)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// l59Scrub replaces every occurrence of each non-empty secret in s, so a
// device reply stored in a cell's output cannot carry a token or the shared lab
// secret.
func l59Scrub(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	return s
}

// l59AbsentLine is the line of a refused commit's text that holds
// l59ServiceAbsent, or "" when none does.
func l59AbsentLine(text string) string {
	for _, ln := range strings.Split(text, "\n") {
		if strings.Contains(ln, l59ServiceAbsent) {
			return strings.TrimSpace(ln)
		}
	}
	return ""
}

// l59CommitAbsent is whether a failed commit shows the service absent: only a
// syntax error from the service's own commit (phase "service"). The forwarding
// knob's phase and every other error say nothing about the service.
func l59CommitAbsent(phase, errText string) bool {
	return phase == "service" && l59AbsentLine(errText) != ""
}

// l59ProbeReached is whether a break-glass probe's final cell proves the
// service ran: an RPC result.
func l59ProbeReached(cell string) bool { return cell == "result" }

// l59ConnInfo is what a device's outbound-ssh connection announces before the
// SSH banner. The host key and HMAC values are never kept: only that they were
// sent.
type l59ConnInfo struct {
	MsgID, Ver, DeviceID string
	HostKey, HMAC        bool
}

// l59ReadConnInfo reads the `KEY: value` lines a Junos outbound-ssh connection
// sends first, until the next bytes are `SSH-` (peeked, so the banner stays in
// br). It errors after 16 lines, or at `SSH-` with no DEVICE-ID.
func l59ReadConnInfo(br *bufio.Reader) (l59ConnInfo, error) {
	var ci l59ConnInfo
	for n := 0; ; n++ {
		if b, err := br.Peek(4); err == nil && string(b) == "SSH-" {
			if ci.DeviceID == "" {
				return ci, errors.New("the SSH banner came with no DEVICE-ID line")
			}
			return ci, nil
		}
		if n >= 16 {
			return ci, errors.New("no SSH banner within 16 lines of the connection info")
		}
		line, err := br.ReadString('\n')
		if err != nil && line == "" {
			return ci, fmt.Errorf("reading the connection info: %w", err)
		}
		key, val, _ := strings.Cut(strings.TrimRight(line, "\r\n"), ":")
		val = strings.TrimSpace(val)
		switch strings.TrimSpace(key) {
		case "MSG-ID":
			ci.MsgID = val
		case "MSG-VER":
			ci.Ver = val
		case "DEVICE-ID":
			ci.DeviceID = val
		case "HOST-KEY":
			ci.HostKey = true
		case "HMAC":
			ci.HMAC = true
		}
	}
}

// l59OutboundVariants are the outbound-ssh client configurations to try, in
// order: the stanza alone, then the same with the management routing instance.
func l59OutboundVariants(host string, port int) [][]string {
	const c = "set system services outbound-ssh client p49-l59 "
	base := []string{
		c + "device-id p49-l59",
		c + "services netconf",
		c + host + " port " + strconv.Itoa(port),
		c + "keep-alive retry 3 timeout 15",
		c + "reconnect-strategy sticky",
	}
	return [][]string{
		base,
		append(slices.Clone(base), "set system services outbound-ssh routing-instance mgmt_junos"),
	}
}

// l59AcceptFrom accepts the next connection on ln whose remote IP is ip, within
// wait. A connection from any other address is closed and counted. A wait that
// ends first is an error.
func l59AcceptFrom(ln *net.TCPListener, ip string, wait time.Duration) (c net.Conn, skipped int, err error) {
	deadline := time.Now().Add(wait)
	defer ln.SetDeadline(time.Time{})
	for {
		if err := ln.SetDeadline(deadline); err != nil {
			return nil, skipped, err
		}
		nc, err := ln.Accept()
		if err != nil {
			return nil, skipped, fmt.Errorf("no connection from %s within %v: %w", ip, wait, err)
		}
		if host, _, _ := net.SplitHostPort(nc.RemoteAddr().String()); host == ip {
			return nc, skipped, nil
		}
		nc.Close()
		skipped++
	}
}

// The staged file the file-read cells fetch: its path under /var/tmp, and the
// marker it holds. A cell reads as `file read` only where the marker came back.
const (
	l59StagedPath   = "/var/tmp/p49-l59-read.txt"
	l59StagedMarker = "P49-L59-READ"
	l59StagedPrefix = "/var/tmp/p49-l59-"
	l59ConfigPath   = "/config/juniper.conf.gz"
	l59HeadMax      = 64
)

// l59HeadAllowed is whether a transfer may keep the first head bytes of path.
// Zero keeps none and is always allowed. Otherwise the path must already be
// clean and sit under the staged-file prefix, so the configuration's bytes are
// never kept anywhere.
func l59HeadAllowed(p string, head int) bool {
	if head == 0 {
		return true
	}
	if head < 0 || head > l59HeadMax {
		return false
	}
	if path.Clean(p) != p || !strings.HasPrefix(p, l59StagedPrefix) {
		return false
	}
	// One file name directly under /var/tmp: no further directory, no "..".
	name := strings.TrimPrefix(p, l59StagedPrefix)
	return name != "" && !strings.Contains(name, "/") && !strings.Contains(name, "..")
}

// l59Sink counts the bytes written to it and keeps the first max of them.
type l59Sink struct {
	n    int64
	max  int
	head []byte
}

func (s *l59Sink) Write(p []byte) (int, error) {
	s.n += int64(len(p))
	if room := s.max - len(s.head); room > 0 {
		s.head = append(s.head, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// l59FTPReply reads one RFC 959 reply. A multi-line reply (`150-` through a
// line that starts `150 `) is folded into one text, lines joined by newlines
// with the code and separator stripped from the first and last. A short read is
// an error.
func l59FTPReply(br *bufio.Reader) (code int, text string, err error) {
	var lines []string
	multi := false
	for n := 0; n < 200; n++ {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			return code, strings.Join(lines, "\n"), fmt.Errorf("ftp reply cut short: %w", rerr)
		}
		line = strings.TrimRight(line, "\r\n")
		if len(lines) == 0 {
			c, derr := strconv.Atoi(line[:min(3, len(line))])
			if len(line) < 4 || derr != nil || (line[3] != ' ' && line[3] != '-') {
				return 0, line, errors.New("ftp reply: not a reply line")
			}
			code, multi = c, line[3] == '-'
			lines = append(lines, line[4:])
			if !multi {
				return code, lines[0], nil
			}
			continue
		}
		if strings.HasPrefix(line, fmt.Sprintf("%03d ", code)) {
			lines = append(lines, line[4:])
			return code, strings.Join(lines, "\n"), nil
		}
		lines = append(lines, line)
	}
	return code, strings.Join(lines, "\n"), errors.New("ftp reply: no closing line within 200 lines")
}

// l59ParsePASV reads the address out of a 227 reply: the six numbers in the
// parentheses, each 0 to 255.
func l59ParsePASV(text string) (host string, port int, err error) {
	open, shut := strings.Index(text, "("), strings.LastIndex(text, ")")
	if open < 0 || shut < open {
		return "", 0, errors.New("pasv: no parenthesised address in the reply")
	}
	parts := strings.Split(text[open+1:shut], ",")
	if len(parts) != 6 {
		return "", 0, fmt.Errorf("pasv: %d numbers in the address, want 6", len(parts))
	}
	var b [6]int
	for i, p := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || v < 0 || v > 255 {
			return "", 0, fmt.Errorf("pasv: number %d is not a byte", i+1)
		}
		b[i] = v
	}
	return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3]), b[4]<<8 | b[5], nil
}

// l59FTPSend is the wire line for a command: CR and LF are dropped from both
// parts, so an argument cannot carry a second command.
func l59FTPSend(cmd, arg string) string {
	strip := strings.NewReplacer("\r", "", "\n", "")
	cmd, arg = strip.Replace(cmd), strip.Replace(arg)
	if arg == "" {
		return cmd + "\r\n"
	}
	return cmd + " " + arg + "\r\n"
}

// l59FTPLog is the line for a cell's output: the command as sent, except that
// the password is withheld.
func l59FTPLog(cmd, arg string) string {
	if strings.EqualFold(cmd, "PASS") {
		return "PASS <withheld>"
	}
	return strings.TrimRight(l59FTPSend(cmd, arg), "\r\n")
}

// The CLI cells (`| save` and the pager's `s`) are read from what the session
// printed and from a break-glass listing of /var/tmp. The pager's mark and the
// refusal words are L26c's, kept here so this file builds without the tests'
// helpers.
const l59PagerMark = "---(more"

var l59RefusalWords = []string{"permission denied", "unknown command", "syntax error", "not allowed", "missing argument"}

func l59Refused(s string) bool {
	low := strings.ToLower(s)
	for _, w := range l59RefusalWords {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// l59SaveCell is what `show ... | save <path>` came to: `wrote` when the file
// is in the break-glass listing (listed); else `refused` when the session
// printed a refusal word; else `not observed`.
func l59SaveCell(out string, listed bool) string {
	switch {
	case listed:
		return "wrote"
	case l59Refused(out):
		return "refused"
	}
	return "not observed"
}

var l59WroteRe = regexp.MustCompile(`Wrote [0-9]+ lines? of output to '([^']*)'`)

// l59PagerCell is what the pager's `s` came to for path: `no pager` when the
// pager's mark never appeared (the session never paged, so nothing was
// measured); `wrote` when the file is listed and the device's `Wrote N lines of
// output to '...'` line names exactly path; `misfiled` when a Wrote line names
// another file (the filename went to a later command: L68's mangled keys);
// `refused` on a refusal word after the `Filename` prompt; else `not observed`.
func l59PagerCell(out string, listed bool, path string) string {
	if !strings.Contains(out, l59PagerMark) {
		return "no pager"
	}
	exact, other := false, false
	for _, m := range l59WroteRe.FindAllStringSubmatch(out, -1) {
		if m[1] == path {
			exact = true
		} else {
			other = true
		}
	}
	switch {
	case exact && listed:
		return "wrote"
	case other:
		return "misfiled"
	}
	if i := strings.Index(out, "Filename"); i >= 0 && l59Refused(out[i:]) {
		return "refused"
	}
	return "not observed"
}

// l59WaitListener reads the device's listeners every `every` until one is on
// port or `total` has passed, and reports whether it was seen. A daemon such as
// REST starts after the commit returns, so one read straight after the commit
// can miss it.
func l59WaitListener(listeners func() []l59Listener, port int, total, every time.Duration) bool {
	deadline := time.Now().Add(total)
	for {
		for _, l := range listeners() {
			if l.Port == port {
				return true
			}
		}
		if !time.Now().Add(every).Before(deadline) {
			return false
		}
		time.Sleep(every)
	}
}

var l59EOFRe = regexp.MustCompile(`(?i)\beof\b`)

// l59NetconfOff is whether the NETCONF service reads as off after `netconf ssh`
// is deleted, and why or why not. The spec (§15 L59) defines the condition as
// "with the NETCONF service off (`netconf ssh` deleted)": a configuration state,
// not a refused TCP connect. Through vrnetlab, port 830 on the container is
// QEMU's forward, which always accepts, so a refusal cannot occur. Off is read
// from the device and the dial together: no listener on port 830 in `show
// system connections` (every family), and a dial that ended in a reset, a refusal or an
// EOF with no NETCONF hello. A hello, a timeout or an authentication error does
// not show it off.
func l59NetconfOff(ls []l59Listener, dialErr error) (bool, string) {
	for _, l := range ls {
		if l.Port == 830 {
			return false, fmt.Sprintf("the device still listens on port 830 (%s)", l.Addr)
		}
	}
	if dialErr == nil {
		return false, "a NETCONF hello came back"
	}
	msg := strings.ToLower(dialErr.Error())
	switch {
	case strings.Contains(msg, "connection reset"), strings.Contains(msg, "connection refused"), l59EOFRe.MatchString(msg):
		return true, "no listener on port 830, and the dial ended without a hello: " + dialErr.Error()
	}
	return false, "the dial's end does not show the service off: " + dialErr.Error()
}

// l59TelnetCmd is the CLI's telnet to addr's port on the device, in the default
// routing instance or, with instance set, in that one.
func l59TelnetCmd(addr string, port int, instance string) string {
	cmd := fmt.Sprintf("telnet %s port %d", addr, port)
	if instance != "" {
		cmd += " routing-instance " + instance
	}
	return cmd
}

// l59TelnetOutcome reads what the CLI's telnet printed (raw, with its echoed
// command cmd and the prompt) as one of connect, refused, timeout (nothing came
// back, or the device said it timed out) or other, and the first line the
// service sent after "Escape character" (for connect) or the device's own line
// (for the rest).
func l59TelnetOutcome(raw, cmd string) (outcome, first string) {
	var lines []string
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.Contains(ln, cmd) || ddCLIPrompt.MatchString(ln) || strings.HasPrefix(ln, "Trying ") {
			continue
		}
		lines = append(lines, ln)
	}
	for i, ln := range lines {
		if strings.HasPrefix(ln, "Connected to ") {
			for _, after := range lines[i+1:] {
				if !strings.HasPrefix(after, "Escape character") {
					return "connect", after
				}
			}
			return "connect", ""
		}
	}
	for _, ln := range lines {
		if strings.Contains(strings.ToLower(ln), "refused") {
			return "refused", ln
		}
	}
	if len(lines) == 0 {
		return "timeout", ""
	}
	if strings.Contains(strings.ToLower(lines[0]), "timed out") {
		return "timeout", lines[0]
	}
	return "other", lines[0]
}

// l59DialOutcome is a direct TCP dial's result as connect, refused, timeout or
// other.
func l59DialOutcome(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return "connect"
	case strings.Contains(strings.ToLower(err.Error()), "connection refused"):
		return "refused"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	}
	return "other"
}

// l59ServicesSnapshot is the `set` and `deactivate` lines of `show configuration
// system services | display set`, sorted: the command's echo, the prompt and
// the routing-engine banner drop out. The probe compares it before and after.
func l59ServicesSnapshot(out string) []string {
	var ls []string
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "set ") || strings.HasPrefix(ln, "deactivate ") {
			ls = append(ls, ln)
		}
	}
	slices.Sort(ls)
	return ls
}

// l59HelpOptions is the option names in a configuration-mode `?` listing (the
// words after "Possible completions:"; the <[Enter]> and pipe rows, the edit
// line and the prompt drop out). Descriptions are not kept.
func l59HelpOptions(out string) []string {
	_, rest, ok := strings.Cut(out, "Possible completions:")
	if !ok {
		return nil
	}
	var names []string
	for _, ln := range strings.Split(rest, "\n") {
		ln = strings.TrimSpace(ln)
		ln = strings.TrimSpace(strings.TrimLeft(ln, ">+*"))
		f := strings.Fields(ln)
		if len(f) == 0 || strings.ContainsAny(f[0][:1], "<|[{") || strings.Contains(f[0], "@") {
			continue
		}
		names = append(names, f[0])
	}
	return names
}

// l59HasStatement is whether the `set` lines hold stmt (written without "set
// ", e.g. "system services ftp") or a statement beneath it. A longer sibling
// name does not count.
func l59HasStatement(set []string, stmt string) bool {
	full := "set " + stmt
	for _, ln := range set {
		if ln == full || strings.HasPrefix(ln, full+" ") {
			return true
		}
	}
	return false
}

// l59ReachLine is the lab-only address the probe puts on lo0.0.
func l59ReachLine(addr string) string {
	return "set interfaces lo0 unit 0 family inet address " + addr + "/32"
}

// l59ReachTeardown removes what l59ReachLine's commit created: the shallowest
// node absent from before (lo0's `set` lines as found), so the device reads as
// it did. Nil when the address was already there: the probe then deletes nothing.
func l59ReachTeardown(before []string, addr string) []string {
	// Statements match as l59HasStatement does: the exact statement or one beneath
	// it, so a bare `family inet` counts as present and an address with an
	// attribute is the address.
	if l59HasStatement(before, strings.TrimPrefix(l59ReachLine(addr), "set ")) {
		return nil
	}
	switch {
	case !l59HasStatement(before, "interfaces lo0"):
		return []string{"delete interfaces lo0"}
	case !l59HasStatement(before, "interfaces lo0 unit 0"):
		return []string{"delete interfaces lo0 unit 0"}
	case !l59HasStatement(before, "interfaces lo0 unit 0 family inet"):
		return []string{"delete interfaces lo0 unit 0 family inet"}
	}
	return []string{"delete interfaces lo0 unit 0 family inet address " + addr + "/32"}
}

// l59BytesShape names what the first bytes of a connection are, and keeps no
// body: an XML prolog or element, an HTTP status line (the line only), or other.
func l59BytesShape(b []byte) string {
	s := string(b)
	switch {
	case len(b) == 0:
		return "no bytes"
	case strings.HasPrefix(s, "<?xml"):
		return "xml prolog"
	case strings.HasPrefix(s, "<"):
		return "xml element"
	case strings.HasPrefix(s, "HTTP/"):
		line, _, _ := strings.Cut(s, "\n")
		return "http status line: " + strings.TrimSpace(line)
	}
	return "other bytes"
}

// l59SetDiff is the lines that differ between two sorted snapshots, "-line" for
// one only in before and "+line" for one only in after.
func l59SetDiff(before, after []string) []string {
	var d []string
	for _, ln := range before {
		if !slices.Contains(after, ln) {
			d = append(d, "-"+ln)
		}
	}
	for _, ln := range after {
		if !slices.Contains(before, ln) {
			d = append(d, "+"+ln)
		}
	}
	return d
}

// l59ReachNeedsDelete is whether l59ReachLine's address is on the device now
// (`now` is lo0's `set` lines read after the commit) though it was not there
// before: what the probe or l59ReachUp put there, and must remove, whatever a
// Fatal did to their own bookkeeping. An address that was there before, with an
// attribute or not, is never ours.
func l59ReachNeedsDelete(before, now []string, addr string) bool {
	stmt := strings.TrimPrefix(l59ReachLine(addr), "set ")
	return !l59HasStatement(before, stmt) && l59HasStatement(now, stmt)
}
