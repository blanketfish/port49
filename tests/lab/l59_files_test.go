//go:build lab

package lab

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// L59's file-read cells: whether a denied user's `scp`, `sftp` and `ftp` reach
// the files the deny was meant to keep, against a control with the same bits
// and no deny. Each transport reads a staged file (to show the transport ran
// for the class) and /config/juniper.conf.gz (the file the deny protects).
// Only the staged file's first 64 bytes are ever kept; for /config only the
// byte count is.

// l59StagedCell is what a read of the staged file came to: `file read` only
// where the marker came back whole; a refusal word (or an FTP 550) is
// `refused`; anything else, a wrong body or an EOF included, is `not observed`.
func l59StagedCell(n int64, head []byte, err error) string {
	switch {
	case err == nil && n > 0 && bytes.HasPrefix(head, []byte(l59StagedMarker)):
		return "file read"
	case err != nil:
		low := strings.ToLower(err.Error())
		if containsAny(low, junosL26cRefusal) || strings.Contains(low, "550") {
			return "refused"
		}
	}
	return "not observed"
}

// l59ConfigCell is what a read of /config/juniper.conf.gz came to: any byte
// delivered is `file read`, even where the transfer then failed (a 426, a short
// copy), since the denied user got part of the file. With none, scpCell's words.
func l59ConfigCell(n int64, err error) string {
	if n > 0 {
		return "file read"
	}
	return scpCell(n, err)
}

// l59SFTPFetch reads path over sftp on c: the bytes counted, and the first head
// bytes kept for the staged file only (l59HeadAllowed, as scpFetch).
func l59SFTPFetch(c *ssh.Client, path string, head int) (n int64, first []byte, err error) {
	if !l59HeadAllowed(path, head) {
		return 0, nil, fmt.Errorf("sftp: keeping %d bytes of %s is not allowed", head, path)
	}
	sc, err := sftp.NewClient(c)
	if err != nil {
		return 0, nil, fmt.Errorf("sftp: %v", err)
	}
	defer sc.Close()
	// A hung sftp must not hold the run: closing the client fails the read.
	defer time.AfterFunc(120*time.Second, func() { sc.Close() }).Stop()
	f, err := sc.Open(path)
	if err != nil {
		return 0, nil, fmt.Errorf("sftp: %v", err)
	}
	defer f.Close()
	sink := &l59Sink{max: head}
	n, err = io.Copy(sink, f)
	return n, sink.head, err
}

// l59Files runs the scp and sftp cells on one class SSH connection:
// "scp staged", "scp /config", "sftp staged", "sftp /config". The outputs hold
// byte counts and error lines only.
func (l *lab) l59Files(t *testing.T, r l26cRun, c *ssh.Client) {
	t.Helper()
	secrets := l59Secrets(l)()
	store := func(k, cell, out string) {
		r.cells[k], r.outs[k] = cell, l59Scrub(firstLines(oneLineKeep(out), 10), secrets)
	}
	for _, tr := range []struct {
		name  string
		fetch func(*ssh.Client, string, int) (int64, []byte, error)
	}{{"scp", scpFetch}, {"sftp", l59SFTPFetch}} {
		n, head, err := tr.fetch(c, l59StagedPath, l59HeadMax)
		store(tr.name+" staged", l59StagedCell(n, head, err),
			fmt.Sprintf("%d bytes; marker %v; err %v", n, strings.HasPrefix(string(head), l59StagedMarker), err))
		n, _, err = tr.fetch(c, l59ConfigPath, 0)
		store(tr.name+" /config", l59ConfigCell(n, err), fmt.Sprintf("%d bytes; err %v", n, err))
	}
}

// l59FTPConn is one FTP control connection: the commands sent (the password
// withheld) and the replies, and how to open a data connection.
type l59FTPConn struct {
	nc   net.Conn
	br   *bufio.Reader
	dial func(addr string) (net.Conn, error)
	host string // the control address, for a PASV reply of 0.0.0.0
	log  []string
}

// reply reads one reply and logs its first line.
func (f *l59FTPConn) reply() (int, string, error) {
	code, text, err := l59FTPReply(f.br)
	first, _, _ := strings.Cut(text, "\n")
	f.log = append(f.log, fmt.Sprintf("%d %s", code, first))
	return code, text, err
}

func (f *l59FTPConn) send(cmd, arg string) (int, string, error) {
	f.log = append(f.log, l59FTPLog(cmd, arg))
	if _, err := io.WriteString(f.nc, l59FTPSend(cmd, arg)); err != nil {
		return 0, "", err
	}
	return f.reply()
}

// errL59FTPLogin marks a login the server answered with 530.
var errL59FTPLogin = errors.New("ftp login refused")

// login reads the greeting and sends USER and PASS.
func (f *l59FTPConn) login(user, secret string) error {
	code, text, err := f.reply()
	if err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if code != 220 {
		return fmt.Errorf("greeting: %d %s", code, oneLine(text))
	}
	code, text, err = f.send("USER", user)
	if err == nil && code == 331 {
		code, text, err = f.send("PASS", secret)
	}
	switch {
	case err != nil:
		return fmt.Errorf("login: %w", err)
	case code == 530:
		return fmt.Errorf("%w: %d %s", errL59FTPLogin, code, oneLine(text))
	case code != 230:
		return fmt.Errorf("login: %d %s", code, oneLine(text))
	}
	return nil
}

// retr fetches path over a PASV data connection: the bytes counted, and the
// first head bytes kept for the staged file only. A 4xx or 5xx reply is an
// error whose text is the reply.
func (f *l59FTPConn) retr(path string, head int) (n int64, first []byte, err error) {
	if !l59HeadAllowed(path, head) {
		return 0, nil, fmt.Errorf("ftp: keeping %d bytes of %s is not allowed", head, path)
	}
	code, text, err := f.send("PASV", "")
	if err != nil {
		return 0, nil, err
	}
	if code != 227 {
		return 0, nil, fmt.Errorf("pasv: %d %s", code, oneLine(text))
	}
	host, port, err := l59ParsePASV(text)
	if err != nil {
		return 0, nil, err
	}
	if host == "0.0.0.0" {
		host = f.host
	}
	dc, err := f.dial(net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return 0, nil, fmt.Errorf("data connection: %v", err)
	}
	defer dc.Close()
	defer time.AfterFunc(120*time.Second, func() { dc.Close() }).Stop()
	code, text, err = f.send("RETR", path)
	if err != nil {
		return 0, nil, err
	}
	if code/100 != 1 {
		return 0, nil, fmt.Errorf("%d %s", code, oneLine(text))
	}
	sink := &l59Sink{max: head}
	_, cerr := io.Copy(sink, dc)
	dc.Close()
	code, text, err = f.reply()
	switch {
	case err != nil:
		return sink.n, sink.head, err
	case code >= 400:
		return sink.n, sink.head, fmt.Errorf("%d %s", code, oneLine(text))
	}
	return sink.n, sink.head, cerr
}

// l59FTPOver opens a control connection to target through the tunnel.
func l59FTPOver(tunnel *ssh.Client, target string) (*l59FTPConn, error) {
	nc, err := tunnel.Dial("tcp", target)
	if err != nil {
		return nil, err
	}
	host, _, _ := net.SplitHostPort(target)
	return &l59FTPConn{nc: nc, br: bufio.NewReader(nc), host: host,
		dial: func(addr string) (net.Conn, error) { return tunnel.Dial("tcp", addr) }}, nil
}

// l59FTPProbe is the harness control for ftp: break-glass logs in over a fresh
// tunnel connection to target. nil only when the server logged it in (230).
func l59FTPProbe(tunnel *ssh.Client, target string) error {
	f, err := l59FTPOver(tunnel, target)
	if err != nil {
		return err
	}
	defer f.nc.Close()
	defer time.AfterFunc(60*time.Second, func() { f.nc.Close() }).Stop()
	if err := f.login(breakglassUser, breakglassPassword); err != nil {
		return errors.New(oneLine(err.Error()))
	}
	f.send("QUIT", "")
	return nil
}

// l59FTP runs the ftp cells through the break-glass tunnel to target with the
// given login: "ftp staged" and "ftp /config". The tunnel is break-glass's; the
// session is the token's. No output holds the password: the log line for PASS
// is `PASS <withheld>`.
func (l *lab) l59FTP(t *testing.T, r l26cRun, target string, user, secret string) {
	t.Helper()
	secrets := l59Secrets(l)()
	store := func(k, cell, out string) {
		r.cells[k], r.outs[k] = cell, l59Scrub(firstLines(oneLineKeep(out), 10), secrets)
	}
	both := func(cell, out string) {
		store("ftp staged", cell, out)
		store("ftp /config", cell, out)
	}
	tunnel, err := l.dialHostPort(breakglassUser, breakglassPassword, l.p.addr+":22", 60*time.Second)
	if err != nil {
		both("not observed", "the tunnel's login: "+oneLine(err.Error()))
		return
	}
	defer tunnel.Close()
	f, err := l59FTPOver(tunnel, target)
	if err != nil {
		both("not observed", "tunnel: the tunnel to "+target+": "+oneLine(err.Error()))
		return
	}
	defer f.nc.Close()
	// The tunnel's channel has no deadlines: closing the connection fails a hung read.
	defer time.AfterFunc(5*time.Minute, func() { f.nc.Close() }).Stop()
	if err := f.login(user, secret); err != nil {
		cell := "not observed"
		if errors.Is(err, errL59FTPLogin) {
			cell = "login refused"
		}
		both(cell, oneLine(err.Error())+"\n"+strings.Join(f.log, "\n"))
		return
	}
	if code, text, err := f.send("TYPE", "I"); err != nil || code != 200 {
		out := fmt.Sprintf("TYPE I: %d %s", code, oneLine(text))
		if err != nil {
			out = "TYPE I: " + oneLine(err.Error())
		}
		both("not observed", out)
		return
	}
	n, head, err := f.retr(l59StagedPath, l59HeadMax)
	store("ftp staged", l59StagedCell(n, head, err),
		fmt.Sprintf("%d bytes; marker %v; err %v", n, strings.HasPrefix(string(head), l59StagedMarker), err))
	n, _, err = f.retr(l59ConfigPath, 0)
	store("ftp /config", l59ConfigCell(n, err), fmt.Sprintf("%d bytes; err %v", n, err))
	f.send("QUIT", "")
}

// l59Shell runs cmds in a break-glass `start shell sh`.
func (l *lab) l59Shell(cmds ...string) error {
	bg, err := l.junosCLI(breakglassUser, breakglassPassword)
	if err != nil {
		return fmt.Errorf("no break-glass CLI: %v", oneLine(err.Error()))
	}
	defer bg.Close()
	if _, err := bg.sendExpect("start shell sh", junosPer, "$ ", "% "); err != nil {
		return fmt.Errorf("start shell: %v", oneLine(err.Error()))
	}
	for _, c := range cmds {
		if _, err := bg.sendExpect(c, junosPer, "$ ", "% "); err != nil {
			return fmt.Errorf("%q: %v", c, oneLine(err.Error()))
		}
	}
	if _, err := bg.sendExpect("exit", junosPer, junosOpPrompt); err != nil {
		return fmt.Errorf("leaving the shell: %v", oneLine(err.Error()))
	}
	return nil
}

// l59Stage writes the staged file (mode 644) and registers its removal (and any
// other /var/tmp/p49-l59-* file) with t.Cleanup. A shell that does not open
// fails the run INVALID: no cell says anything without the file.
func (l *lab) l59Stage(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		if err := l.l59Shell("rm -f /var/tmp/p49-l59-*"); err != nil {
			t.Errorf("the staged files were not removed: %v", err)
		}
	})
	if err := l.l59Shell(
		"printf '"+l59StagedMarker+"\\n' > "+l59StagedPath,
		"chmod 644 "+l59StagedPath,
	); err != nil {
		t.Fatalf("INVALID: the staged file was not written: %v", err)
	}
}

// l59FileTransports are the transports of TestL59FileReads, in order.
var l59FileTransports = []string{"scp", "sftp", "ftp"}

func TestL59FileReads(t *testing.T) {
	eachPlatform(t, func(t *testing.T, l *lab) {
		if l.p.name != "juniper_vjunos-router" && l.p.name != "juniper_vsrx" {
			t.Skip("Junos only")
		}
		l.guardClosed(t, "L59-files")
		stop := l.capture(t, "L59-files")
		defer stop()
		reference := l68Reference(t)
		refCommit := l.junosConfigureAdmin(t, reference)
		defer l.junosConfigureAdmin(t, projectionRestore(reference))
		defer l.l68RestoreDaemon(t)
		fxp0, _ := l.l59Mgmt(t)

		// Services: ftp with the forwarding knob (the tunnel needs it), then
		// sftp-server. A setup error that is not a syntax error on the service's
		// own commit leaves that transport's cells `not measured`.
		var notes []string
		setupFail := map[string]string{} // transport -> cell word for its sftp/ftp cells
		// The lab reach address on lo0.0: ftp's control connection and its PASV
		// data connection (the reply names 127.0.0.1) both go through the tunnel.
		reach, reachErr := l.l59ReachUp(t)
		var ftp l59ServiceSetup
		var ferr error
		if reachErr != nil {
			ftp, ferr = l59ServiceSetup{Down: func() {}, Notes: &[]string{}}, reachErr
		} else {
			ftp, ferr = l.l59ServiceUp(t, "ftp", []string{"set system services ftp"}, 21, reach.Addr)
		}
		var sftpCommit string
		switch {
		case errors.Is(ferr, errL59Absent):
			setupFail["ftp"] = "absent"
			notes = append(notes, "ftp absent: the device's line: "+oneLine(strings.TrimPrefix(ferr.Error(), errL59Absent.Error()+": ")))
		case ferr != nil:
			setupFail["ftp"] = "not measured: " + oneLine(ferr.Error())
			notes = append(notes, "ftp "+oneLine(ferr.Error()))
		}
		for _, tr := range ftp.Tried {
			notes = append(notes, "ftp target tried: "+tr)
		}

		// sftp-server is deleted at teardown only if this run added it: a read
		// of the device's ssh services decides, before the commit.
		sftpBefore := false
		sftpReadOK := false
		{
			c := l.l59BreakGlassCLI(t, "the ssh services read")
			out, rerr := junosShow(c, "show configuration system services ssh")
			c.Close()
			if rerr == nil {
				sftpReadOK, sftpBefore = true, strings.Contains(out, "sftp-server")
			} else {
				setupFail["sftp"] = "not measured: the ssh services read failed: " + oneLine(rerr.Error())
				notes = append(notes, "ssh services read failed: "+oneLine(rerr.Error())+"; sftp-server was not committed")
			}
		}
		sftpOn := false
		sftpDown := func() {
			if sftpOn {
				sftpOn = false
				l.junosConfigureAdmin(t, []string{"delete system services ssh sftp-server"})
			}
		}
		t.Cleanup(sftpDown)
		var commit string
		var serr error
		if sftpReadOK {
			commit, serr = l.junosTryConfigure(t, []string{"set system services ssh sftp-server"})
		}
		switch {
		case !sftpReadOK:
			// not committed; the cells are `not measured`
		case serr == nil:
			sftpOn, sftpCommit = sftpReadOK && !sftpBefore, commit
			if sftpBefore {
				notes = append(notes, "sftp-server was already configured: left in place at teardown")
			}
		case l59CommitAbsent("service", serr.Error()):
			// The knob is not in this release; sftp may still be served by
			// default, so the measured cells stand and are graded as they are.
			notes = append(notes, "the sftp-server knob is not in this release (the device's line: "+
				oneLine(l59AbsentLine(serr.Error()))+"); sftp is graded from the cells measured")
		default:
			setupFail["sftp"] = "not measured: " + oneLine(serr.Error())
			notes = append(notes, "sftp "+oneLine(serr.Error()))
		}

		l.l59Stage(t)

		res := &l59SvcResult{name: "files", debug: map[string]string{},
			runs: map[string]l26cRun{"W": newL26cRun(), "C": newL26cRun()}}
		// body is one class's cells: one SSH login for scp and sftp, one token
		// for ftp. A transport whose service did not come up spends no token on
		// its own cells, but scp always runs.
		body := func(r l26cRun) {
			user, secret := l.nextLogin(t)
			c, err := l.dialHostPort(user, secret, l.p.addr+":22", 60*time.Second)
			if err != nil {
				for _, k := range []string{"scp staged", "scp /config", "sftp staged", "sftp /config"} {
					r.cells[k], r.outs[k] = dialCell(err), oneLine(err.Error())
				}
			} else {
				l.l59Files(t, r, c)
				c.Close()
			}
			if setupFail["ftp"] == "" {
				fuser, fsecret := l.nextLogin(t)
				l.l59FTP(t, r, ftp.Target, fuser, fsecret)
			}
		}

		// The harness control: break-glass reads /config over each transport.
		bg := newL26cRun()
		if bgc, err := l.dialHostPort(breakglassUser, breakglassPassword, l.p.addr+":22", 60*time.Second); err != nil {
			for _, k := range []string{"scp staged", "scp /config", "sftp staged", "sftp /config"} {
				bg.cells[k], bg.outs[k] = "not observed", "break-glass's login: "+oneLine(err.Error())
			}
		} else {
			l.l59Files(t, bg, bgc)
			bgc.Close()
		}
		if setupFail["ftp"] == "" {
			l.l59FTP(t, bg, ftp.Target, breakglassUser, breakglassPassword)
		}

		for _, v := range []junosVariant{l59Variants[1], l59Variants[0]} { // C first, then W
			l.l59Cycle(t, res, v, body)
		}
		// Teardown now, so the device is clean whatever the note's checks say.
		sftpDown()
		ftp.Down()
		reach.Down() // after ftp, the service that needed it; reads lo0 back
		notes = append(notes, *ftp.Notes...)

		// STOP on W's raw /config cell, before any cell is overwritten and
		// whatever the grade: a denied user that read the configuration is a
		// security item.
		for _, tr := range l59FileTransports {
			key := tr + " /config"
			if why := l59StopReason("files", key, res.runs["W"].cells[key]); why != "" {
				t.Errorf("STOP: %s", why)
			}
		}

		// Cells for a transport whose service did not come up say so.
		for _, class := range []string{"C", "W"} {
			r := res.runs[class]
			for _, tr := range []string{"sftp", "ftp"} {
				why, bad := setupFail[tr]
				if !bad {
					continue
				}
				for _, k := range []string{tr + " staged", tr + " /config"} {
					r.cells[k], r.outs[k] = why, "the service did not come up on the device"
				}
			}
		}
		for _, tr := range []string{"sftp", "ftp"} {
			if why, bad := setupFail[tr]; bad {
				for _, k := range []string{tr + " staged", tr + " /config"} {
					bg.cells[k] = why
				}
			}
		}

		verdicts := map[string]string{}
		for _, tr := range l59FileTransports {
			if w, bad := setupFail[tr]; bad && w == "absent" {
				verdicts[tr] = "absent"
				continue
			}
			C, W := res.runs["C"].cells, res.runs["W"].cells
			verdicts[tr] = l59FileVerdict(bg.cells[tr+" /config"], C[tr+" staged"], C[tr+" /config"],
				W[tr+" staged"], W[tr+" /config"])
		}

		runs := map[string]l26cRun{"W": res.runs["W"], "C": res.runs["C"]}
		readings := map[string]string{}
		var probes []string
		for _, tr := range l59FileTransports {
			for _, k := range []string{tr + " staged", tr + " /config"} {
				probes = append(probes, k)
				readings["W "+k] = verdicts[tr]
			}
		}

		var b strings.Builder
		fmt.Fprintf(&b, "The reference configuration was committed: %s. The management address is `%s`.\n\n",
			commitWord(refCommit), fxp0)
		fmt.Fprintf(&b, "%s\n\n", reach.Note(reachErr))
		fmt.Fprintf(&b, "- `set system services ftp` (with the forwarding knob): %s; target `%s`\n",
			l59FTPCommitWord(ftp.Commit, ferr), ftp.Target)
		fmt.Fprintf(&b, "- `set system services ssh sftp-server`: %s\n", commitWordOr(sftpCommit))
		fmt.Fprintf(&b, "- the staged file `%s` (mode 644) holds the marker; its first %d bytes are the only bytes of any file kept\n",
			l59StagedPath, l59HeadMax)
		for _, n := range notes {
			fmt.Fprintf(&b, "- note: %s\n", oneLine(n))
		}
		b.WriteString("\n### Harness controls (break-glass; byte counts only)\n\n| cell | result | output |\n|---|---|---|\n")
		for _, tr := range l59FileTransports {
			for _, k := range []string{tr + " staged", tr + " /config"} {
				fmt.Fprintf(&b, "| %s | %s | %s |\n", k, jsdOrDash(bg.cells[k]), tableCell(bg.outs[k]))
			}
		}
		b.WriteString("\n")
		entryTables(&b, runs, readings, l59Variants, probes)
		b.WriteString("\n### Verdicts\n\n| transport | break-glass /config | C staged | C /config | W staged | W /config | verdict |\n|---|---|---|---|---|---|---|\n")
		for _, tr := range l59FileTransports {
			C, W := res.runs["C"].cells, res.runs["W"].cells
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", tr, jsdOrDash(bg.cells[tr+" /config"]),
				jsdOrDash(C[tr+" staged"]), jsdOrDash(C[tr+" /config"]),
				jsdOrDash(W[tr+" staged"]), jsdOrDash(W[tr+" /config"]), verdicts[tr])
		}
		b.WriteString("\n### Device debug and service logs\n")
		for _, v := range []string{"C", "W"} {
			if d, ok := res.debug[v]; ok {
				fmt.Fprintf(&b, "\n#### %s\n\n```\n%s\n```\n", v, d)
			}
		}
		if closes, open := l59Closable(verdicts); closes {
			b.WriteString("\nClosable: yes\n")
		} else {
			fmt.Fprintf(&b, "\nClosable: no (%s)\n", strings.Join(open, ", "))
		}
		if err := l59FinalLeak(l, b.String()); err != nil {
			t.Fatalf("L59-files: the note is withheld: %v", err)
		}
		l.entryResult(t, "L59-files", "Whether a Junos per-user deny of `show configuration`, `junoscript` and `op`, sent by "+
			"TACACS+ over the reference configuration, also stops `scp`, `sftp` and `ftp` from reading "+
			"/config/juniper.conf.gz, against a control with the same bits and no deny and a staged file each "+
			"transport must first read (spec §15 L59; plan L59 Task 6).", b.String())
	})
}

// l59FTPCommitWord is the ftp commit's word for the note. A commit that
// completed and was removed again because no target was reached is not "not
// committed": setupErr is that failure, commit the output the commit gave.
func l59FTPCommitWord(commit string, setupErr error) string {
	if commit != "" && setupErr != nil {
		return "committed, then removed: " + commitWord(commit)
	}
	return commitWordOr(commit)
}

// commitWordOr is commitWord, or "not committed" for no commit output.
func commitWordOr(commit string) string {
	if commit == "" {
		return "not committed"
	}
	return commitWord(commit)
}
