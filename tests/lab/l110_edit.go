//go:build lab

package lab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// When a platform refuses the restored file as it is (IOS XE: "%The input file is not a valid config file."), the file is edited
// with one command a person can type on the machine that holds the backup, and tried again. The commands are run by the test
// exactly as they are printed in the note, with FILE the copy.

// l110Edit is one edit: a label for the note and the command, in which FILE is the copy of the restored file.
type l110Edit struct {
	Label string
	Cmd   string
}

// l110Edits are tried in this order, each on the file as the one before left it, and the first one the device accepts stays.
var l110Edits = []l110Edit{
	{"without the comment block above the line `version`", `sed -i '1,/^version /{/^version /!d}' FILE`},
	{"also with exactly one `end` as the last line", `sed -i '/^end$/d' FILE && printf 'end\n' >> FILE`},
}

// l110RunEdit runs an edit command on a file, with FILE standing for the file's path.
func l110RunEdit(cmd, path string) error {
	out, err := exec.Command("sh", "-c", `FILE="$1"; `+strings.ReplaceAll(cmd, "FILE", `"$FILE"`), "sh", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, oneLineMax(string(out), 120))
	}
	return nil
}

// l110EditedCommand is the commands of the edits up to and including the one at index i, as one line to type.
func l110EditedCommand(i int) string {
	var cmds []string
	for _, e := range l110Edits[:i+1] {
		cmds = append(cmds, e.Cmd)
	}
	return strings.Join(cmds, " && ")
}

// tryEdits puts the restored file through the edits one at a time, copies it to the device and runs the platform's first replace
// command, until one is accepted. Nothing in a refused attempt is applied. Whether the platform offers a merge of the file into the
// running configuration is only looked up in its help, never used (a merge adds lines and removes none).
func (r *l110Run) tryEdits(c *cliConn, pf l110Platform, res *l110Device) {
	l := r.l
	work := filepath.Join(r.dir, "edited.restore")
	if err := os.WriteFile(work, []byte(r.restored), 0o600); err != nil {
		r.say("- **Edits of the file:** not tried: %s.", r.masked(err))
		return
	}
	for i, e := range l110Edits {
		if err := l110RunEdit(e.Cmd, work); err != nil {
			r.say("- **Edit %d** (%s): the command failed on this machine: %s.", i+1, e.Label, r.masked(err))
			return
		}
		srv, err := serveOnce("172.100.100.1", l.p.addr, "/"+l110File, work)
		if err != nil {
			r.say("- **Edit %d:** not tried, no server for the file: %s.", i+1, r.masked(err))
			return
		}
		_, _ = l110Exec(c, pf.remove, 60*time.Second, l.p.node+"#", l110Renamed+"#")
		cmds := pf.copyCmds(srv.URL)
		if res.copyIdx >= len(cmds) {
			srv.Close()
			return
		}
		_, cerr := l110Exec(c, cmds[res.copyIdx], 120*time.Second, l.p.node+"#", l110Renamed+"#")
		select {
		case <-srv.Done:
		case <-time.After(20 * time.Second):
		}
		srv.Close()
		if cerr != nil {
			r.say("- **Edit %d:** the copy to the device did not finish: %s.", i+1, r.masked(cerr))
			return
		}
		cmd := pf.replaceCmds[0]
		out, err := l110Exec(c, cmd, 240*time.Second, l.p.node+"#", l110Renamed+"#")
		count, shown := l110Refused(out, r.secrets, 5)
		if err != nil {
			count++
			shown = append(shown, oneLineMax(maskRestoreValues(err.Error(), r.secrets), 160))
		}
		res.editsTried = append(res.editsTried, e.Label)
		if count == 0 {
			res.editWorked, res.editCommand = e.Label, l110EditedCommand(i)
			res.replaceWorked = cmd + " (after the edit)"
			res.tookWithEdit = true
			return
		}
		r.say("- **Edit %d** (%s) is refused as well: %d lines of the reply say so; the first, values hidden: %s.", i+1, e.Label, count, l110QuotedLines(shown))
	}
	if pf.mergeHelp != "" {
		out, err := c.sendKeysExpect(pf.mergeHelp, 30*time.Second, c.prompt, l110Renamed+"#")
		_, _ = c.sendKeysExpect("\x15", 15*time.Second, c.prompt, l110Renamed+"#") // clears the line the help left
		r.say("- **No edit was accepted.** The help for `%s` %s `running-config` as a destination; a merge is not used, it adds lines and removes none.", pf.mergeHelp,
			map[bool]string{true: "offers", false: "does not offer"}[err == nil && strings.Contains(out, "running-config")])
	}
}

// l110Shape says how a configuration text is built, with no value in it: the lines above `version`, the line count, carriage
// returns, characters outside ASCII, whether it ends in a newline, and what its last three lines are (only `end`, `!` or blank are
// named, any other line is "other").
func l110Shape(text string) string {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	above := -1
	for i, ln := range lines {
		if strings.HasPrefix(ln, "version ") {
			above = i
			break
		}
	}
	nonASCII := 0
	for _, r := range text {
		if r > 127 {
			nonASCII++
		}
	}
	var last []string
	for i := len(lines) - 3; i < len(lines); i++ {
		if i < 0 {
			continue
		}
		switch t := strings.TrimSpace(lines[i]); {
		case t == "end", t == "!":
			last = append(last, t)
		case t == "":
			last = append(last, "blank")
		default:
			last = append(last, "other")
		}
	}
	aboveWord := "no `version` line"
	if above >= 0 {
		aboveWord = fmt.Sprintf("%d lines above `version`", above)
	}
	return fmt.Sprintf("%s, %d lines, %d carriage returns, %d characters outside ASCII, ends in a newline: %s, last three lines: %s",
		aboveWord, len(lines), strings.Count(text, "\r"), nonASCII, yesNo(strings.HasSuffix(text, "\n")), strings.Join(last, ", "))
}
