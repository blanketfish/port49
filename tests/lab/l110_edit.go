//go:build lab

package lab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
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
func (r *l110Run) tryEdits(c *cliConn, pf l110Platform, res *l110Device, before string) {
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
		// what the transfer needs is put in again: a replace removes the lines that were added for it (the HTTP client's source
		// interface), and a copy without them does not reach this host
		if err := r.settlePrompt(c, l.p.node, l110Renamed); err != nil {
			srv.Close()
			r.say("- **Edit %d:** not tried, no prompt: %s.", i+1, r.masked(err))
			return
		}
		if len(pf.prepare) > 0 {
			_ = r.applyLines(c, pf, pf.prepare, true)
		}
		_, _ = l110Exec(c, pf.remove, 60*time.Second, l.p.node+"#", l110Renamed+"#")
		cmds := pf.copyCmds(srv.URL)
		if res.copyIdx >= len(cmds) {
			srv.Close()
			return
		}
		cout, cerr := l110Exec(c, cmds[res.copyIdx], 120*time.Second, l.p.node+"#", l110Renamed+"#")
		fetched := false
		select {
		case <-srv.Done:
			fetched = true
		case <-time.After(20 * time.Second):
		}
		srv.Close()
		if n, shown := l110Refused(cout, r.secrets, 3); cerr != nil || !fetched || n > 0 {
			r.say("- **Edit %d:** the copy to the device did not take: it asked this host for the file: %s; lines that say it failed: %s.", i+1, yesNo(fetched), l110QuotedLines(shown))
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
		r.noteAbort(res, out)
		if count == 0 && res.abortPasses > 0 {
			// the replace said it gave up after some passes: only the configuration that results says whether it is the one meant
			if err := r.settlePrompt(c, l.p.node, l110Renamed); err == nil {
				if after, err := r.show(c, pf); err == nil && diffRunning(before, after).Differ != 0 {
					count = 1
					shown = []string{fmt.Sprintf("the replace gave up after %d passes and %d lines differ", res.abortPasses, diffRunning(before, after).Differ)}
				}
			}
		}
		if count == 0 {
			res.editWorked, res.editCommand = e.Label, l110EditedCommand(i)
			res.replaceWorked = cmd + " (after the edit)"
			res.tookWithEdit = true
			if res.abortPasses > 0 { // the same replace once more: does it say the same, and is the configuration still the one meant
				out2, _ := l110Exec(c, cmd, 240*time.Second, l.p.node+"#", l110Renamed+"#")
				r.say("- **The same replace run a second time:** it gave up again: %s; it said: %s.", yesNo(l110AbortPasses(out2) > 0), l110QuotedLines(l110Said(out2, r.secrets, 4, true)))
			}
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

// l110Aborted matches the line IOS XE ends a replace with when it gave up after some passes.
var l110Aborted = regexp.MustCompile(`(?i)rollback aborted after (\d+) passes?`)

// l110AbortPasses is N of "Rollback aborted after N passes" in a reply, 0 for none.
func l110AbortPasses(out string) int {
	if m := l110Aborted.FindStringSubmatch(out); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// l110Configlet is the commands IOS XE lists after a replace that gave up: "the rollback configlet from the last pass". Each is a
// line between that sentence and the end of the reply, without the rows of asterisks and the headings.
func l110Configlet(out string) []string {
	var cmds []string
	in := false
	for _, ln := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		t := strings.TrimSpace(ln)
		switch {
		case strings.Contains(strings.ToLower(t), "rollback configlet"):
			in = true
		case !in || t == "" || strings.Trim(t, "*") == "" || strings.HasPrefix(strings.ToLower(t), "!list of") || l110Aborted.MatchString(t):
		case strings.HasPrefix(t, "%") || strings.HasSuffix(t, "#"):
			in = false
		default:
			cmds = append(cmds, strings.TrimRight(ln, " \t")) // the indentation says which block a line belongs to
		}
	}
	return cmds
}

// l110SecretWord is a word that holds one of the words of a secret, followed by its value (and a type digit before it): the form
// of a line decides what is hidden, not whether the value is one this run made. A device's own type 7 value is reversible, and is
// not among the values this run made.
var l110SecretWord = regexp.MustCompile(`(?i)\b([\w-]*(?:key|secret|password|passphrase|community)[\w-]*)((?:[ \t]+(?:\d+|md5|sha\w*))*)([ \t]+)("[^"]*"|\S+)`)

// l110MaskForm hides the value after every word of a secret by its form, besides the values of this run.
func l110MaskForm(s string, secrets []string) string {
	return maskRestoreValues(l110SecretWord.ReplaceAllString(s, "${1}${2}${3}<removed>"), secrets)
}

// l110ConfigletSummary sorts the commands of a replace's last pass: the secret commands by kind, each inside its block (a `key` line
// under `tacacs server NAME`) and a `no ...` like the statement it undoes; the headers of blocks that hold such a command, counted;
// and the others, hidden by the form of the line. Lines keep their indentation. `end` and comments are not counted.
func l110ConfigletSummary(cmds, secrets []string) (kinds map[string]int, blocks int, other []string) {
	kinds = map[string]int{}
	type pending struct {
		text string
		held bool
	}
	var pend []*pending
	var header *pending
	headerStmt := ""
	for _, raw := range cmds {
		t := strings.TrimSpace(raw)
		if t == "" || t == "end" || strings.HasPrefix(t, "!") {
			continue
		}
		stmt := strings.TrimSpace(strings.TrimPrefix(t, "no "))
		indented := raw[0] == ' ' || raw[0] == '\t'
		path := ""
		if indented {
			path = headerStmt
		}
		if kind, _, ok := classifyStatement(path + "\x00" + stmt); ok && kind != "" {
			kinds[kind]++
			if indented && header != nil {
				header.held = true
			}
			continue
		}
		if indented {
			other = append(other, oneLineMax(l110MaskForm(t, secrets), 100))
			continue
		}
		header = &pending{text: oneLineMax(l110MaskForm(t, secrets), 100)}
		headerStmt = stmt
		pend = append(pend, header)
	}
	for _, p := range pend {
		if p.held {
			blocks++
		} else {
			other = append(other, p.text)
		}
	}
	return
}

// noteAbort records, once, what a replace that gave up listed as its last pass: the number of passes and the commands by kind.
func (r *l110Run) noteAbort(res *l110Device, out string) {
	n := l110AbortPasses(out)
	if n == 0 || res.abortPasses > 0 {
		return
	}
	res.abortPasses = n
	cmds := l110Configlet(out)
	kinds, blocks, other := l110ConfigletSummary(cmds, r.secrets)
	r.say("- **The replace said it gave up after %d passes.** The commands it listed for the last pass: %d; secret commands by kind (a `key` counted inside its `tacacs server` block, a `no ...` like the statement): %s; headers of blocks that hold them: %d; commands that are not secrets: %s.",
		n, len(cmds), l110Counts(kinds), blocks, l110QuotedLines(other))
	r.ev.add("rollback_aborted", map[string]any{"passes": n, "last_pass_commands": len(cmds), "secret_kinds": kinds, "secret_block_headers": blocks, "other_commands": len(other)})
}
