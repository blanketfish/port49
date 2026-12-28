//go:build lab

package lab

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// L110 on Junos: what the device says when the restored file is loaded, and which block of the file it does not take.

// l110Segment is a top-level block of a Junos configuration (Block, Name its first line) or the text between blocks.
type l110Segment struct {
	Name  string
	Text  string
	Block bool
}

// l110Segments splits a configuration into its top-level blocks (a line without indentation that ends in "{", to the line "}") and
// what lies between them. Joining the Text of every segment gives the configuration back.
func l110Segments(cfg string) []l110Segment {
	var out []l110Segment
	var cur []string
	var name string
	in := false
	flush := func(block bool) {
		if len(cur) > 0 {
			out = append(out, l110Segment{Name: name, Text: strings.Join(cur, "\n") + "\n", Block: block})
		}
		cur, name = nil, ""
	}
	for _, ln := range strings.Split(strings.TrimSuffix(strings.ReplaceAll(cfg, "\r", ""), "\n"), "\n") {
		switch {
		case !in && len(ln) > 0 && ln[0] != ' ' && ln[0] != '\t' && ln[0] != '}' && strings.HasSuffix(strings.TrimSpace(ln), "{"):
			flush(false)
			in, name = true, strings.TrimSpace(ln)
			cur = append(cur, ln)
		case in && ln == "}":
			cur = append(cur, ln)
			flush(true)
			in = false
		default:
			cur = append(cur, ln)
		}
	}
	flush(in)
	return out
}

// l110Variant is the restored configuration with the block called name taken from the device's own configuration (dropped when
// the device has none of that name).
func l110Variant(restored, own, name string) string {
	ownText, have := "", false
	for _, s := range l110Segments(own) {
		if s.Block && s.Name == name {
			ownText, have = s.Text, true
		}
	}
	var b strings.Builder
	for _, s := range l110Segments(restored) {
		switch {
		case s.Block && s.Name == name && have:
			b.WriteString(ownText)
		case s.Block && s.Name == name:
		default:
			b.WriteString(s.Text)
		}
	}
	return b.String()
}

// l110BlockNames are the top-level blocks of a configuration, in order.
func l110BlockNames(cfg string) []string {
	var out []string
	for _, s := range l110Segments(cfg) {
		if s.Block {
			out = append(out, s.Name)
		}
	}
	return out
}

// l110HashToken is a crypt hash or an encrypted secret as Junos prints it.
var l110HashToken = regexp.MustCompile(`\$[0-9]\$[^\s";]+`)

// l110Said is what a device said in reply to a command, as short lines: no echo (the first line), no prompt lines, no blanks,
// every value of this run and every hash hidden, at most limit lines of 160 characters, the last ones when last is set.
func l110Said(out string, secrets []string, limit int, last bool) []string {
	var lines []string
	for i, ln := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		t := strings.TrimSpace(ln)
		if i == 0 || t == "" || (strings.Contains(t, "@") && (strings.HasSuffix(t, ">") || strings.HasSuffix(t, "#"))) {
			continue
		}
		lines = append(lines, oneLineMax(maskRestoreValues(t, secrets), 160))
	}
	if len(lines) > limit {
		if last {
			lines = lines[len(lines)-limit:]
		} else {
			lines = lines[:limit]
		}
	}
	return lines
}

func l110QuotedLines(lines []string) string {
	if len(lines) == 0 {
		return "nothing"
	}
	return "`" + strings.Join(lines, "`; `") + "`"
}

// l110JunosRefusal matches the lines of a Junos reply that say a line or a file was refused. "no errors from ..." is not one.
var l110JunosRefusal = regexp.MustCompile(`(?i)(^error:|syntax error|unknown command|statement [^\n]* ignored)`)

// l110JunosRefused is l110Refused for Junos.
func l110JunosRefused(reply string, values []string, limit int) (count int, shown []string) {
	for _, ln := range strings.Split(strings.ReplaceAll(reply, "\r", ""), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || !l110JunosRefusal.MatchString(ln) {
			continue
		}
		count++
		if len(shown) < limit {
			shown = append(shown, oneLineMax(maskRestoreValues(ln, values), 160))
		}
	}
	return
}

// junosCheckNow runs `commit check` on the candidate as it is, and says what came back.
func (r *l110Run) junosCheckNow(c *cliConn, label string) {
	if _, err := c.sendExpect("configure", 60*time.Second, junosCfgPrompt); err != nil {
		r.say("- **`commit check` %s:** not run: %s.", label, r.masked(err))
		return
	}
	out, err := c.sendExpect("commit check", 240*time.Second, junosCfgPrompt)
	_, _ = c.sendExpect("exit", 60*time.Second, junosOpPrompt)
	if err != nil {
		r.say("- **`commit check` %s:** no answer: %s.", label, r.masked(err))
		return
	}
	r.say("- **`commit check` %s:** succeeds: %s; said: %s.", label, yesNo(strings.Contains(out, "configuration check succeeds")), l110QuotedLines(l110Said(out, r.secrets, 4, false)))
	r.ev.add("junos_check_"+strings.ReplaceAll(label, " ", "_"), map[string]any{"succeeds": strings.Contains(out, "configuration check succeeds")})
}

// junosLoad is `load override FILE` in configuration mode, then what the device says about it: the changes against the running
// configuration, the check in detail, and a commit that rolls itself back in 5 minutes unless confirmed, which is confirmed from a new login. The commit is tried whatever the check said. Operational evidence follows: the commit history and the log lines of mgd.
func (r *l110Run) junosLoad(c *cliConn, loadCmd string) (string, error) {
	var all strings.Builder
	step := func(cmd string, within time.Duration) (string, error) {
		out, err := c.sendExpect(cmd, within, junosCfgPrompt)
		all.WriteString(out)
		return out, err
	}
	if out, err := c.sendExpect("configure", 60*time.Second, junosCfgPrompt); err != nil {
		return out, err
	}
	out, err := step(loadCmd, 240*time.Second)
	if err != nil {
		return all.String(), err
	}
	loaded := strings.Contains(out, "load complete")
	r.say("- **Junos, `%s`:** said %s.", loadCmd, l110QuotedLines(l110Said(out, r.secrets, 6, false)))
	cmp, _ := step("show | compare | no-more", 120*time.Second)
	changed := 0
	for _, ln := range l110Said(cmp, r.secrets, 100000, false) {
		if strings.HasPrefix(ln, "+") || strings.HasPrefix(ln, "-") {
			changed++
		}
	}
	r.say("- **`show | compare`, the candidate against the running configuration:** %d lines added or removed. The first 20 lines, values and hashes hidden: %s.", changed, l110QuotedLines(l110Said(cmp, r.secrets, 20, false)))
	chk, _ := step("commit check", 240*time.Second)
	checkOK := strings.Contains(chk, "configuration check succeeds")
	r.say("- **`commit check`:** succeeds: %s; said: %s.", yesNo(checkOK), l110QuotedLines(l110Said(chk, r.secrets, 8, false)))
	cm, _ := step("commit confirmed 5", 300*time.Second)
	commitOK := strings.Contains(cm, "commit complete")
	r.say("- **`commit confirmed 5`, tried whatever the check said:** completed: %s; said: %s.", yesNo(commitOK), l110QuotedLines(l110Said(cm, r.secrets, 8, false)))
	confirmedOK := false
	if commitOK {
		// the page: a new login first, and the confirming commit from it, so that a configuration that locks everyone out is rolled back
		_, _ = c.sendExpect("exit", 60*time.Second, junosOpPrompt)
		conn := c
		nc, lerr := r.l.l110FreshLogin()
		if lerr != nil {
			r.say("- **The new login after `commit confirmed 5`:** failed: %s. The confirming commit is made from the first session.", r.masked(lerr))
		} else {
			defer nc.Close()
			conn = nc
			r.say("- **The new login after `commit confirmed 5`:** worked.")
		}
		if _, err := conn.sendExpect("configure", 60*time.Second, junosCfgPrompt); err == nil {
			cf, _ := conn.sendExpect("commit", 300*time.Second, junosCfgPrompt)
			confirmedOK = strings.Contains(cf, "commit complete")
			_, _ = conn.sendExpect("exit", 60*time.Second, junosOpPrompt)
		}
		r.say("- **The confirming `commit`:** completed: %s.", yesNo(confirmedOK))
	} else {
		_, _ = step("rollback 0", 60*time.Second)
		_, _ = c.sendExpect("exit", 60*time.Second, junosOpPrompt)
	}
	if sc, err := c.sendExpect("show system commit | no-more", 60*time.Second, junosOpPrompt); err == nil {
		r.say("- **`show system commit`:** %s.", l110QuotedLines(l110Said(sc, r.secrets, 6, false)))
	}
	if lg, err := c.sendExpect(`show log messages | match "mgd|commit|propagat" | no-more`, 180*time.Second, junosOpPrompt); err == nil {
		r.say("- **The last lines of `show log messages` that name mgd, commit or propagation** (values hidden): %s.", l110QuotedLines(l110Said(lg, r.secrets, 12, true)))
	}
	r.ev.add("junos_load", map[string]any{"loaded": loaded, "lines_changed": changed, "check_succeeds": checkOK, "commit_completed": commitOK, "confirmed": confirmedOK})
	if !loaded || !commitOK || !confirmedOK {
		return all.String(), fmt.Errorf("the file was loaded: %v; the check succeeded: %v; the commit completed: %v; it was confirmed: %v", loaded, checkOK, commitOK, confirmedOK)
	}
	return all.String(), nil
}

// junosBisect finds the block of the restored file the device does not take: for each top-level block that differs from the device's
// own, a copy of the file with that block taken from the device's own configuration is loaded and checked, never committed. A
// check that passes names the block. Each copy goes to the device with the command that worked for the file.
func (r *l110Run) junosBisect(c *cliConn, pf l110Platform, copyIdx int, own string) {
	restored := r.restored
	var passes, fails []string
	var made []string
	for i, name := range l110BlockNames(restored) {
		variant := l110Variant(restored, own, name)
		if variant == restored {
			continue // the device's own block is the file's
		}
		file := fmt.Sprintf("l110v%d.restore", i)
		path := filepath.Join(r.dir, file)
		if err := os.WriteFile(path, []byte(variant), 0o600); err != nil {
			r.say("- **Block test:** could not write a copy: %s.", r.masked(err))
			return
		}
		srv, err := serveOnce("172.100.100.1", r.l.p.addr, "/"+file, path)
		if err != nil {
			r.say("- **Block test:** could not serve a copy: %s.", r.masked(err))
			return
		}
		cmds := pf.copyCmds(srv.URL)
		if copyIdx >= len(cmds) {
			srv.Close()
			return
		}
		cmd := strings.ReplaceAll(cmds[copyIdx], "/var/tmp/"+l110File, "/var/tmp/"+file)
		_, err = c.sendExpect(cmd, 90*time.Second, junosOpPrompt)
		if err != nil {
			_, _ = c.sendKeysExpect("\x03", 30*time.Second, junosOpPrompt)
		}
		select {
		case <-srv.Done:
		case <-time.After(20 * time.Second):
		}
		srv.Close()
		made = append(made, "/var/tmp/"+file)
		if _, err := c.sendExpect("configure", 60*time.Second, junosCfgPrompt); err != nil {
			r.say("- **Block test:** no configuration mode: %s.", r.masked(err))
			return
		}
		_, _ = c.sendExpect("load override /var/tmp/"+file, 240*time.Second, junosCfgPrompt)
		out, _ := c.sendExpect("commit check", 240*time.Second, junosCfgPrompt)
		_, _ = c.sendExpect("rollback 0", 60*time.Second, junosCfgPrompt)
		_, _ = c.sendExpect("exit", 60*time.Second, junosOpPrompt)
		if strings.Contains(out, "configuration check succeeds") {
			passes = append(passes, name)
		} else {
			fails = append(fails, name)
		}
	}
	for _, f := range made {
		_, _ = c.sendExpect("file delete "+f, 60*time.Second, junosOpPrompt)
	}
	r.say("- **Which block of the file the device does not take** (the file with one top-level block taken from the device's own configuration, loaded and checked, never committed): the check passes with the device's own block for: %s; it still fails for: %s.",
		l110QuotedLines(passes), l110QuotedLines(fails))
	r.ev.add("junos_block_test", map[string]any{"check_passes_with_own": passes, "check_fails_with_own": fails})
}
