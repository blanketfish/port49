//go:build lab

package lab

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/deviceaaa"
	"github.com/blanketfish/port49/tests/lab/labcreds"
)

// l88CommentsEntry is the note of L88's cell (j): the shipped Junos file pasted whole, comments and all. TestL88
// itself types the commands alone, because deviceaaa.Render drops the comments.
const l88CommentsEntry = "L88-comments"

// TestL88Comments pastes deploy/device-aaa/juniper_junos.set into `load set terminal` as its header says,
// reads the candidate configuration back and takes it back. Nothing is committed.
func TestL88Comments(t *testing.T) {
	if os.Getenv("PORT49_LAB_L88_COMMENTS") != "1" {
		t.Skip("opt-in: make lab-l88-comments PLATFORM=vsrx (or vjunos)")
	}
	for _, p := range l88Start(t, "TestL88Comments pid "+strconv.Itoa(os.Getpid())) {
		if !l88Junos(p) {
			t.Fatalf("%s is no Junos platform", p.sel)
		}
		t.Run(p.name, func(t *testing.T) {
			l := labFor(t, p)
			file, err := deviceaaa.RenderKeepingComments("juniper_junos", "tcp", l88Values(p, l88Servers), labKeyDefault)
			if err != nil {
				t.Fatalf("INVALID: %v", err)
			}
			c, err := l.junosCLI(breakglassUser, breakglassPassword)
			if err != nil {
				t.Fatal("INVALID: no break-glass session")
			}
			defer c.Close()
			r, err := l88PasteWhole(c, file, 2*time.Second)
			if err != nil {
				t.Fatalf("INVALID: %v", err)
			}
			text := r.text()
			if bad := qualNoteGate(text, []string{labKeyDefault, breakglassPassword}); len(bad) > 0 {
				t.Fatalf("INVALID: no note written: %s", strings.Join(bad, "; "))
			}
			l.captureNote = "none: one break-glass CLI session, and no TACACS+ traffic is measured; the device's answer is counted below"
			l.result(t, l88CommentsEntry, "What Junos answers when `deploy/device-aaa/juniper_junos.set` is pasted whole, with its "+
				"comments, into `load set terminal`, and whether its other lines are loaded (spec §15 L88, cell j).", text)
			if f := r.fault(); f != "" {
				t.Error(f)
			}
		})
	}
}

// l88Pasted is what one paste showed.
type l88Pasted struct {
	comments, blank, set, del int
	messages                  map[string]int // the device's answers, the line number taken out, and how often each came
	bells                     int            // terminal bells (0x07) in the answer
	unread                    int            // lines of the answer that are none of those, a prompt, `[edit]` or blank
	onComments, onOthers      int            // `unknown command: #` for a comment line, and for any other line
	lines                     int            // set lines as the device shows them, a list as one line a member
	missing                   []string       // those the candidate lacks; a key is never in them
	order                     []string       // authentication-order in the candidate
	unchanged                 bool           // the active configuration is the one from before
}

var l88WantOrder = []string{"set system authentication-order tacplus"}

func (r l88Pasted) fault() string {
	switch {
	case r.messages["load complete"] != 1:
		return "Junos did not say load complete once"
	case r.onOthers > 0:
		return fmt.Sprintf("Junos said `unknown command: #` to %d lines that are no comments", r.onOthers)
	case len(r.missing) > 0:
		return fmt.Sprintf("%d of %d set lines were not loaded", len(r.missing), r.lines)
	case !slices.Equal(r.order, l88WantOrder):
		return fmt.Sprintf("the delete line did not act: %q", r.order)
	case !r.unchanged:
		return "the active configuration changed"
	}
	return ""
}

func (r l88Pasted) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Pasted: %d lines, of which %d comments, %d blank, %d `set` and %d `delete`. Before the paste, the "+
		"candidate configuration held none of the `set` lines: the test deleted there what the lab's own configuration has.\n\n",
		r.comments+r.blank+r.set+r.del, r.comments, r.blank, r.set, r.del)
	b.WriteString("What Junos answered, each different message once (`N` is the number of the pasted line):\n\n| message | times |\n|---|---|\n")
	var all []string
	for m := range r.messages {
		all = append(all, m)
	}
	sort.Strings(all)
	for _, m := range all {
		fmt.Fprintf(&b, "| `%s` | %d |\n", strings.ReplaceAll(m, "|", `\|`), r.messages[m])
	}
	fmt.Fprintf(&b, "\n- The table has the lines that start with `terminal:`, `warning:`, `error:` or `load complete`. Other lines that are not "+
		"blank, a prompt or `[edit]`, and are not shown here: %d.\n", r.unread)
	fmt.Fprintf(&b, "- Terminal bells (byte 0x07) in the answer, left out of the table: %d.\n", r.bells)
	fmt.Fprintf(&b, "- `unknown command: #` came for %d of the %d comment lines, and for %d other lines.\n", r.onComments, r.comments, r.onOthers)
	fmt.Fprintf(&b, "- Read back from the candidate configuration: %d of %d `set` lines are there (Junos shows a list as one line for "+
		"each member; a line with a key is compared without the key).\n", r.lines-len(r.missing), r.lines)
	for _, m := range r.missing {
		fmt.Fprintf(&b, "- **Not loaded:** `%s`\n", m)
	}
	acted := "The `delete` line acted"
	if !slices.Equal(r.order, l88WantOrder) {
		acted = "**The `delete` line did not act as it should**"
	}
	fmt.Fprintf(&b, "- %s: `authentication-order` was `password` before the paste, and after it the candidate held `%s`.\n",
		acted, strings.Join(r.order, "`, `"))
	if r.unchanged {
		b.WriteString("- Nothing was committed: `rollback 0` took the lines back, and the whole active configuration (`show configuration | " +
			"display set`) was the same before and after.\n")
	} else {
		b.WriteString("- **The active configuration was not the same before and after.**\n")
	}
	return b.String()
}

var (
	l88AtLine = regexp.MustCompile(`^terminal:(\d+):`)
	l88Prompt = regexp.MustCompile(`^\S+@\S+[#>]$`)
	l88Shown  = regexp.MustCompile(`(?m)^(set|deactivate|protect) .*$`) // what `display set` prints
)

// l88Answers sorts what the device said to the pasted lines into r.
func (r *l88Pasted) answers(pasted []string, said string) {
	r.messages = map[string]int{}
	// A bell stood right before the first message of the vSRX run of 2026-12-19. A terminal also rings when a paste
	// is too fast for it, so the note counts them; the lines read back show whether something was lost.
	r.bells = strings.Count(said, "\a")
	said = strings.ReplaceAll(said, "\a", "")
	for _, ln := range strings.Split(strings.ReplaceAll(said, "\r", "\n"), "\n") {
		ln = strings.TrimSpace(ln)
		at := l88AtLine.FindStringSubmatch(ln)
		if at == nil && !strings.HasPrefix(ln, "warning:") && !strings.HasPrefix(ln, "error:") && !strings.HasPrefix(ln, "load complete") {
			if ln != "" && !strings.HasPrefix(ln, "[edit") && !l88Prompt.MatchString(ln) {
				r.unread++
			}
			continue
		}
		r.messages[labcreds.RedactNote(l88AtLine.ReplaceAllString(ln, "terminal:N:"))]++
		if at != nil && strings.HasSuffix(ln, "unknown command: #") {
			if n, err := strconv.Atoi(at[1]); err == nil && n >= 1 && n <= len(pasted) && strings.HasPrefix(pasted[n-1], "#") {
				r.onComments++
			} else {
				r.onOthers++
			}
		}
	}
}

// l88PasteWhole pastes file in c, an operational-mode session, and leaves the device as it was. quiet is how long
// the device must say nothing before its answer counts as whole: a key it shows ends in `## SECRET-DATA`, so a
// prompt can't be told by its "# ".
func l88PasteWhole(c *cliConn, file []string, quiet time.Duration) (l88Pasted, error) {
	var r l88Pasted
	var want []string
	for _, ln := range file {
		switch {
		case strings.HasPrefix(ln, "#"):
			r.comments++
		case strings.TrimSpace(ln) == "":
			r.blank++
		case strings.HasPrefix(ln, "set "):
			r.set++
			want = append(want, ln)
		case strings.HasPrefix(ln, "delete "):
			r.del++
		default:
			return r, fmt.Errorf("the file holds a line that is no comment, set or delete")
		}
	}
	want = l88ExpandLists(want)
	r.lines = len(want)

	// No error below quotes the session: it could show a key.
	say := func(line, until string) (string, error) {
		from := len(c.transcript())
		if _, err := c.sendExpect(line, 120*time.Second, until); err != nil {
			return "", fmt.Errorf("%q was not answered as expected", line)
		}
		for n := -1; n != len(c.transcript()); {
			n = len(c.transcript())
			time.Sleep(quiet)
		}
		return c.transcript()[from:], nil
	}
	lines := func(show, until string) ([]string, error) {
		out, err := say(show+" | display set | no-more", until)
		if err != nil {
			return nil, err
		}
		got := l88Shown.FindAllString(strings.ReplaceAll(out, "\r", ""), -1)
		if len(got) == 0 {
			return nil, fmt.Errorf("%q showed no line", show)
		}
		return got, nil
	}

	if _, err := say("set cli screen-width 1000", junosOpPrompt); err != nil {
		return r, err
	}
	before, err := lines("show configuration", junosOpPrompt)
	if err != nil {
		return r, err
	}
	if _, err := say("configure", junosCfgPrompt); err != nil {
		return r, err
	}
	for _, ln := range []string{"delete system authentication-order", "set system authentication-order password",
		"delete system tacplus-server", "delete system accounting", "delete system login user " + breakglassUser} {
		out, err := say(ln, junosCfgPrompt)
		if err != nil {
			return r, err
		}
		if why := junosLineRefusal(ln, out); why != "" {
			return r, fmt.Errorf("%q was refused", ln)
		}
	}
	empty, err := lines("show system", junosCfgPrompt)
	if err != nil {
		return r, err
	}
	if n := len(l73MissingLines(want, strings.Join(empty, "\n"))); n != len(want) {
		return r, fmt.Errorf("the candidate already held %d of the %d set lines before the paste", len(want)-n, len(want))
	}

	if _, err := say("load set terminal", "^D"); err != nil {
		return r, err
	}
	from := len(c.transcript())
	if _, err := c.sendKeysExpect(strings.Join(file, "\n")+"\n\x04", 120*time.Second, "load complete"); err != nil {
		return r, fmt.Errorf("the paste did not end in load complete")
	}
	if _, err := say("", junosCfgPrompt); err != nil {
		return r, err
	}
	r.answers(file, c.transcript()[from:])

	loaded, err := lines("show system", junosCfgPrompt)
	if err != nil {
		return r, err
	}
	r.missing = l73MissingLines(want, strings.Join(loaded, "\n"))
	for _, ln := range loaded {
		if strings.HasPrefix(ln, "set system authentication-order") {
			r.order = append(r.order, strings.TrimSpace(ln))
		}
	}
	if _, err := say("rollback 0", "load complete"); err != nil {
		return r, err
	}
	if _, err := say("exit", junosOpPrompt); err != nil {
		return r, err
	}
	after, err := lines("show configuration", junosOpPrompt)
	if err != nil {
		return r, err
	}
	r.unchanged = slices.Equal(before, after)
	return r, nil
}
