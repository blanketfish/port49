//go:build lab

package lab

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/deviceaaa"
)

// l88PasteFake is a Junos CLI with an active and a candidate configuration, as far as l88PasteWhole goes.
type l88PasteFake struct {
	out          *syncBuf
	buf          string
	active, cand []string
	config, load bool
	n            int
	drop         string // a pasted line that gets lost without a message
	commits      bool   // the paste changes the active configuration
}

func (f *l88PasteFake) apply(ln string) {
	if path, ok := strings.CutPrefix(ln, "delete "); ok {
		f.cand = slices.DeleteFunc(f.cand, func(l string) bool { return strings.HasPrefix(l+" ", "set "+path+" ") })
		return
	}
	ln = strings.ReplaceAll(ln, `"`+labKeyDefault+`"`, `"$9$abcDEF"; ## SECRET-DATA`)
	f.cand = append(f.cand, l88ExpandLists([]string{ln})...)
}

func (f *l88PasteFake) Write(p []byte) (int, error) {
	f.buf += string(p)
	for {
		if rest, ok := strings.CutPrefix(f.buf, "\x04"); ok && f.load {
			f.buf, f.load = rest, false
			f.say("load complete")
			continue
		}
		ln, rest, ok := strings.Cut(f.buf, "\n")
		if !ok {
			return len(p), nil
		}
		f.buf = rest
		if f.load {
			f.n++
			switch {
			case strings.HasPrefix(ln, "#"):
				fmt.Fprintf(f.out, "terminal:%d:(0) unknown command: #\r\n", f.n)
			case f.drop == "" || !strings.Contains(ln, f.drop):
				f.apply(ln)
			}
			continue
		}
		f.line(ln)
	}
}

func (f *l88PasteFake) say(s string) {
	mark := "> "
	if f.config {
		mark = "# "
	}
	fmt.Fprintf(f.out, "%s\r\n\r\nbreakglass@vsrx1%s", s, mark)
}

func (f *l88PasteFake) line(ln string) {
	switch {
	case ln == "configure":
		f.config, f.cand = true, slices.Clone(f.active)
		f.say("[edit]")
	case ln == "exit":
		f.config = false
		f.say("")
	case ln == "rollback 0":
		if f.commits {
			f.active = slices.Clone(f.cand)
		}
		f.cand = slices.Clone(f.active)
		f.say("load complete")
	case ln == "load set terminal":
		f.load, f.n = true, 0
		fmt.Fprint(f.out, "[Type ^D at a new line to end input]\r\n")
	case strings.HasPrefix(ln, "show configuration | display set"):
		f.say(strings.Join(f.active, "\r\n"))
	case strings.HasPrefix(ln, "show system "):
		f.say(strings.Join(f.cand, "\r\n"))
	case f.config && (strings.HasPrefix(ln, "set ") || strings.HasPrefix(ln, "delete ")):
		f.apply(ln)
		f.say("\r\n[edit]")
	default:
		f.say("")
	}
}

// l88Run3Said is what vSRX 21.4R3.15 answered to the pasted file on 2026-12-19, byte for byte, with the bell before
// the first message. The device had no authentication-order then, so its delete line drew a warning.
const l88Run3Said = "\aterminal:1:(0) unknown command: #\r\nterminal:2:(0) unknown command: #\r\nterminal:3:(0) unknown command: #\r\n" +
	"terminal:4:(0) unknown command: #\r\nterminal:5:(0) unknown command: #\r\nterminal:6:(0) unknown command: #\r\n" +
	"terminal:7:(0) unknown command: #\r\nterminal:8:(0) unknown command: #\r\nterminal:9:(0) unknown command: #\r\n" +
	"terminal:10:(0) unknown command: #\r\nterminal:11:(0) unknown command: #\r\nterminal:12:(0) unknown command: #\r\n" +
	"terminal:13:(0) unknown command: #\r\nterminal:14:(0) unknown command: #\r\nterminal:15:(0) unknown command: #\r\n" +
	"terminal:16:(0) unknown command: #\r\n[edit system]\r\n  warning: statement not found: authentication-order\r\n" +
	"terminal:19:(0) unknown command: #\r\nterminal:20:(0) unknown command: #\r\nterminal:21:(0) unknown command: #\r\n" +
	"terminal:28:(0) unknown command: #\r\nterminal:29:(0) unknown command: #\r\nterminal:37:(0) unknown command: #\r\n" +
	"terminal:38:(0) unknown command: #\r\nterminal:39:(0) unknown command: #\r\nterminal:40:(0) unknown command: #\r\n" +
	"load complete\r\n\r\n[edit]\r\nbreakglass@srx1# \r\n\r\n[edit]\r\nbreakglass@srx1# "

func TestL88CommentsReadsTheRecordedAnswer(t *testing.T) {
	file, err := deviceaaa.RenderKeepingComments("juniper_junos", "tcp",
		l88Values(platform{name: "juniper_vsrx", node: "vsrx1", addr: "172.100.100.22"}, l88Servers), labKeyDefault)
	if err != nil {
		t.Fatal(err)
	}
	for _, ln := range file {
		if strings.HasPrefix(ln, "#") {
			continue
		}
		if !strings.HasPrefix(ln, "set ") && !strings.HasPrefix(ln, "delete ") {
			t.Fatalf("the file has a line of another kind: %q", ln)
		}
	}
	var r l88Pasted
	r.answers(file, l88Run3Said)
	if r.onComments != 25 || r.onOthers != 0 || r.unread != 0 || r.bells != 1 {
		t.Errorf("%d comment lines, %d others, %d unread, %d bells; want 25, 0, 0, 1", r.onComments, r.onOthers, r.unread, r.bells)
	}
	if len(r.messages) != 3 || r.messages["terminal:N:(0) unknown command: #"] != 25 || r.messages["load complete"] != 1 ||
		r.messages["warning: statement not found: authentication-order"] != 1 {
		t.Errorf("the messages are %v", r.messages)
	}
	if text := r.text(); strings.Contains(text, "\a") || !strings.Contains(text, "left out of the table: 1.") {
		t.Errorf("the note must count the bell and not hold it:\n%q", text)
	}
}

func TestL88PasteWholeReadsWhatTheDeviceTook(t *testing.T) {
	file, err := deviceaaa.RenderKeepingComments("juniper_junos", "tcp",
		l88Values(platform{name: "juniper_vsrx", node: "vsrx1", addr: "172.100.100.22"}, l88Servers), labKeyDefault)
	if err != nil {
		t.Fatal(err)
	}
	paste := func(f *l88PasteFake) l88Pasted {
		t.Helper()
		f.out = &syncBuf{}
		f.active = []string{"set system host-name vsrx1", "set system authentication-order tacplus", "set system authentication-order password",
			`set system tacplus-server 172.100.100.1 secret "$9$abcDEF"; ## SECRET-DATA`,
			"set system login user " + breakglassUser + " class super-user"}
		r, err := l88PasteWhole(&cliConn{name: "the fake device", in: f, out: f.out}, file, time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	r := paste(&l88PasteFake{})
	if f := r.fault(); f != "" {
		t.Errorf("a clean paste: %s", f)
	}
	if r.comments < 20 || r.onComments != r.comments || r.onOthers != 0 || r.del != 1 || r.lines != r.set+2 ||
		r.comments+r.blank+r.set+r.del != len(file) {
		t.Errorf("the counts are %+v", r)
	}
	text := r.text()
	for _, want := range []string{fmt.Sprintf("| `terminal:N:(0) unknown command: #` | %d |", r.comments), "| `load complete` | 1 |",
		fmt.Sprintf("%d of %d `set` lines are there", r.lines, r.lines), "Nothing was committed"} {
		if !strings.Contains(text, want) {
			t.Errorf("the note lacks %q:\n%s", want, text)
		}
	}
	for _, f := range []*l88PasteFake{{}, {drop: "secret"}} {
		text := paste(f).text()
		if strings.Contains(text, labKeyDefault) || strings.Contains(text, "$9$") || len(qualNoteGate(text, []string{labKeyDefault, breakglassPassword})) > 0 {
			t.Errorf("the note holds a credential:\n%s", text)
		}
	}

	if r := paste(&l88PasteFake{drop: "accounting events"}); len(r.missing) != 3 || !strings.Contains(r.fault(), "not loaded") ||
		!strings.Contains(r.text(), "**Not loaded:** `set system accounting events login`") {
		t.Errorf("a lost line is not said: %q\n%s", r.fault(), r.text())
	}
	if r := paste(&l88PasteFake{drop: "delete system"}); !strings.Contains(r.fault(), "delete line did not act") ||
		strings.Contains(r.text(), "line acted") || !strings.Contains(r.text(), "line did not act as it should") {
		t.Errorf("a lost delete is not said: %q\n%s", r.fault(), r.text())
	}
	if r := paste(&l88PasteFake{commits: true}); !strings.Contains(r.fault(), "active configuration changed") || strings.Contains(r.text(), "Nothing was committed") {
		t.Errorf("a changed device is not said: %q", r.fault())
	}
	var other l88Pasted
	other.answers([]string{"set system x"}, "terminal:1:(0) unknown command: #\r\nload complete\r\n")
	if other.onOthers != 1 || other.fault() == "" {
		t.Errorf("the message for a line that is no comment passed: %+v", other)
	}
	if r.unread != 0 {
		t.Errorf("%d lines of a clean paste count as unread", r.unread)
	}
	var odd l88Pasted
	odd.answers(nil, "something new\r\n\r\nload complete\r\n\r\n[edit]\r\nbreakglass@vsrx1# \r\n")
	if text := odd.text(); odd.unread != 1 || !strings.Contains(text, "not shown here: 1.") || strings.Contains(text, "something new") {
		t.Errorf("a line the note doesn't show is not counted: %d\n%s", odd.unread, text)
	}
}
