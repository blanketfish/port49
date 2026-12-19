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
