//go:build lab

package lab

import (
	"strings"
	"testing"
	"time"
)

// controlOutsideNewline is a control character other than \n anywhere in s.
func controlOutsideNewline(s string) bool {
	for _, r := range s {
		if (r < 0x20 && r != '\n') || r == 0x7f {
			return true
		}
	}
	return false
}

// The EOS note held 3 NULs and 3 ESCs from the help's Ctrl-U redraw, so `file` called it data. The bytes below are
// the run's own (what the device said after the Ctrl-U was typed).
func TestL88NoteHoldsNoControlCharacters(t *testing.T) {
	n := newL88Note(platform{name: "arista_eos", version: "x"}, "tcp")
	n.id = "L96"
	n.fact("help `aaa authorization ?` could not be read: what it said was: \x1b[14C\x1b[K            \x00\x00\x00 end")
	n.cell("c1", "OBSERVED", "observed \x1b[?1h\x1b=text\x07 and\ttab\r", "evidence line one\n\x00two\x1b(B")
	out, err := n.render()
	if err != nil {
		t.Fatal(err)
	}
	if controlOutsideNewline(out) {
		t.Fatalf("the note holds a control character:\n%q", out)
	}
	for _, want := range []string{"what it said was:", " end", "observed", "text", "tab", "evidence line one", "two"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the note lost %q:\n%s", want, out)
		}
	}
	// A control character that got past the writers is refused at render.
	n.raw = "late \x1b[K byte"
	if _, err := n.render(); err == nil {
		t.Fatal("render accepted a control character")
	}
}

// A pipe in a cell's text splits the table row in two (lab-regress reads the verdict column by position). The writer
// escapes it; the L96 `d` cell names `show running-config | include ...`.
func TestL88NoteEscapesAPipeInACell(t *testing.T) {
	n := newL88Note(platform{name: "arista_eos", version: "x"}, "tcp")
	n.id = "L96"
	n.cell("d", "OBSERVED", "shows: `show running-config | include aaa` and already \\| escaped", "")
	out, err := n.render()
	if err != nil {
		t.Fatal(err)
	}
	var row string
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(ln, "| d |") {
			row = ln
		}
	}
	if !strings.Contains(row, "`show running-config \\| include aaa`") || !strings.Contains(row, "already \\| escaped") || strings.Contains(row, "\\\\|") {
		t.Fatalf("row %q: every pipe in the text must be escaped once", row)
	}
	if strings.Count(strings.ReplaceAll(row, "\\|", ""), "|") != 4 {
		t.Fatalf("row %q: want exactly the table's own four pipes outside the text", row)
	}
}

// A help question that was read is reported as read. The line is cleared with Ctrl-U, which redraws no prompt, so
// the clearing is not waited for.
func TestL96AskHelpReadsAndClears(t *testing.T) {
	out := &syncBuf{}
	c := &cliConn{name: "ssh", out: out}
	c.in = writerFunc(func(p []byte) {
		switch s := string(p); {
		case strings.HasSuffix(s, "?"):
			out.Write([]byte("\r\n  console  Console authentication list\r\n  default  The default authentication list\r\nleaf1(config)#aaa authentication enable "))
		case s == "\x15":
			out.Write([]byte("\x1b[14C\x1b[K"))
		}
	})
	text, readErr, clearErr := l96AskHelp(c, "aaa authentication enable ", 2*time.Second)
	if readErr != nil || clearErr != nil {
		t.Fatalf("read %v, clear %v: the words were recorded, so it was read", readErr, clearErr)
	}
	if !strings.Contains(text, "console  Console authentication list") {
		t.Fatalf("text %q", text)
	}
	// A device that says nothing to `?` is a read failure, with whatever it sent.
	c2 := &cliConn{name: "ssh", out: &syncBuf{}, in: writerFunc(func(p []byte) {})}
	if _, readErr, _ := l96AskHelp(c2, "aaa authorization ", 300*time.Millisecond); readErr == nil {
		t.Fatal("silence was read as an answer")
	}
}
