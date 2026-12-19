//go:build lab

package lab

import (
	"bufio"
	"io"
	"strings"
	"testing"
)

// openConsole is the fake router's console, which asks for a login first and takes break-glass by the same rules as SSH.
// The words are the fake's, not XRd's: it is here to find a mistake in the harness, not to say what XRd does.
func (r *fakeXR) openConsole() (*cliConn, error) {
	out := &syncBuf{}
	pr, pw := io.Pipe()
	c := &cliConn{name: "fake xr console", in: pw, out: out, close: func() { _ = pw.Close() }}
	go func() {
		br := bufio.NewReader(pr)
		state, user := "idle", ""
		var sess *fakeXRSess
		var buf []byte
		for {
			b, err := br.ReadByte()
			if err != nil {
				return
			}
			if b != '\n' && b != '\r' {
				buf = append(buf, b)
				continue
			}
			if b == '\r' && len(buf) == 0 && state != "idle" {
				continue
			}
			line := strings.TrimRight(string(buf), "\r")
			buf = nil
			r.mu.Lock()
			switch state {
			case "idle":
				out.Write([]byte("\r\nUsername: "))
				state = "user"
			case "user":
				user = line
				out.Write([]byte("\r\nPassword: "))
				state = "pass"
			case "pass":
				if ok, port := r.login(user, line); ok {
					sess = &fakeXRSess{r: r, user: user, portUser: port, mode: "exec", out: out}
					out.Write([]byte("\r\n" + sess.prompt()))
					state = "session"
				} else {
					out.Write([]byte("\r\n% Authentication failed\r\n\r\nUsername: "))
					state = "user"
				}
			case "session":
				if line == "exit" {
					out.Write([]byte("\r\n\r\nUsername: "))
					state = "user"
				} else {
					sess.handle(line)
				}
			}
			r.mu.Unlock()
		}
	}()
	return c, nil
}

// The console cell: break-glass gets a session before the commit, is refused on the console after it while port49 answers,
// and gets one again when port49d is stopped;
func TestL100ConsoleCellOnAFakeXR(t *testing.T) {
	v, r := fakeXREnv(t)
	v.l.simConsole = r.openConsole
	v.cellConsole()
	o := v.cell100("S")
	if o == nil || o.Missing != "" {
		t.Fatalf("the console cell did not run: %+v", o)
	}
	got := strings.Join(o.Facts, "; ")
	for _, want := range []string{
		"before the commit, break-glass on the console: session",
		"router in the inventory, break-glass on the console: refused",
		"port49d stopped, break-glass on the console: session",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the facts lack %q: %s", want, got)
		}
	}
	if st := v.stepNamed(o, "before the commit: on the console"); st == nil || !strings.Contains(st.Said, "10:00:00") {
		t.Errorf("a command typed on the console was not answered: %+v", st)
	}
}

// A console that never shows a login (a container with no way to type) leaves the cell not measured, with the reason.
func TestL100ConsoleCellSaysWhenTheConsoleCannotBeReached(t *testing.T) {
	v, _ := fakeXREnv(t)
	v.l.simConsole = func() (*cliConn, error) { return nil, io.ErrClosedPipe }
	v.cellConsole()
	o := v.cell100("S")
	if o == nil || !strings.Contains(o.Missing, "console_not_reached") || !strings.Contains(o.Missing, "console_unreachable") {
		t.Fatalf("the reason was not kept: %+v", o)
	}
	if len(o.Steps) == 0 || !strings.Contains(o.Steps[0].Said, "console_unreachable") {
		t.Errorf("what the console showed (nothing) is the evidence and was not kept: %+v", o.Steps)
	}
}
