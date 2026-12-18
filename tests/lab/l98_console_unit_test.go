//go:build lab

package lab

import (
	"strings"
	"sync"
	"testing"
)

// fakeEOSConsole plays an EOS serial console: it stands at a prompt, answers each line it is sent, and records every line.
// A name typed at `login:` is echoed, then it asks for a password; any password is wrong ("Login incorrect"), and it prints
// `login:` again. A line sent at `login:` that is empty is an empty user name: it asks for a password, as EOS does.
type fakeEOSConsole struct {
	mu    sync.Mutex
	state string // "login" or "password"
	user  string
	lines []string
	out   *syncBuf
}

func newFakeEOSConsole(start string) (*l96Console, *fakeEOSConsole) {
	f := &fakeEOSConsole{out: &syncBuf{}}
	switch start {
	case "login":
		f.state = "login"
		f.out.Write([]byte("Login incorrect\r\nleaf1 login: "))
	case "password":
		f.state = "password"
		f.out.Write([]byte("Password: "))
	}
	c := &cliConn{name: "console", out: f.out, in: writerFunc(f.write)}
	c.prompt = "leaf1#"
	return &l96Console{cliConn: c, nl: "\n"}, f
}

func (f *fakeEOSConsole) write(p []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ln := range strings.Split(strings.TrimRight(string(p), "\r\n"), "\n") {
		f.lines = append(f.lines, ln)
		switch f.state {
		case "login":
			f.user = ln
			f.out.Write([]byte(ln + "\r\nPassword: "))
			f.state = "password"
		case "password":
			f.out.Write([]byte("\r\nLogin incorrect\r\nleaf1 login: "))
			f.state = "login"
		}
	}
}

func (f *fakeEOSConsole) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lines...)
}

// eosConsoleEnv is the least of an l98Env that consoleStep reads, on a switch.
func eosConsoleEnv(t *testing.T, con *l96Console) *l98Env {
	t.Helper()
	e := &l88Env{n: newL88Note(platform{name: "arista_eos"}, "tcp")}
	x := &l96Env{l88Env: e, node: "leaf1", sel: "eos"}
	v := &l98Env{l88Env: e, sel: "eos", node: "leaf1", xe: false, x: x}
	v.held, v.resetOK = con, true
	return v
}

// The IOS XE console needed "\r" (L96 cell k): the session the resume types on is the console's own, with its line ending.
func TestConsoleTyperEndsLinesAsTheConsoleNeeds(t *testing.T) {
	var got strings.Builder
	c := &cliConn{name: "console", out: &syncBuf{}, in: writerFunc(func(p []byte) { got.Write(p) })}
	typer := consoleTyper(&l96Console{cliConn: c, nl: "\r"})
	if err := typer.send("show privilege"); err != nil {
		t.Fatal(err)
	}
	if err := typer.send("configure terminal"); err != nil {
		t.Fatal(err)
	}
	if got.String() != "show privilege\rconfigure terminal\r" {
		t.Errorf("the console was sent %q", got.String())
	}
	// It shares the console's transcript, so what the console says is what the session reads.
	c.out.Write([]byte("leaf1#"))
	if typer.transcript() != "leaf1#" {
		t.Errorf("%q", typer.transcript())
	}
	// A console that takes "\n" gets it.
	got.Reset()
	if err := consoleTyper(&l96Console{cliConn: c, nl: "\n"}).send("x"); err != nil || got.String() != "x\n" {
		t.Errorf("%q %v", got.String(), err)
	}
}

// The case that went wrong on EOS: the console already stands at `login:` after a refused login, so there is no new text.
// The step must type the user name there, never press Enter first (an empty user name), and type the password only after
// the name it just sent. A refusal then counts, with the name shown at the prompt.
func TestL98ConsoleStepAtAStandingLoginPromptTypesTheNameFirst(t *testing.T) {
	con, f := newFakeEOSConsole("login")
	v := eosConsoleEnv(t, con)
	s := v.consoleStep("console, port49d stopped, break-glass", breakglassUser, "not-a-real-password-for-the-fake")
	got := f.sent()
	if len(got) != 2 || got[0] != breakglassUser {
		t.Fatalf("the lines typed were %q: the first must be the user name, with no empty line before it", got)
	}
	if s.Result != "refused" {
		t.Errorf("a login that typed the name and was refused came out as %q", s.Result)
	}
}

// A console that stands at `Password:` that this step did not ask for gets no password, and the step is unknown.
func TestL98ConsoleStepNeverTypesAPasswordItDidNotAskFor(t *testing.T) {
	con, f := newFakeEOSConsole("password")
	v := eosConsoleEnv(t, con)
	s := v.consoleStep("console, port49d stopped, break-glass", breakglassUser, "not-a-real-password-for-the-fake")
	for _, ln := range f.sent() {
		if ln == "not-a-real-password-for-the-fake" {
			t.Fatal("a password was typed at a prompt this step had not asked for")
		}
	}
	if s.Result != "unknown" {
		t.Errorf("%q", s.Result)
	}
	if !strings.Contains(strings.Join(v.n.facts, "\n"), "before anything was typed the console showed") {
		t.Error("the prompt the step stood at is not in the note")
	}
}
