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

// playConsole is a console that starts with start on its screen and answers each line with react (state, line, out).
func playConsole(start, nl string, react func(state *string, ln string, out *syncBuf)) (*l96Console, func() []string) {
	out := &syncBuf{}
	out.Write([]byte(start))
	var mu sync.Mutex
	var sent []string
	state := "start"
	c := &cliConn{name: "console", out: out, in: writerFunc(func(p []byte) {
		mu.Lock()
		defer mu.Unlock()
		ln := strings.TrimRight(string(p), "\r\n")
		sent = append(sent, ln)
		react(&state, ln, out)
	})}
	c.prompt = "leaf1#"
	return &l96Console{cliConn: c, nl: nl}, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), sent...) }
}

// EOS after a console timeout: nothing readable stands on the screen, and Enter makes the getty take an empty user name, so a
// password prompt follows. No password may go out for it: the step gets out of it with an empty line, which brings `login:`
// back, then types the name, and only then the password.
func TestL98ConsoleStepAnEmptyNameTakenIsLeftWithoutAPassword(t *testing.T) {
	con, sent := playConsole("Login timed out\r\n", "\n", func(st *string, ln string, out *syncBuf) {
		switch *st {
		case "start": // the first line is the step's Enter: an empty name
			out.Write([]byte("\r\nPassword: "))
			*st = "emptyname"
		case "emptyname": // leaving it with an empty password
			out.Write([]byte("\r\nLogin incorrect\r\nleaf1 login: "))
			*st = "login"
		case "login":
			out.Write([]byte(ln + "\r\nPassword: "))
			*st = "pw"
		case "pw":
			out.Write([]byte("\r\nLogin incorrect\r\nleaf1 login: "))
			*st = "login"
		}
	})
	v := eosConsoleEnv(t, con)
	s := v.consoleStep("console, port49d stopped, break-glass", breakglassUser, "not-a-real-password-for-the-fake")
	got := sent()
	if len(got) != 4 || got[0] != "" || got[1] != "" || got[2] != breakglassUser || got[3] != "not-a-real-password-for-the-fake" {
		t.Fatalf("the lines typed were %q: want Enter, an empty line to leave the password prompt, the name, then the password", got)
	}
	if s.Result != "refused" {
		t.Errorf("%q", s.Result)
	}
}

// EOS with nothing readable on the screen: one Enter makes the console print a fresh `login:`, and the name goes there.
func TestL98ConsoleStepAtASilentEOSConsolePressesEnterOnceThenTypesTheName(t *testing.T) {
	con, sent := playConsole("", "\n", func(st *string, ln string, out *syncBuf) {
		switch *st {
		case "start":
			out.Write([]byte("\r\nleaf1 login: "))
			*st = "login"
		case "login":
			out.Write([]byte(ln + "\r\nPassword: "))
			*st = "pw"
		case "pw":
			out.Write([]byte("\r\nLogin incorrect\r\nleaf1 login: "))
			*st = "login"
		}
	})
	v := eosConsoleEnv(t, con)
	s := v.consoleStep("console, port49d up, break-glass", breakglassUser, "not-a-real-password-for-the-fake")
	got := sent()
	if len(got) != 3 || got[0] != "" || got[1] != breakglassUser || s.Result != "refused" {
		t.Errorf("lines %q, result %q", got, s.Result)
	}
}

// IOS XE at "Press RETURN to get started": the step wakes it and types the user name and the password, as it always did.
func TestL98ConsoleStepIOSXEAtPressReturnIsWokenAndLogsIn(t *testing.T) {
	con, sent := playConsole("xe1 con0 is now available\r\n\r\nPress RETURN to get started.\r\n", "\r", func(st *string, ln string, out *syncBuf) {
		switch *st {
		case "start":
			out.Write([]byte("\r\nUser Access Verification\r\n\r\nUsername: "))
			*st = "user"
		case "user":
			out.Write([]byte(ln + "\r\nPassword: "))
			*st = "pw"
		case "pw":
			out.Write([]byte("\r\n% Authentication failed\r\n\r\nUsername: "))
			*st = "user"
		}
	})
	v := eosConsoleEnv(t, con)
	v.xe, v.sel, v.node, v.x.node, v.x.sel = true, "iosxe", "xe1", "xe1", "iosxe"
	s := v.consoleStep("console, break-glass", breakglassUser, "not-a-real-password-for-the-fake")
	got := sent()
	if len(got) != 3 || got[0] != "" || got[1] != breakglassUser || s.Result != "refused" {
		t.Errorf("lines %q, result %q", got, s.Result)
	}
}

// A console that lets the login in after a name and a password says what it asked, and one that is open (a prompt, nothing
// asked) says so, with no name and no password typed: the row of cell G must not say a wrong password was typed then.
func TestL98ConsoleStepSaysWhatTheConsoleAsked(t *testing.T) {
	privilege := func(out *syncBuf) { out.Write([]byte("\r\nCurrent privilege level is 1\r\nleaf1>")) }
	con, sent := playConsole("\r\nleaf1 login: ", "\n", func(st *string, ln string, out *syncBuf) {
		switch *st {
		case "start":
			out.Write([]byte(ln + "\r\nPassword: "))
			*st = "pw"
		case "pw":
			out.Write([]byte("\r\nleaf1>"))
			*st = "in"
		default:
			privilege(out)
		}
	})
	v := eosConsoleEnv(t, con)
	s := v.consoleStep("after `aaa new-model` alone, break-glass with a wrong password on the console", breakglassUser, "not-a-real-password-for-the-fake")
	if s.Result != "in" || s.Level != 1 || !strings.Contains(l98StepWords(s), "it asked for a user name and a password, and both were typed") {
		t.Errorf("%+v %q (typed %q)", s, l98StepWords(s), sent())
	}
	// An open console: a prompt, no question.
	con2, sent2 := playConsole("", "\n", func(st *string, ln string, out *syncBuf) {
		if ln == "" && *st == "start" {
			out.Write([]byte("\r\nleaf1>"))
			*st = "open"
			return
		}
		privilege(out)
	})
	v2 := eosConsoleEnv(t, con2)
	s2 := v2.consoleStep("after `aaa new-model` alone, break-glass with a wrong password on the console", breakglassUser, "not-a-real-password-for-the-fake")
	for _, ln := range sent2() {
		if ln == breakglassUser || ln == "not-a-real-password-for-the-fake" {
			t.Errorf("a name or a password was typed at an open console: %q", sent2())
		}
	}
	if s2.Result != "in" || !strings.Contains(l98StepWords(s2), "the console asked for nothing, so no user name and no password was typed") {
		t.Errorf("%+v %q", s2, l98StepWords(s2))
	}
}

// The note says "before the user name was typed", because the step may have pressed Enter to see a prompt.
func TestL98ConsoleStepNoteSaysBeforeTheUserNameWasTyped(t *testing.T) {
	con, _ := newFakeEOSConsole("login")
	v := eosConsoleEnv(t, con)
	v.consoleStep("console, x", breakglassUser, "not-a-real-password-for-the-fake")
	all := strings.Join(v.n.facts, "\n")
	if !strings.Contains(all, "before the user name was typed the console showed") || strings.Contains(all, "before anything was typed") {
		t.Errorf("%s", all)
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
	if !strings.Contains(strings.Join(v.n.facts, "\n"), "before the user name was typed the console showed") {
		t.Error("the prompt the step stood at is not in the note")
	}
}
