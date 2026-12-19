//go:build lab

package lab

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// junosConsoleFake is a Junos serial console at root's login, shell or CLI prompt.
type junosConsoleFake struct {
	prompt string // what it shows now
	shell  string // root's shell prompt
	out    *syncBuf
	typed  []string
	buf    string
}

func (f *junosConsoleFake) Write(p []byte) (int, error) {
	f.buf += string(p)
	for {
		line, rest, ok := strings.Cut(f.buf, "\n")
		if !ok {
			return len(p), nil
		}
		f.buf = rest
		f.typed = append(f.typed, line)
		said := line + "\r\n"
		switch {
		case f.prompt == "login: " && line == "root":
			said += "\r\n--- JUNOS 21.4R3.15 Kernel 64-bit XEN\r\n"
			f.prompt = f.shell
		case f.prompt == f.shell && line == "cli":
			f.prompt = "root@srx1> "
		case f.prompt == f.shell && line != "":
			said += line + ": Command not found.\r\n"
		}
		f.out.Write([]byte(said + f.prompt))
	}
}

func TestJunosRootShellIsNoConfigurationPrompt(t *testing.T) {
	for _, p := range []string{"root@srx1# ", "breakglass@srx1# ", "[edit]\r\nroot# "} {
		if strings.Contains(p, junosRootShell) {
			t.Errorf("%q passes for root's shell", p)
		}
	}
}

// junosCLI knew only a shell prompt that ends in "% ". On a vSRX with 21.4R3.15 root's ends in "# ", so the
// login there waited 90 seconds and gave up (2026-12-19).
func TestJunosConsoleLoginPassesRootsShell(t *testing.T) {
	for name, c := range map[string]struct {
		start, shell string
		typed        []string
	}{
		"21.4, at the login":  {"login: ", "root@srx1:~ # ", []string{"", "root", "cli", "set cli screen-length 0"}},
		"21.4, in the shell":  {"root@srx1:~ # ", "root@srx1:~ # ", []string{"", "cli", "set cli screen-length 0"}},
		"older, at the login": {"login: ", "root@srx1% ", []string{"", "root", "cli", "set cli screen-length 0"}},
		"any, already in CLI": {"root@srx1> ", "root@srx1:~ # ", []string{"", "set cli screen-length 0"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &junosConsoleFake{prompt: c.start, shell: c.shell, out: &syncBuf{}}
			l := &lab{}
			l.simSSH = func(string, string) (*cliConn, error) { return nil, errors.New("refused") }
			l.simConsole = func() (*cliConn, error) { return &cliConn{name: "the fake console", in: f, out: f.out}, nil }
			got, err := l.junosCLI("nobody", "x")
			if err != nil {
				t.Fatal(err)
			}
			if f.prompt != "root@srx1> " || !slices.Equal(f.typed, c.typed) {
				t.Errorf("at %q after typing %q, want %q", f.prompt, f.typed, c.typed)
			}
			if !strings.Contains(got.name, "console") {
				t.Errorf("the session is %q", got.name)
			}
			// Nothing logs out: closing drops the line, and the next one opens in the CLI it left.
			got.Close()
			f.typed = nil
			if _, err := l.junosCLI("nobody", "x"); err != nil || !slices.Equal(f.typed, []string{"", "set cli screen-length 0"}) {
				t.Errorf("opened again: %v after typing %q", err, f.typed)
			}
		})
	}
}
