package termstyle

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestColorOnlyAtATerminalWithNoNOCOLORAndNoDumbTerm(t *testing.T) {
	for name, c := range map[string]struct {
		terminal bool
		env      map[string]string
		color    bool
	}{
		"a terminal":                {true, map[string]string{"TERM": "xterm-256color"}, true},
		"no TERM at all":            {true, nil, true},
		"a pipe":                    {false, map[string]string{"TERM": "xterm"}, false},
		"NO_COLOR set":              {true, map[string]string{"TERM": "xterm", "NO_COLOR": "1"}, false},
		"NO_COLOR set, to anything": {true, map[string]string{"NO_COLOR": "no"}, false},
		"NO_COLOR empty is not set": {true, map[string]string{"NO_COLOR": ""}, true},
		"a dumb terminal":           {true, map[string]string{"TERM": "dumb"}, false},
	} {
		s := withTerminal(c.terminal, env(c.env))
		if s.Color != c.color || s.Terminal != c.terminal {
			t.Errorf("%s: color %v terminal %v, want %v %v", name, s.Color, s.Terminal, c.color, c.terminal)
		}
	}
}

func TestOnlyAFileThatIsATerminalIsOne(t *testing.T) {
	if s := New(&bytes.Buffer{}, env(nil)); s.Terminal || s.Color {
		t.Fatalf("a buffer is a terminal: %+v", s)
	}
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if s := New(f, env(nil)); s.Terminal || s.Color {
		t.Fatalf("a file is a terminal: %+v", s)
	}
}

func TestUTF8IsReadFromTheLocale(t *testing.T) {
	for name, c := range map[string]struct {
		env  map[string]string
		utf8 bool
	}{
		"LANG":                  {map[string]string{"LANG": "en_US.UTF-8"}, true},
		"lower case, no hyphen": {map[string]string{"LANG": "en_US.utf8"}, true},
		"LC_ALL wins":           {map[string]string{"LC_ALL": "C", "LANG": "en_US.UTF-8"}, false},
		"LC_CTYPE over LANG":    {map[string]string{"LC_CTYPE": "en_US.UTF-8", "LANG": "C"}, true},
		"the C locale":          {map[string]string{"LANG": "C"}, false},
		"POSIX":                 {map[string]string{"LANG": "POSIX"}, false},
		"nothing set":           {nil, false},
		"Latin-1":               {map[string]string{"LANG": "de_DE.ISO-8859-1"}, false},
	} {
		if got := withTerminal(true, env(c.env)).UTF8; got != c.utf8 {
			t.Errorf("%s: %v, want %v", name, got, c.utf8)
		}
	}
}

func TestStylesAndMarks(t *testing.T) {
	on := Style{Terminal: true, Color: true, UTF8: true}
	for got, want := range map[string]string{
		on.Bold("x"):       "\x1b[1mx\x1b[0m",
		on.Dim("x"):        "\x1b[2mx\x1b[0m",
		on.Green("x"):      "\x1b[32mx\x1b[0m",
		on.Red("x"):        "\x1b[31mx\x1b[0m",
		on.Yellow("x"):     "\x1b[33mx\x1b[0m",
		on.Good():          "\x1b[32m✓\x1b[0m",
		on.Bad():           "\x1b[1m\x1b[31m✗\x1b[0m\x1b[0m",
		on.BoldYellow("x"): "\x1b[1m\x1b[33mx\x1b[0m\x1b[0m",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	// No color: the words are the same with no escape, and the marks still say good and bad.
	off := Style{Terminal: true, UTF8: true}
	if off.Bold("x") != "x" || off.Dim("x") != "x" || off.Good() != "✓" || off.Bad() != "✗" {
		t.Errorf("%q %q %q %q", off.Bold("x"), off.Dim("x"), off.Good(), off.Bad())
	}
	// A locale that is not UTF-8: the marks are words.
	ascii := Style{Terminal: true}
	if ascii.Good() != "ok" || ascii.Bad() != "FAIL" {
		t.Errorf("%q %q", ascii.Good(), ascii.Bad())
	}
	if strings.Contains(ascii.Good()+ascii.Bad(), "\x1b") {
		t.Error("an escape with no color")
	}
}
