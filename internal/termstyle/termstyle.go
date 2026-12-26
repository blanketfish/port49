// Package termstyle is the little styling port49's commands share: bold, dim, green, red and yellow,
// and a mark for good and for bad. Color is used only when the stream is a terminal, NO_COLOR is unset
// or empty, and TERM is not "dumb". It is never used in JSON, a pipe or a file, and meaning is never
// carried by color alone: the marks are text (a check mark and a cross where the locale is UTF-8, "ok"
// and "FAIL" where it is not).
package termstyle

import (
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// Style is how one stream is written.
type Style struct {
	// Terminal is whether the stream is a person's terminal: the commands that say things for a person
	// say them in a person's words only there, and keep a stable line format for a script elsewhere.
	Terminal bool
	// Color is whether escape sequences may be written.
	Color bool
	// UTF8 is whether the locale takes the check mark and the cross.
	UTF8 bool
}

// New is the style of w, read with env (os.Getenv in the programs).
func New(w io.Writer, env func(string) string) Style {
	f, ok := w.(*os.File)
	return withTerminal(ok && term.IsTerminal(int(f.Fd())), env)
}

func withTerminal(terminal bool, env func(string) string) Style {
	s := Style{Terminal: terminal, UTF8: utf8Locale(env)}
	s.Color = terminal && env("NO_COLOR") == "" && env("TERM") != "dumb"
	return s
}

// utf8Locale is whether the first of LC_ALL, LC_CTYPE and LANG that is set names UTF-8.
func utf8Locale(env func(string) string) bool {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := env(k); v != "" {
			v = strings.ToLower(v)
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	return false
}

func (s Style) wrap(code, text string) string {
	if !s.Color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s Style) Bold(t string) string   { return s.wrap("1", t) }
func (s Style) Dim(t string) string    { return s.wrap("2", t) }
func (s Style) Green(t string) string  { return s.wrap("32", t) }
func (s Style) Red(t string) string    { return s.wrap("31", t) }
func (s Style) Yellow(t string) string { return s.wrap("33", t) }

// BoldYellow is what the touch line is.
func (s Style) BoldYellow(t string) string { return s.Bold(s.Yellow(t)) }

// Good is the mark of a check that passed.
func (s Style) Good() string {
	if s.UTF8 {
		return s.Green("✓")
	}
	return s.Green("ok")
}

// Bad is the mark of a check that failed.
func (s Style) Bad() string {
	if s.UTF8 {
		return s.Bold(s.Red("✗"))
	}
	return s.Bold(s.Red("FAIL"))
}
