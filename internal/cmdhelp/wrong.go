package cmdhelp

import (
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/renames"
)

// Parse parses args on fs, whose name is the command as it is typed. Asked for the help, it calls
// fs.Usage; a flag it refuses gets Wrong's two lines on fs.Output(), and never the whole help.
func Parse(fs *flag.FlagSet, args []string) error {
	w, help := fs.Output(), fs.Usage
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	err := fs.Parse(args)
	fs.SetOutput(w)
	fs.Usage = help
	switch err {
	case nil:
	case flag.ErrHelp:
		help()
	default:
		Wrong(fs, "%s", Reason(fs, err))
	}
	return err
}

// Wrong says what is wrong with a command line and where its flags are, a line each, and is exit 2.
func Wrong(fs *flag.FlagSet, format string, a ...any) int {
	fmt.Fprintf(fs.Output(), "%s: %s\nRun \"%s --help\" for the flags.\n", fs.Name(), fmt.Sprintf(format, a...), fs.Name())
	return 2
}

var (
	noFlag   = regexp.MustCompile(`^flag provided but not defined: -(.*)$`)
	noValue  = regexp.MustCompile(`^flag needs an argument: -(.*)$`)
	badValue = regexp.MustCompile(`(?s)^invalid (?:boolean )?value "(?:[^"\\]|\\.)*" for (?:flag )?-([^:]+): `)
	badFlag  = regexp.MustCompile(`^bad flag syntax: `)
)

// name is what a flag or a command is called: lower-case words with dashes, and short.
var name = regexp.MustCompile(`^[a-z][a-z-]{0,24}$`)

// IsName is whether a word that is no flag or command could be one mistyped, and can be said back. Any
// other could be a password or a token in the wrong place, and what a command prints ends up in logs.
func IsName(word string) bool { return name.MatchString(word) }

// Reason is why fs.Parse refused a flag, in plain words: err is the flag package's. It never holds what
// was typed, other than a name (IsName).
func Reason(fs *flag.FlagSet, err error) string {
	s := err.Error()
	if m := noFlag.FindStringSubmatch(s); m != nil {
		if !IsName(m[1]) {
			return "there is no such flag"
		}
		if e, ok := renames.Lookup(fs.Name(), "--"+m[1]); ok {
			return e.Message()
		}
		return "there is no flag " + Dashed(m[1])
	}
	if m := noValue.FindStringSubmatch(s); m != nil {
		return Dashed(m[1]) + " needs a value after it"
	}
	if badFlag.MatchString(s) {
		return "a flag starts with one or two dashes and then its name"
	}
	m := badValue.FindStringSubmatch(s)
	if m == nil || fs.Lookup(m[1]) == nil {
		return "a flag has a value it can't take"
	}
	why := ""
	if g, ok := fs.Lookup(m[1]).Value.(flag.Getter); ok {
		switch g.Get().(type) {
		case time.Duration:
			why = ": write a length of time, such as 90s, 2m or 24h"
		case int, int64, uint, uint64:
			why = ": write a whole number"
		case bool:
			why = ": write the flag alone, with no value"
		}
	}
	return Dashed(m[1]) + " can't take that value" + why
}

// Extra is what is wrong with the words after the first n, which is all the command takes. A flag
// there is one typed too late: the flag package stops at the first word. The words are not said back.
func Extra(fs *flag.FlagSet, n int) string {
	if n == 0 {
		return "it takes flags and no other words"
	}
	if word := fs.Arg(n); strings.HasPrefix(word, "-") {
		late, _, _ := strings.Cut(strings.TrimLeft(word, "-"), "=")
		if fs.Lookup(late) != nil {
			return fmt.Sprintf("flags come first: put %s before the other words", Dashed(late))
		}
	}
	return fmt.Sprintf("too many words after the flags: it takes %d, and you gave %d", n, fs.NArg())
}

// Missing is which of the named flags fs was not given, as what is wrong, or "" when it has them all.
func Missing(fs *flag.FlagSet, names ...string) string {
	var out []string
	for _, n := range names {
		if fs.Lookup(n).Value.String() == "" {
			out = append(out, Dashed(n))
		}
	}
	switch len(out) {
	case 0:
		return ""
	case 1:
		return "it needs " + out[0]
	}
	return "it needs " + strings.Join(out[:len(out)-1], ", ") + " and " + out[len(out)-1]
}
