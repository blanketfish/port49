package cmdhelp

import (
	"flag"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/printsafe"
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
	badValue = regexp.MustCompile(`^invalid (?:boolean )?value ("(?:[^"\\]|\\.)*") for (?:flag )?-([^:]+): ((?s).*)$`)
	badFlag  = regexp.MustCompile(`^bad flag syntax: (.*)$`)
)

// Reason is why fs.Parse refused a flag, in plain words: err is the flag package's.
func Reason(fs *flag.FlagSet, err error) string {
	s := err.Error()
	if m := noFlag.FindStringSubmatch(s); m != nil {
		return "there is no flag " + shown(Dashed(m[1]))
	}
	if m := noValue.FindStringSubmatch(s); m != nil {
		return Dashed(m[1]) + " needs a value after it"
	}
	if m := badFlag.FindStringSubmatch(s); m != nil {
		return quoted(m[1]) + " is not a flag"
	}
	m := badValue.FindStringSubmatch(s)
	if m == nil {
		return shown(s)
	}
	value, uerr := strconv.Unquote(m[1])
	f := fs.Lookup(m[2])
	if uerr != nil || f == nil {
		return shown(s)
	}
	why := m[3]
	if g, ok := f.Value.(flag.Getter); ok {
		switch g.Get().(type) {
		case time.Duration:
			why = "write a length of time, such as 90s, 2m or 24h"
		case int, int64, uint, uint64:
			why = "write a whole number"
		case bool:
			why = "write the flag alone, with no value"
		}
	}
	return fmt.Sprintf("%s can't be %s: %s", Dashed(m[2]), quoted(value), shown(why))
}

// Extra is what is wrong with the words after the first n, which is all the command takes. A flag
// there is one typed too late: the flag package stops at the first word.
func Extra(fs *flag.FlagSet, n int) string {
	word := fs.Arg(n)
	if n > 0 && len(word) > 1 && word[0] == '-' {
		return fmt.Sprintf("flags come first: put %s before %s", shown(word), quoted(fs.Arg(0)))
	}
	return "unexpected word " + quoted(word)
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

func shown(s string) string { return printsafe.Line(s, 200) }

func quoted(s string) string { return `"` + printsafe.Line(s, 80) + `"` }
