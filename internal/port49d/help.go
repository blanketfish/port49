package port49d

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/printsafe"
)

// helpFor is the words of the command name's --help, from the tables in commands.go. A program's own
// help, and port49d key's, list the commands that start with it.
func helpFor(name string) cmdhelp.Command {
	c := cmdhelp.Command{Name: name, Purpose: commandPurposes[name], Usage: commandUsage[name], Notes: commandNotes[name],
		Example: commandExamples[name], Exit: commandExits[name]}
	for n := range commandPurposes {
		if rest, ok := strings.CutPrefix(n, name+" "); ok && !strings.Contains(rest, " ") {
			c.Commands = append(c.Commands, cmdhelp.Command{Name: n, Purpose: commandPurposes[n]})
		}
	}
	sort.Slice(c.Commands, func(i, j int) bool { return c.Commands[i].Name < c.Commands[j].Name })
	return c
}

// setHelp makes fs print its errors, and the help of the command name, on w.
func setHelp(fs *flag.FlagSet, name string, w io.Writer) {
	fs.SetOutput(w)
	fs.Usage = func() { helpFor(name).Print(w, fs) }
}

// unexpectedWord refuses a word where bin takes none, and is exit 2. A command after a flag is the
// likely slip: the flags before it would otherwise start the server.
func unexpectedWord(bin, word string, commands []string, w io.Writer) int {
	if slices.Contains(commands, word) {
		fmt.Fprintf(w, "%s: the command comes before the flags. Run %s %s --help to see how to type it\n", bin, bin, word)
	} else {
		fmt.Fprintf(w, "%s: there is no command %q. Run %s --help to see the commands\n", bin, printsafe.Line(word, 80), bin)
	}
	return 2
}

// parse parses args on fs for a command that answers a wrong flag with its one usage line alone: it
// prints nothing but the help, when that is what was asked for.
func parse(fs *flag.FlagSet, name string, args []string, w io.Writer) (helped bool, err error) {
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	if err = fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		helpFor(name).Print(w, fs)
		return true, err
	}
	return false, err
}
