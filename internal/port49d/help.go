package port49d

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/renames"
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

// setHelp makes fs, named as its command is typed, print on w: the command's help for --help, and what is
// wrong with a command line (cmdhelp.Parse, cmdhelp.Wrong).
func setHelp(fs *flag.FlagSet, w io.Writer) {
	fs.SetOutput(w)
	fs.Usage = func() { helpFor(fs.Name()).Print(w, fs) }
}

// parseAll parses args on fs for a command that takes flags alone. It is false, with what is wrong said,
// for a command line that is not to run: exit 2.
func parseAll(fs *flag.FlagSet, args []string) bool {
	if cmdhelp.Parse(fs, args) != nil {
		return false
	}
	if fs.NArg() != 0 {
		cmdhelp.Wrong(fs, "%s", cmdhelp.Extra(fs, 0))
		return false
	}
	return true
}

// unexpectedWord refuses a word where bin takes none, and is exit 2. A command after a flag is the
// likely slip: the flags before it would otherwise start the server.
func unexpectedWord(bin, word string, commands []string, w io.Writer) int {
	switch hint, renamed := renames.CommandHint(bin, word); {
	case renamed:
		fmt.Fprintf(w, "%s: %s. Run %s --help to see the commands\n", bin, hint, bin)
	case slices.Contains(commands, word):
		fmt.Fprintf(w, "%s: the command comes before the flags. Run %s %s --help to see how to type it\n", bin, bin, word)
	case cmdhelp.IsName(word):
		fmt.Fprintf(w, "%s: there is no command %q. Run %s --help to see the commands\n", bin, word, bin)
	default:
		// It could be a password, so it is not said back.
		fmt.Fprintf(w, "%s: there is no such command. Run %s --help to see the commands\n", bin, bin)
	}
	return 2
}
