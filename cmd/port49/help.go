package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/printsafe"
)

// setHelp makes fs print its errors and the command's help on stderr. The flag package prints the help
// for --help and after a flag it refuses; a command calls fs.Usage for arguments of its own it refuses.
func setHelp(fs *flag.FlagSet, stderr io.Writer) {
	fs.SetOutput(stderr)
	fs.Usage = func() { helpFor(strings.TrimPrefix(fs.Name(), "port49 ")).Print(stderr, fs) }
}

func helpFor(name string) cmdhelp.Command {
	_, usages := cmdhelp.ByCommand(cmdhelp.Forms("port49", usage))
	return cmdhelp.Command{Name: "port49 " + name, Purpose: commandPurposes[name], Usage: usages[name],
		Notes: commandNotes[name], Example: commandExamples[name], Exit: commandExits[name]}
}

// noCommand answers a command line whose first words are not a command's, and is exit 2: it lists the
// commands of the group the line starts with (`port49 policy`), or else every command.
func noCommand(args []string, stderr io.Writer) int {
	var group, all []cmdhelp.Command
	names, _ := cmdhelp.ByCommand(cmdhelp.Forms("port49", usage))
	for _, n := range names {
		c := helpFor(n)
		all = append(all, c)
		if len(args) > 0 && strings.HasPrefix(n, args[0]+" ") {
			group = append(group, c)
		}
	}
	asksHelp := func(i int) bool {
		return i >= len(args) || slices.Contains([]string{"-h", "-help", "--help", "help"}, args[i])
	}
	typed := func(n int) string { return printsafe.Line("port49 "+strings.Join(args[:n], " "), 200) }
	list := all
	switch {
	case group != nil && asksHelp(1):
		fmt.Fprintf(stderr, "%s needs one more word:\n\n", typed(1))
		list = group
	case group != nil:
		fmt.Fprintf(stderr, "port49: there is no command %q. These start with %s:\n\n", typed(2), typed(1))
		list = group
	case asksHelp(0):
		fmt.Fprint(stderr, "port49 signs you in, connects you to devices, and checks policies and inventories.\n\n")
	default:
		fmt.Fprintf(stderr, "port49: there is no command %q. These are the commands:\n\n", typed(1))
	}
	cmdhelp.List(stderr, list)
	fmt.Fprint(stderr, "\nFor a command's flags and an example, run: port49 COMMAND --help\n")
	return 2
}
