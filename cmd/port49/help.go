package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/renames"
	"github.com/blanketfish/port49/internal/version"
)

// versionCmd is `port49 version`, and port49 --version.
func versionCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 version", flag.ContinueOnError)
	setHelp(fs, stderr)
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return noWords(fs)
	}
	fmt.Fprintln(stdout, version.Line("port49"))
	return 0
}

// needsFiles refuses a command line without --policy, --inventory or either.
func needsFiles(fs *flag.FlagSet) int {
	return cmdhelp.Wrong(fs, "%s", cmdhelp.Missing(fs, "policy", "inventory"))
}

// needsLog refuses a command line without the two files or a decision log, or with a --since below 0, and
// is 0 for any other.
func needsLog(fs *flag.FlagSet, files *policyFiles, since time.Duration) int {
	switch {
	case files.missing():
		return needsFiles(fs)
	case since < 0:
		return cmdhelp.Wrong(fs, "--since can't be less than 0")
	case fs.NArg() == 0:
		return cmdhelp.Wrong(fs, "name the decision log to read, or - for standard input")
	}
	return 0
}

// noWords refuses the words after the flags of a command that takes none.
func noWords(fs *flag.FlagSet) int { return cmdhelp.Wrong(fs, "%s", cmdhelp.Extra(fs, 0)) }

// setHelp makes fs print on stderr: the command's help for --help, and what is wrong with a command line
// (cmdhelp.Parse, cmdhelp.Wrong).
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
	if len(args) >= 2 {
		// A command that was renamed says its new name, in the form every old name uses.
		if msg, ok := renames.CommandHint("port49 "+args[0], args[1]); ok {
			fmt.Fprintf(stderr, "port49 %s: %s\nRun \"port49 %s\" to see its commands.\n", args[0], msg, args[0])
			return 2
		}
	}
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
	// typed names the first n words when the last could be a command's, and no other word is said back:
	// it could be a password.
	typed := func(n int) string {
		if !cmdhelp.IsName(args[n-1]) {
			return "such command"
		}
		return fmt.Sprintf("command %q", "port49 "+strings.Join(args[:n], " "))
	}
	list := all
	switch {
	case group != nil && asksHelp(1):
		fmt.Fprintf(stderr, "port49 %s needs one more word:\n\n", args[0])
		list = group
	case group != nil:
		fmt.Fprintf(stderr, "port49: there is no %s. These start with port49 %s:\n\n", typed(2), args[0])
		list = group
	case asksHelp(0):
		fmt.Fprint(stderr, "port49 signs you in, connects you to devices, and checks policies and inventories.\n\n")
	default:
		fmt.Fprintf(stderr, "port49: there is no %s. These are the commands:\n\n", typed(1))
	}
	cmdhelp.List(stderr, list)
	fmt.Fprint(stderr, "\nFor a command's flags and an example, run: port49 COMMAND --help\n")
	return 2
}
