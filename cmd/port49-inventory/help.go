package main

import "github.com/blanketfish/port49/internal/cmdhelp"

// helpFor is the words of the command name's --help, from the tables in commands.go.
func helpFor(name string) cmdhelp.Command {
	return cmdhelp.Command{Name: name, Purpose: commandPurposes[name], Usage: commandUsage[name], Notes: commandNotes[name],
		Example: commandExamples[name], Exit: commandExits[name]}
}
