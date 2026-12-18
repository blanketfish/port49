package main

import (
	"testing"

	"github.com/blanketfish/port49/internal/cmdhelp/argtest"
)

// A password or a token typed where a command doesn't expect one stays out of the log.
func TestNoCommandPrintsAnArgumentItDidNotUnderstand(t *testing.T) {
	commands := [][]string{nil}
	for n := range subcommands {
		commands = append(commands, []string{n})
	}
	secret := argtest.Secret(t)[0]
	for _, name := range commands {
		help, _ := runMain(append(name, "--help")...)
		for _, c := range argtest.Cases(t, help, secret, 0) {
			out, _ := runMain(append(append([]string{}, name...), c.Args...)...)
			if at := argtest.Holds(out, secret); at != "" {
				t.Errorf("port49-inventory %s: %s is printed: %s", name, c.Where, at)
			}
		}
	}
}
