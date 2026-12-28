package port49d

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/cmdhelp/argtest"
)

// A password or a token typed where a command doesn't expect one stays out of the log. It goes through
// every command that port49d and port49-broker run.
func TestNoCommandPrintsAnArgumentItDidNotUnderstand(t *testing.T) {
	none := filepath.Join(t.TempDir(), "none")
	commands := []string{"port49d", "port49-broker"}
	for _, n := range DaemonSubcommands() {
		if n != "key" {
			commands = append(commands, "port49d "+n)
		}
	}
	for n := range keyCommands {
		commands = append(commands, "port49d key "+n)
	}
	for _, n := range BrokerSubcommands() {
		commands = append(commands, "port49-broker "+n)
	}
	check := func(secret, where string, args []string) {
		t.Helper()
		out, _ := runAs(t, args)
		if at := argtest.Holds(out, secret); at != "" {
			t.Errorf("%s: %s is printed: %s", args[0]+" "+args[1], where, at)
		}
	}
	for _, secret := range argtest.Secret(t) {
		check(secret, "a command's name", []string{"port49d", secret})
		check(secret, "a command's name", []string{"port49-broker", secret})
		check(secret, "which key to make", []string{"port49d", "key", secret})
		check(secret, "a word after the name", []string{"port49d", "key", "device", "x", secret, "--dir", none})
		check(secret, "a name with a space", []string{"port49d", "key", "device", secret + " x", "--dir", none})
		for _, name := range commands {
			words, before := 0, []string(nil)
			if strings.HasPrefix(name, "port49d key ") && !strings.HasPrefix(name, "port49d key issuing-ca") {
				before = []string{"--dir", none} // so that no case can write a key
			}
			if name == "port49d key device" {
				words = 1
			}
			help, _ := runAs(t, append(strings.Fields(name), "--help"))
			for _, c := range argtest.Cases(t, help, secret, words, before...) {
				check(secret, c.Where, append(strings.Fields(name), c.Args...))
			}
		}
	}
}
