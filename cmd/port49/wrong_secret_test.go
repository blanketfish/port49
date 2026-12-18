package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/cmdhelp/argtest"
	"github.com/blanketfish/port49/internal/testpki"
)

// words is how many words each command takes after its flags, for those that take any; less than 0 is
// any number of them.
var words = map[string]int{
	"token": 1, "ssh": -1, "workload token": -1, "policy replay": 1, "inventory diff": 2, "platform show": 1,
	"platform export": 1, "devices check-config": 1, "devices capabilities": -1, "keys status": -1, "keys show": 1,
	"directory forget": 1, "directory unlock": 1, "directory reset-second-factor": 1,
}

// A password or a token typed where a command doesn't expect one stays out of the terminal's log, a CI
// log and a pasted ticket. It goes through every command port49 runs.
func TestNoCommandPrintsAnArgumentItDidNotUnderstand(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PORT49_CONFIG", "")
	t.Setenv("PORT49_TEST_AGENT_SOCKET", t.TempDir()+"/none")
	authority, err := testpki.NewCA("broker", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, authority.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(secret, where string, args []string) {
		t.Helper()
		var out, errb bytes.Buffer
		run(args, &out, &errb)
		if at := argtest.Holds(out.String()+errb.String(), secret); at != "" {
			t.Errorf("port49 %s: %s is printed: %s", strings.Join(args[:min(2, len(args)-1)], " "), where, at)
		}
	}
	for _, secret := range argtest.Secret(t) {
		check(secret, "a command's name", []string{secret})
		check(secret, "a command's name as a flag", []string{"--" + secret})
		// Two that are read only once the rest of the line is there.
		check(secret, "--to's value", []string{"platform", "upgrade", "--policy", "p", "--inventory", "i", "--to", secret})
		check(secret, "--broker-crl's value", []string{"workload", "identity", "--broker", "https://127.0.0.1:1", "--broker-ca",
			ca, "--token-file", "t", "--broker-crl", secret})
		for name := range commands {
			first := strings.Fields(name)
			if len(first) == 2 {
				check(secret, "a command's second word", []string{first[0], secret})
			}
			var out, help bytes.Buffer
			run(append(first, "--help"), &out, &help)
			for _, c := range argtest.Cases(t, help.String(), secret, words[name]) {
				check(secret, c.Where, append(strings.Fields(name), c.Args...))
			}
		}
	}
}

// Each command but the agent, which login starts, has its words in the help and the reference.
func TestEachCommandHasItsHelp(t *testing.T) {
	for name := range commands {
		if commandPurposes[name] == "" && name != "agent" {
			t.Errorf("port49 %s runs, and commandPurposes doesn't have it", name)
		}
	}
	for name := range commandPurposes {
		if commands[name] == nil {
			t.Errorf("commandPurposes has port49 %s, which doesn't run", name)
		}
	}
}
