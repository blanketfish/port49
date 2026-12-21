package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/plainwords"
)

// TestMainProcess is main itself, when TestHelp runs this binary again for it.
func TestMainProcess(t *testing.T) {
	args := os.Getenv("PORT49_INVENTORY_TEST_ARGS")
	if args == "" {
		t.Skip("run by TestHelp")
	}
	os.Args = append([]string{"port49-inventory"}, strings.Fields(args)...)
	main()
}

// runMain is what port49-inventory prints for args, none of which holds a space, and its exit code.
func runMain(args ...string) (string, int) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainProcess$")
	cmd.Env = append(os.Environ(), "PORT49_INVENTORY_TEST_ARGS="+strings.Join(args, " "))
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode()
	}
	return string(out), 0
}

func TestHelp(t *testing.T) {
	run := func(args string) (string, int) { return runMain(args) }
	for name, purpose := range commandPurposes {
		args := strings.TrimSpace(strings.TrimPrefix(name, "port49-inventory") + " --help")
		help, code := run(args)
		if code != 0 || !strings.HasPrefix(strings.Join(strings.Fields(help), " "), name+": "+purpose) ||
			!strings.Contains(help, "\nExample:\n") || !strings.Contains(help, "port49-inventory.yaml.") {
			t.Errorf("%s --help: exit %d:\n%s", name, code, help)
		}
		if bad := plainwords.Find(help); len(bad) != 0 {
			t.Errorf("%s --help says %q", name, bad)
		}
		// The example gets past its flags and stops at the config that is not there.
		example := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(commandExamples[name], "sudo -u port49-inventory "), "port49-inventory")) + " --config /nonexistent/x.yaml"
		if out, code := run(example); code != 1 || !strings.Contains(out, "/nonexistent/x.yaml") {
			t.Errorf("%s: exit %d: %s", commandExamples[name], code, out)
		}
	}
	for args, why := range map[string]string{
		"--no-such-flag":  "there is no flag --no-such-flag",
		"extra":           "it takes flags and no other words",
		"--version extra": "it takes flags and no other words",
		"--config /nonexistent/x.yaml healthcheck":     "put healthcheck first, before the flags",
		"extra --config /nonexistent/x.yaml --version": "it takes flags and no other words",
	} {
		if out, code := run(args); code != 2 || out != "port49-inventory: "+why+"\nRun \"port49-inventory --help\" for the flags.\n" {
			t.Errorf("%s: exit %d: %s", args, code, out)
		}
	}
}
