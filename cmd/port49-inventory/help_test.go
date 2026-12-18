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

func TestHelp(t *testing.T) {
	run := func(args string) (string, int) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMainProcess$")
		cmd.Env = append(os.Environ(), "PORT49_INVENTORY_TEST_ARGS="+args)
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(out), ee.ExitCode()
		}
		return string(out), 0
	}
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
		example := strings.TrimSpace(strings.TrimPrefix(commandExamples[name], "port49-inventory")) + " --config /nonexistent/x.yaml"
		if out, code := run(example); code != 1 || !strings.Contains(out, "/nonexistent/x.yaml") {
			t.Errorf("%s: exit %d: %s", commandExamples[name], code, out)
		}
	}
	if out, code := run("--no-such-flag"); code != 2 ||
		out != "port49-inventory: there is no flag --no-such-flag\nRun \"port49-inventory --help\" for the flags.\n" {
		t.Errorf("a wrong flag: exit %d: %s", code, out)
	}
}
