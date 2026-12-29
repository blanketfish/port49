package main

import (
	"bytes"
	"strings"
	"testing"
)

// An old flag says its new name, in one line, and the command does nothing else.
func TestAnOldFlagSaysTheNewOne(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"policy", "test", "--config", "x.yaml"}, "port49 policy test: `--config` is now called `--port49d-config`\n"},
		{[]string{"policy", "diff", "--config", "x.yaml"}, "port49 policy diff: `--config` is now called `--port49d-config`\n"},
		{[]string{"inventory", "diff", "--config", "x.yaml"}, "port49 inventory diff: `--config` is now called `--port49d-config`\n"},
		{[]string{"platform", "export", "--config", "x.yaml"}, "port49 platform export: `--config` is now called `--port49d-config`\n"},
		{[]string{"revoke", "--lift", "--principal", "user:a@example.com"}, "port49 revoke: `--lift` is now called `--undo`\n"},
		{[]string{"devices", "check-config", "--config", "x.yaml"}, "port49 devices check-config: `--config` is now called `--port49d-config`\n"},
	} {
		var out, errb bytes.Buffer
		code := run(c.args, &out, &errb)
		if code != 2 || !strings.HasPrefix(errb.String(), c.want) || out.Len() != 0 {
			t.Errorf("%v: exit %d, printed %q %q, want %q first", c.args, code, out.String(), errb.String(), c.want)
		}
	}
	// the own config of a command that really has --config is not touched
	var out, errb bytes.Buffer
	if code := run([]string{"logout", "--config", "x.yaml", "--nope"}, &out, &errb); code != 2 || strings.Contains(errb.String(), "is now called") {
		t.Errorf("logout: %d %q", code, errb.String())
	}
}
