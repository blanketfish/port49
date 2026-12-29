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
		{[]string{"hwkey", "status", "--session-slot", "9e"}, "port49 hwkey status: `--session-slot` is now called `--sign-in-slot`\n"},
		{[]string{"hwkey", "setup", "--token", "2"}, "port49 hwkey setup: `--token` is now called `--security-key`\n"},
		{[]string{"login", "--oidc", "--issuer", "https://idp.example"}, "port49 login: `--issuer` is now called `--oidc-issuer`\n"},
		{[]string{"login", "--oidc", "--redirect-port", "0"}, "port49 login: `--redirect-port` is now called `--oidc-redirect-port`\n"},
		{[]string{"login", "--directory", "--name", "bob"}, "port49 login: `--name` is now called `--sign-in-name`\n"},
		{[]string{"workload", "token", "--format", "json", "leaf1"}, "port49 workload token: `--format` is gone: write `--json` for JSON, or nothing for one line a device\n"},
		{[]string{"workload", "token", "--format", "tsv", "leaf1"}, "port49 workload token: `--format` is gone: write `--json` for JSON, or nothing for one line a device\n"},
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

// The command that was renamed says its new name, in one line, and nothing is run.
func TestAnOldCommandSaysTheNewOne(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"directory", "import", "--replace"}, &out, &errb)
	want := "port49 directory: `import` is now called `import-enrollments`\n"
	if code != 2 || !strings.HasPrefix(errb.String(), want) || out.Len() != 0 {
		t.Errorf("exit %d, printed %q %q, want %q first", code, out.String(), errb.String(), want)
	}
}
