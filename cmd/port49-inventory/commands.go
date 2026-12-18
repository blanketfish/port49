package main

// commandPurposes, commandUsage and commandExits describe port49-inventory for the command reference
// (docs/site/reference/commands.md, written by internal/docgen, which reads this file). A key is the
// command as an operator types it.
var commandPurposes = map[string]string{
	"port49-inventory":             "Run the inventory service.",
	"port49-inventory healthcheck": "Probe a running inventory service: /healthz, or /readyz with --ready.",
}

var commandUsage = map[string]string{
	"port49-inventory":             "port49-inventory [--config FILE] [--version]",
	"port49-inventory healthcheck": "port49-inventory healthcheck [--ready] [--config FILE]",
}

var commandNotes = map[string]string{}

var commandExamples = map[string]string{}

var commandExits = map[string]string{
	"port49-inventory healthcheck": "0 the probe passed; 1 it failed, or a flag is wrong.",
}
