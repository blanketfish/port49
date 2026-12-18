package main

// The tables below are the words of port49-inventory's --help (help.go) and of its entries in
// docs/site/reference/commands.md (internal/docgen reads them). A key is the command as an operator
// types it.

var commandPurposes = map[string]string{
	"port49-inventory":             "The inventory service, which collects your devices and publishes one signed inventory.",
	"port49-inventory healthcheck": "Check that the inventory service is running, for a container's health check.",
}

var commandUsage = map[string]string{
	"port49-inventory":             "port49-inventory [--config FILE]\nport49-inventory --version\nport49-inventory healthcheck [FLAGS]",
	"port49-inventory healthcheck": "port49-inventory healthcheck [--ready] [--config FILE]",
}

var commandNotes = map[string]string{
	"port49-inventory": "It runs until you stop it. Make its signing key once with `port49d key inventory`. To make it read " +
		"its sources now, use `port49 inventory sync`.",
}

var commandExamples = map[string]string{
	"port49-inventory":             "port49-inventory --config /etc/port49-inventory/port49-inventory.yaml",
	"port49-inventory healthcheck": "port49-inventory healthcheck --ready",
}

var commandExits = map[string]string{
	"port49-inventory healthcheck": "0 the check passed; 1 it failed, or the flags are wrong.",
}
