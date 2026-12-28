package main

// The tables below are the words of port49-inventory's --help (help.go) and of its entries in
// docs/site/reference/commands/port49-inventory.md (internal/docgen reads them). A key is the command as an operator
// types it.

var commandPurposes = map[string]string{
	"port49-inventory":              "The inventory service, which collects your devices and publishes one signed inventory.",
	"port49-inventory check-config": "Check that the inventory service could start with this config. It starts nothing.",
	"port49-inventory healthcheck":  "Check that the inventory service is running, for a container's health check.",
	"port49-inventory sync":         "Make the inventory service on this host read its sources now, or approve what waits.",
}

var commandUsage = map[string]string{
	"port49-inventory":              "port49-inventory [--config FILE]\nport49-inventory --version\nport49-inventory check-config [FLAGS]\nport49-inventory healthcheck [FLAGS]\nport49-inventory sync [FLAGS]",
	"port49-inventory check-config": "port49-inventory check-config [--config FILE] [--as-root]",
	"port49-inventory healthcheck":  "port49-inventory healthcheck [--ready] [--config FILE]",
	"port49-inventory sync": "port49-inventory sync [--config FILE] [--show-left-out] [--json]\n" +
		"port49-inventory sync --dry-run [--config FILE] [--json]\n" +
		"port49-inventory sync --approve ID [--device NAME] [--config FILE] [--json]",
}

var commandNotes = map[string]string{
	"port49-inventory": "It runs until you stop it. Make its signing key once with `port49d key inventory`. To make it read " +
		"its sources now, use `port49-inventory sync`.",
	"port49-inventory check-config": "Run it after an edit and before a restart, as the user the service runs as, because it checks that this user may use each file. " +
		"It reads no secret and doesn't ask NetBox or Nautobot, so it can't tell whether the token is right. It prints each file and folder the " +
		"config uses, and says which ones the config leaves to a default.",
	"port49-inventory sync": "Run it on the service's host, as root or as the user the service runs as. It needs no certificate. To do the same from another " +
		"computer, use `port49 inventory sync`. It waits up to 6 minutes.\n\n" +
		"If many devices disappear from your source of truth, or would get another TACACS+ key or address, or move between TCP and TLS, the " +
		"service keeps them as they were and prints an ID. Look at the devices with --dry-run, and approve them with --approve and the ID.",
}

var commandExamples = map[string]string{
	"port49-inventory":              "port49-inventory --config /etc/port49-inventory/port49-inventory.yaml",
	"port49-inventory check-config": "sudo -u port49-inventory port49-inventory check-config",
	"port49-inventory healthcheck":  "port49-inventory healthcheck --ready",
	"port49-inventory sync":         "port49-inventory sync --dry-run",
}

var commandExits = map[string]string{
	"port49-inventory check-config": "0 a start would work, though there may be warnings; 1 a start would fail, or you ran this as root without --as-root; 2 the flags are wrong.",
	"port49-inventory healthcheck":  "0 the check passed; 1 it failed, or the flags are wrong.",
	"port49-inventory sync":         "0 the service published a new inventory, or found nothing changed; 1 it did neither, or did not answer, or a dry run shows changes it would hold back; 2 the flags are wrong; 3 as 0, but without an answer from every source.",
}
