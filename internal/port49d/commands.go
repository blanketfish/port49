package port49d

// The three tables below describe port49d's and port49-broker's commands for the command reference
// (docs/site/reference/commands.md, written by internal/docgen, which reads this file). A key is the
// command as an operator types it. `make docs` fails when a subcommand
// is in daemonSubcommands or brokerSubcommands and not here, or the reverse.

// commandPurposes is what each command is for, in one line.
var commandPurposes = map[string]string{
	"port49d":                          "Run the TACACS+ server.",
	"port49d init-revocations":         "Create the revocations file that broker.revocations_file names.",
	"port49d revoke":                   "Revoke or lift a revocation with port49d stopped, through the revocations file.",
	"port49d init-enrollments":         "Create the directory enrollment store, beside the store, with this process's own keys.",
	"port49d export-enrollments":       "Write the sealed enrollment export to a new file or a pipe.",
	"port49d healthcheck":              "Probe a running port49d: /healthz, or /readyz with --ready.",
	"port49d check-config":             "Run every offline check a start makes, without starting anything.",
	"port49d key":                      "Make the key files port49 needs. It prints no key.",
	"port49d key sealing":              "Make the key that port49d and the broker encrypt their stored records with.",
	"port49d key device":               "Make a shared key for your devices, in its own file.",
	"port49d key inventory":            "Make the key pair the inventory service signs its inventory with.",
	"port49d keys-diagnose":            "Find which key group and version validate a packet captured at a device.",
	"port49d store-roles":              "Print the etcdctl commands that create port49's roles and users in each store.",
	"port49d store-status":             "Show each store as this port49d sees it, from its metrics listener (`127.0.0.1:9049` unless `--metrics` names another).",
	"port49-broker store-status":       "Show each store as this broker sees it, from its metrics listener (`127.0.0.1:9050` unless `--metrics` names another).",
	"port49d init-issuer":              "Create the broker's issuing CA in its state directory.",
	"port49d rotate-issuer":            "Stage or promote a new issuing CA in the broker's state directory.",
	"port49-broker":                    "Run the broker.",
	"port49-broker revoke":             "Revoke or lift a revocation with every broker down, through the store.",
	"port49-broker check-config":       "Run every offline check a start makes, without starting anything.",
	"port49-broker init-enrollments":   "Create the directory enrollment store, beside the store, with this process's own keys.",
	"port49-broker export-enrollments": "Write the sealed enrollment export to a new file or a pipe.",
	"port49-broker forget-issuer":      "Remove the store's issuing CA record, for when every broker lost the CA.",
	"port49-broker healthcheck":        "Probe a running broker: /healthz, or /readyz with --ready.",
	"port49-broker init-issuer":        "Create the broker's issuing CA in its state directory.",
	"port49-broker rotate-issuer":      "Stage or promote a new issuing CA in the broker's state directory.",
}

// commandUsage is each command's usage, as its own refusal prints it.
var commandUsage = map[string]string{
	"port49d":                          "port49d [--config FILE] [--version]",
	"port49d init-revocations":         "port49d init-revocations [--config FILE]",
	"port49d revoke":                   "port49d revoke --offline [--config FILE] (--principal P | --cert-issuer I --cert-serial S) [--lift] | --list",
	"port49d init-enrollments":         "port49d init-enrollments [--config FILE]",
	"port49d export-enrollments":       "port49d export-enrollments [--config FILE] [--out FILE]",
	"port49d healthcheck":              "port49d healthcheck [--ready] [--config FILE]",
	"port49d check-config":             "port49d check-config [--config FILE] [--as-root]",
	"port49d key":                      "port49d key sealing|device|inventory",
	"port49d key sealing":              "port49d key sealing [--id ID] [--dir DIR] [--broker-dir DIR] [--import FILE]\n                    [--daemon-user USER] [--broker-user USER]",
	"port49d key device":               "port49d key device NAME [--dir DIR] [--device-owner USER] [--device-group GROUP]",
	"port49d key inventory":            "port49d key inventory --dir DIR",
	"port49d keys-diagnose":            "port49d keys-diagnose --device NAME --capture FILE|- [--config FILE]",
	"port49d store-roles":              "port49d store-roles [--config FILE] [--broker-config FILE]",
	"port49d store-status":             "port49d store-status [--metrics ADDR]",
	"port49-broker store-status":       "port49-broker store-status [--metrics ADDR]",
	"port49d init-issuer":              "port49d init-issuer [--config FILE]",
	"port49d rotate-issuer":            "port49d rotate-issuer [--config FILE]",
	"port49-broker":                    "port49-broker [--config FILE] [--version]",
	"port49-broker revoke":             "port49-broker revoke --offline [--config FILE] (--principal P | --cert-issuer I --cert-serial S) [--lift] | --list",
	"port49-broker check-config":       "port49-broker check-config [--config FILE] [--as-root]",
	"port49-broker init-enrollments":   "port49-broker init-enrollments [--config FILE]",
	"port49-broker export-enrollments": "port49-broker export-enrollments [--config FILE] [--out FILE]",
	"port49-broker forget-issuer":      "port49-broker forget-issuer --current sha256:HEX [--config FILE]",
	"port49-broker healthcheck":        "port49-broker healthcheck [--ready] [--config FILE]",
	"port49-broker init-issuer":        "port49-broker init-issuer [--config FILE]",
	"port49-broker rotate-issuer":      "port49-broker rotate-issuer [--config FILE]",
}

// commandNotes is what a reader needs beside the flags.
var commandNotes = map[string]string{}

// commandExamples is one command line a person would type.
var commandExamples = map[string]string{}

// commandExits is the exit codes each command's source states.
var commandExits = map[string]string{
	"port49d init-revocations":         "0 the file was created, or was there and loads; 1 it would not; 2 usage.",
	"port49d revoke":                   "0 the report is whole; 1 an error, a refusal or a partial report; 2 usage.",
	"port49d init-enrollments":         "0 done; 1 refused, and the reason is printed; 2 usage.",
	"port49d export-enrollments":       "0 done; 1 refused, and the reason is printed; 2 usage, or the output is a terminal.",
	"port49d healthcheck":              "0 the probe passed; 1 it failed, or a flag is wrong.",
	"port49d check-config":             "0 no refusal; 1 any refusal, a run as root without --as-root included; 2 usage.",
	"port49d keys-diagnose":            "0 a key validates; 1 none does, or the capture holds no packet from the device; 2 usage.",
	"port49d store-status":             "0 every store answers; 3 a store does not answer, or the stores are not open yet; 1 the listener did not answer, or another status is running; 2 usage.",
	"port49-broker store-status":       "0 every store answers; 3 a store does not answer, or the stores are not open yet; 1 the listener did not answer, or another status is running; 2 usage.",
	"port49d init-issuer":              "0 done, or found done; 1 it would not; 2 usage.",
	"port49d rotate-issuer":            "0 done, or found done; 1 it would not; 2 usage.",
	"port49-broker revoke":             "0 the report is whole; 1 an error, a refusal or a partial report; 2 usage.",
	"port49-broker check-config":       "0 no refusal; 1 any refusal, a run as root without --as-root included; 2 usage.",
	"port49-broker init-enrollments":   "0 done; 1 refused, and the reason is printed; 2 usage.",
	"port49-broker export-enrollments": "0 done; 1 refused, and the reason is printed; 2 usage, or the output is a terminal.",
	"port49-broker healthcheck":        "0 the probe passed; 1 it failed, or a flag is wrong.",
	"port49-broker init-issuer":        "0 done, or found done; 1 it would not; 2 usage.",
	"port49-broker rotate-issuer":      "0 done, or found done; 1 it would not; 2 usage.",
}
