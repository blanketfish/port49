package port49d

// The tables below are the words of each port49d and port49-broker command's --help (help.go prints
// them) and of its entry in docs/site/reference/commands/ (internal/docgen reads them). A flag's
// meaning is where the flag is registered. A key is the command as an operator types it. `make docs`
// fails when a subcommand is in daemonSubcommands or brokerSubcommands and not here, or the reverse.

// commandPurposes is what each command is for, in one line.
var commandPurposes = map[string]string{
	"port49d":                          "The TACACS+ server that your devices ask about logins and commands.",
	"port49d init-revocations":         "Create the file where port49d keeps revocations. Run it once, on a new install.",
	"port49d revoke":                   "Lock someone out, or undo that, while port49d is stopped.",
	"port49d init-enrollments":         "Create the store for people's second factors. Run it once, on a new install.",
	"port49d export-enrollments":       "Save an encrypted copy of people's second factors.",
	"port49d healthcheck":              "Check that port49d is running, for a container's health check.",
	"port49d check-config":             "Check that port49d could start with this config. It starts nothing.",
	"port49d key":                      "Make the key files port49 needs. It prints no key.",
	"port49d key encryption":           "Make the key that port49d and the broker encrypt their stored records with.",
	"port49d key device":               "Make a TACACS+ key for your devices, in a file of its own.",
	"port49d key inventory":            "Make the key pair the inventory service signs its inventory with.",
	"port49d inventory":                "Check the list of devices that port49d would take.",
	"port49d inventory compare":        "Compare the list from NetBox or Nautobot with the one port49d uses now, before you switch. It changes nothing.",
	"port49d key issuing-ca":           "Make the issuing CA for a Kubernetes Secret or a secrets manager, and rotate it.",
	"port49d key issuing-ca new":       "Print a new issuing CA as a Secret, or as JSON, for a pipe. It never prints to a terminal.",
	"port49d key issuing-ca stage":     "Add the next issuing CA to the Secret that comes in on standard input, and print the result.",
	"port49d key issuing-ca switch":    "Make the staged issuing CA the one that signs, in the Secret that comes in, and print the result.",
	"port49d key issuing-ca finish":    "Drop the previous issuing CA from the Secret that comes in, and print the result.",
	"port49d key diagnose":             "Find which TACACS+ key a device is using, from a packet capture.",
	"port49d store-roles":              "Print the commands that create port49's users and roles in etcd.",
	"port49d store-status":             "Show whether a running port49d can reach its stores.",
	"port49d init-issuing-ca":          "Create the CA the broker signs people's certificates with. Run it once.",
	"port49d rotate-issuing-ca":        "Replace the CA the broker signs people's certificates with, in two steps.",
	"port49-broker":                    "The broker, which signs people in and gives out login tokens.",
	"port49-broker revoke":             "Lock someone out, or undo that, while every broker is down.",
	"port49-broker check-config":       "Check that the broker could start with this config. It starts nothing.",
	"port49-broker init-enrollments":   "Create the store for people's second factors. Run it once, on a new install.",
	"port49-broker export-enrollments": "Save an encrypted copy of people's second factors.",
	"port49-broker forget-issuing-ca":  "Make the store take the CA the brokers hold now, for a restore from an older snapshot or a CA that was lost for good.",
	"port49-broker healthcheck":        "Check that the broker is running, for a container's health check.",
	"port49-broker store-status":       "Show whether a running broker can reach its stores.",
	"port49-broker init-issuing-ca":    "Create the CA the broker signs people's certificates with. Run it once.",
	"port49-broker rotate-issuing-ca":  "Replace the CA the broker signs people's certificates with, in two steps.",
}

// commandUsage is each command's usage. A one-line refusal of a command's own repeats it.
var commandUsage = map[string]string{
	"port49d":                          "port49d [--config FILE]\nport49d --version\nport49d COMMAND [FLAGS]",
	"port49d init-revocations":         "port49d init-revocations [--config FILE]",
	"port49d revoke":                   "port49d revoke --offline [--config FILE] [--undo] (--principal PRINCIPAL | --cert-issuer DN --cert-serial HEX)\nport49d revoke --offline [--config FILE] --list",
	"port49d init-enrollments":         "port49d init-enrollments [--config FILE]",
	"port49d export-enrollments":       "port49d export-enrollments [--config FILE] [--out FILE]",
	"port49d healthcheck":              "port49d healthcheck [--ready] [--config FILE]",
	"port49d check-config":             "port49d check-config [--config FILE] [--as-root]",
	"port49d key":                      "port49d key encryption|device|inventory [FLAGS]",
	"port49d key encryption":           "port49d key encryption [--id ID] [--dir DIR] [--broker-dir DIR] [--import FILE]\n                    [--port49d-user USER] [--broker-user USER]",
	"port49d key device":               "port49d key device NAME [--dir DIR] [--owner USER] [--group GROUP]",
	"port49d key inventory":            "port49d key inventory --dir DIR",
	"port49d inventory":                "port49d inventory compare [FLAGS] URL",
	"port49d inventory compare":        "port49d inventory compare [--config FILE] [--verify-key FILE] [--all] [--json] [--as-root] URL",
	"port49d key issuing-ca":           "port49d key issuing-ca new|stage|switch|finish",
	"port49d key issuing-ca new":       "port49d key issuing-ca new [--secret NAME] [--json]",
	"port49d key issuing-ca stage":     "port49d key issuing-ca stage",
	"port49d key issuing-ca switch":    "port49d key issuing-ca switch",
	"port49d key issuing-ca finish":    "port49d key issuing-ca finish",
	"port49d key diagnose":             "port49d key diagnose --device NAME --capture FILE|- [--config FILE]",
	"port49d store-roles":              "port49d store-roles [--config FILE] [--broker-config FILE]",
	"port49d store-status":             "port49d store-status [--config FILE]",
	"port49d init-issuing-ca":          "port49d init-issuing-ca [--config FILE]",
	"port49d rotate-issuing-ca":        "port49d rotate-issuing-ca [--config FILE]",
	"port49-broker":                    "port49-broker [--config FILE]\nport49-broker --version\nport49-broker COMMAND [FLAGS]",
	"port49-broker revoke":             "port49-broker revoke --offline [--config FILE] [--undo] (--principal PRINCIPAL | --cert-issuer DN --cert-serial HEX)\nport49-broker revoke --offline [--config FILE] --list",
	"port49-broker check-config":       "port49-broker check-config [--config FILE] [--as-root]",
	"port49-broker init-enrollments":   "port49-broker init-enrollments [--config FILE]",
	"port49-broker export-enrollments": "port49-broker export-enrollments [--config FILE] [--out FILE]",
	"port49-broker forget-issuing-ca":  "port49-broker forget-issuing-ca --current sha256:HEX [--config FILE]",
	"port49-broker healthcheck":        "port49-broker healthcheck [--ready] [--config FILE]",
	"port49-broker store-status":       "port49-broker store-status [--config FILE]",
	"port49-broker init-issuing-ca":    "port49-broker init-issuing-ca [--config FILE]",
	"port49-broker rotate-issuing-ca":  "port49-broker rotate-issuing-ca [--config FILE]",
}

// commandNotes is what a reader needs beside the flags: what the command changes, and what it can break.
var commandNotes = map[string]string{
	"port49d": "With no command it runs the server, until you stop it.",
	"port49d init-revocations": "Only for a port49d that runs the broker itself and keeps its sessions in memory. Run it " +
		"as the user port49d runs as. If the file is already there, it changes nothing.\n\n" +
		"From then on port49d won't start if the file goes missing, because everyone in it would get back in. Restore " +
		"the file from a backup: this command refuses to make a new one in its place.",
	"port49d revoke": "For a port49d that runs the broker itself. While it is running, use `port49 revoke` instead: this " +
		"command refuses. Run it as the user port49d runs as, then start port49d, which loads the change before it " +
		"answers a device.\n\n" +
		"It locks the person or certificate out until someone undoes it, and that includes your own.",
	"port49d init-enrollments": "For a port49d that runs the broker itself, with directory password sign-in. Run it as the " +
		"user port49d runs as. If the store is already there, it changes nothing and exits 1.",
	"port49d export-enrollments": "Restore it with `port49 directory import-enrollments`. It opens only with the encryption key port49d " +
		"has now, so keep that key too.",
	"port49d check-config": "Run it after an edit and before a restart, as the user port49d runs as, because it checks that " +
		"this user can open each file. It reads no secret and doesn't contact etcd. It prints each file and folder the " +
		"config uses, and says which ones the config leaves to a default.",
	"port49d key": "Each command refuses to replace a file that is already there.",
	"port49d key encryption": "It writes the same key to two files, one for port49d and one for the broker. Every host that " +
		"uses the same store needs the same key, so run this on one host and --import the file on the others.\n\n" +
		"Records made with one key can't be read with another. Keep a safe copy, and don't make a new key to replace a " +
		"lost one until you have looked for the copy. It never replaces a file, and needs root to give the files to " +
		"their users.",
	"port49d key device": "NAME is the name of the file. Type the key from the file into each device that uses it, and name " +
		"the file in the policy (secret_ref: file:PATH). port49d reads keys only from the directory that " +
		"key_secret_refs.file_dir names in port49d.yaml, or /etc/port49/keys if it names none. This command writes to --dir, " +
		"by default /etc/port49/keys, which the shipped systemd config names.\n\nIt never replaces a file, and needs root to " +
		"give the file to its owner.",
	"port49d key inventory": "It writes signing.key, for the inventory service alone, and signing.pub, for every port49d " +
		"(inventory.service.verify_key_files). Only the user who runs this can read signing.key. Use the user your " +
		"service runs as, who must be able to write to the directory. It never replaces a file.\n\nIf you make a new pair, give port49d the new " +
		"signing.pub before the service uses the new key, or port49d refuses new inventories.",
	"port49d inventory compare": "URL is the address of the inventory service, https://HOST:8445. It asks the service for its list and gives it to " +
		"the code that port49d's reload runs on a list from the service, so the first line says what port49d would do. There are four answers: it is safe to switch; some devices would work differently and need a look first (another platform, a second factor that a scope asks for, another address); logins would stop on N devices (N counts every device on which a login would stop, for any reason); or port49d would refuse the list, with the reason. " +
		"Below it are the devices in each group, the new devices, and one line for " +
		"what to do next.\n\n" +
		"It compares with the inventory file's copy from port49d's last run, which is what a switch starts from, and says when the file on " +
		"disk is another. With an inventory service already in port49d.yaml, it compares with the list port49d stored from that " +
		"service. It reads port49d.yaml for the policy, the inventory file, the limits, and the certificate and CA that port49d uses for " +
		"etcd; the service must list that certificate under readers. It looks for each file that holds one of the policy's keys for TACACS+ and reads none, and it checks the signature with the " +
		"inventory signing key's public file (signing.pub): a list that does not verify is not shown. Nothing is written and nothing is " +
		"switched. It checks people who are in one group and in two; where it can matter for people in three, it asks you to check first.\n\n" +
		"Run it as the user port49d runs as, because it reads that user's key files: sudo -u port49d port49d inventory compare URL. As " +
		"root it refuses and prints that command; --as-root is for a port49d that runs as root. Each list is cut after 20 devices; --all " +
		"prints every one, and --json always does. Color shows only in a terminal. On exit 1 nothing is printed on standard output, and " +
		"the reason is on standard error.",
	"port49d key issuing-ca": "For the Helm chart, where the broker reads its issuing CA from a Kubernetes Secret, and for a " +
		"secrets manager. Run it on your own computer. Every command prints the Secret, or flat JSON, on standard output " +
		"and refuses a terminal, so the key goes through a pipe and never onto a screen, a disk or a command line.\n\n" +
		"A rotation is `stage`, `switch` and `finish`, each followed by a restart of every broker. The commands that " +
		"change a Secret read it on standard input, as `kubectl` prints it with `-o json`, and answer in " +
		"the form they got.",
	"port49d key issuing-ca new": "Create the Secret with `kubectl create`, never `apply`: `create` refuses a Secret that " +
		"is there already, so a second run can't replace the CA. The Secret has no namespace, so `kubectl -n` decides. " +
		"With `--json` it prints one object of file name to PEM text, for one secret in a secrets manager.",
	"port49d key issuing-ca stage": "Every broker then trusts the new CA too, once restarted, and still signs with the " +
		"current one. Run it again and it says it is staged already, changes nothing and exits 0, so the restart after it still happens. It refuses a Secret that External Secrets manages: " +
		"change the secret in your secrets manager, which holds the same files.",
	"port49d key issuing-ca switch": "Run it only after every broker restarted following `stage`. The new CA then signs, " +
		"and the old certificate is kept as the previous one, so what the old CA signed still works. The old key is not " +
		"kept. Restart the brokers one after the other. Run again on a Secret that is switched already, it changes nothing and exits 0.",
	"port49d key issuing-ca finish": "Run it a day after the last restart that followed `switch`, when every certificate " +
		"the old CA signed has expired. A broker trusts the old CA until it is restarted: look at when the pods started with `kubectl -n port49 get pods`. Run again on a Secret that is finished already, it changes nothing and exits 0.",
	"port49d key diagnose": "Make the capture near the device, with whole packets: tcpdump -s 0 -w leaf1.pcap 'tcp dst port " +
		"49'. It prints the key's name and version, never the key or the packet.",
	"port49d store-roles": "It changes nothing and doesn't contact etcd. Read what it prints, then run it as etcd's root user. " +
		"With two stores, it prints one part for each.",
	"port49d store-status": "It asks the port49d that is running on this host.",
	"port49d init-issuing-ca": "For a port49d that runs the broker itself, with broker.identity.issuance in its config. Run it as " +
		"the user port49d runs as, then restart port49d (with the memory store, a " +
		"restart ends every session). If the CA is already there, it changes " +
		"nothing.\n\n" +
		"If the CA was lost, restore it from a backup instead, unless it leaked: certificates from the old CA don't work with a new one, and a leaked one must never be put back.",
	"port49d rotate-issuing-ca": "Restart port49d after each run, as the output says. A port49d that runs the broker keeps its " +
		"sessions in memory, so each restart ends everyone's session.\n\n" +
		"First run: it makes the new CA and puts it beside the old one. Nothing is signed with it yet.\n\n" +
		"Second run: it switches to the new CA and overwrites the old CA's key.\n\n" +
		"Certificates from the old CA keep working until they expire. The output says when to remove its certificate file.",
	"port49-broker": "With no command it runs the broker, until you stop it.",
	"port49-broker revoke": "While a broker is running, use `port49 revoke` instead. It writes to the etcd store, and port49d " +
		"follows it from there. Run it as the user the broker runs as.\n\n" +
		"It locks the person or certificate out until someone undoes it, and that includes your own.\n\n" +
		"After --undo, another host's broker can put the revocation back when it starts. Once a broker is running, undo it " +
		"again with `port49 revoke --undo`.",
	"port49-broker check-config": "Run it after an edit and before a restart, as the user the broker runs as, because it checks " +
		"that this user can open each file. It reads no secret and doesn't contact etcd. It prints each file and folder the " +
		"config uses, and says which ones the config leaves to a default.",
	"port49-broker init-enrollments": "Needed only with directory password sign-in. Run it on one broker, as the user the " +
		"broker runs as. If the store is already there, it changes nothing and exits 1.",
	"port49-broker export-enrollments": "Restore it with `port49 directory import-enrollments`. It opens only with the encryption key the " +
		"broker has now, so keep that key too.",
	"port49-broker forget-issuing-ca": "Use it once the CA the brokers hold is the one you want and the store records another: after a restore " +
		"from a snapshot older than a rotation, or when no copy of the old CA is left. Every certificate the recorded CA " +
		"signed then stops working, and people must sign in again. Stop every broker first, and check that all hold the same CA.\n\n" +
		"If a broker holds the wrong CA, copy the right files to it instead. Never put back a CA that was replaced because it leaked.",
	"port49-broker store-status": "It asks the broker that is running on this host.",
	"port49-broker init-issuing-ca": "Needed only with broker.identity.issuance in the config. Run it on one broker, as the user " +
		"the broker runs as. Copy the two files it names to every other broker, and then restart the brokers, " +
		"after checking that the store is reachable, because a start waits for it. If the CA is already there, it changes nothing.\n\n" +
		"If the CA was lost, restore it from another broker or a backup instead, unless it leaked (never put a leaked CA back): certificates from the old CA don't work " +
		"with a new one.",
	"port49-broker rotate-issuing-ca": "Run it twice, on the same broker. After each run, copy the files the output names to every " +
		"other broker. Then restart every broker, this one too, after checking that the store is " +
		"reachable, because a start waits for it. Do that before you go on, or some " +
		"brokers refuse certificates that others signed.\n\n" +
		"First run: it makes the new CA and puts it beside the old one. Nothing is signed with it yet.\n\n" +
		"Second run: it switches to the new CA and overwrites the old CA's key.\n\n" +
		"Certificates from the old CA keep working until they expire. The output says when to remove its certificate file.",
}

// commandExamples is one command line a person would type. The names are made up.
var commandExamples = map[string]string{
	"port49d":                          "port49d --config /etc/port49/port49d.yaml",
	"port49d init-revocations":         "sudo -u port49d port49d init-revocations",
	"port49d revoke":                   "sudo -u port49d port49d revoke --offline --principal user:alice@example.com",
	"port49d init-enrollments":         "sudo -u port49d port49d init-enrollments",
	"port49d export-enrollments":       "sudo -u port49d port49d export-enrollments > enrollments.sealed",
	"port49d healthcheck":              "port49d healthcheck --ready",
	"port49d check-config":             "sudo -u port49d port49d check-config",
	"port49d key encryption":           "sudo port49d key encryption",
	"port49d key device":               "sudo port49d key device leafs-v1",
	"port49d key inventory":            "sudo -u port49-inventory port49d key inventory --dir /etc/port49-inventory/signing",
	"port49d inventory compare":        "sudo -u port49d port49d inventory compare https://port49-inventory.example.com:8445",
	"port49d key issuing-ca":           "port49d key issuing-ca new | kubectl -n port49 create -f -",
	"port49d key issuing-ca new":       "port49d key issuing-ca new | kubectl -n port49 create -f -",
	"port49d key issuing-ca stage":     "kubectl -n port49 get secret port49-issuing-ca -o json | port49d key issuing-ca stage | kubectl replace -f -",
	"port49d key issuing-ca switch":    "kubectl -n port49 get secret port49-issuing-ca -o json | port49d key issuing-ca switch | kubectl replace -f -",
	"port49d key issuing-ca finish":    "kubectl -n port49 get secret port49-issuing-ca -o json | port49d key issuing-ca finish | kubectl replace -f -",
	"port49d key diagnose":             "sudo -u port49d port49d key diagnose --device leaf1 --capture - < leaf1.pcap",
	"port49d store-roles":              "port49d store-roles",
	"port49d store-status":             "port49d store-status",
	"port49d init-issuing-ca":          "sudo -u port49d port49d init-issuing-ca",
	"port49d rotate-issuing-ca":        "sudo -u port49d port49d rotate-issuing-ca",
	"port49-broker":                    "port49-broker --config /etc/port49/port49-broker.yaml",
	"port49-broker revoke":             "sudo -u port49-broker port49-broker revoke --offline --principal user:alice@example.com",
	"port49-broker check-config":       "sudo -u port49-broker port49-broker check-config",
	"port49-broker init-enrollments":   "sudo -u port49-broker port49-broker init-enrollments",
	"port49-broker export-enrollments": "sudo -u port49-broker port49-broker export-enrollments > enrollments.sealed",
	"port49-broker forget-issuing-ca":  "sudo -u port49-broker port49-broker forget-issuing-ca --current sha256:FINGERPRINT",
	"port49-broker healthcheck":        "port49-broker healthcheck --ready",
	"port49-broker store-status":       "port49-broker store-status",
	"port49-broker init-issuing-ca":    "sudo -u port49-broker port49-broker init-issuing-ca",
	"port49-broker rotate-issuing-ca":  "sudo -u port49-broker port49-broker rotate-issuing-ca",
}

// commandExits is the exit codes each command's source states.
var commandExits = map[string]string{
	"port49d init-revocations":         "0 the file was created, or was there already; 1 it was not; 2 the flags are wrong.",
	"port49d revoke":                   "0 done; 1 refused, or only partly done; 2 the flags are wrong.",
	"port49d init-enrollments":         "0 done; 1 refused, and it says why; 2 the flags are wrong.",
	"port49d export-enrollments":       "0 done; 1 refused, and it says why; 2 the flags are wrong, or the output is a terminal.",
	"port49d healthcheck":              "0 the check passed; 1 it failed, or the flags are wrong.",
	"port49d check-config":             "0 a start would work, though there may be warnings; 1 a start would fail, or you ran this as root without --as-root; 2 the flags are wrong.",
	"port49d key encryption":           "0 done; 1 nothing was made, and it says why; 2 the flags are wrong.",
	"port49d key device":               "0 done; 1 nothing was made, and it says why; 2 the flags are wrong.",
	"port49d key inventory":            "0 done; 1 nothing was made, and it says why; 2 the flags are wrong.",
	"port49d inventory compare":        "0 port49d would accept the list, nothing stops and nothing works differently; 1 the lists could not be compared, and it says why; 2 the flags are wrong; 3 a login would stop, some device would work differently, port49d would refuse the list, or the policy of its next start can't be known.",
	"port49d key issuing-ca":           "0 done; 1 nothing was printed, and it says why; 2 the words are wrong.",
	"port49d key issuing-ca new":       "0 done; 1 nothing was printed, and it says why (standard output is a terminal, say); 2 the flags are wrong.",
	"port49d key issuing-ca stage":     "0 done; 1 nothing was printed, and it says why; 2 the flags are wrong.",
	"port49d key issuing-ca switch":    "0 done; 1 nothing was printed, and it says why; 2 the flags are wrong.",
	"port49d key issuing-ca finish":    "0 done; 1 nothing was printed, and it says why; 2 the flags are wrong.",
	"port49d key diagnose":             "0 a key matches; 1 none does, or the capture has no packet from the device; 2 the flags are wrong.",
	"port49d store-status":             "0 every store answers; 3 a store does not answer, or is not open yet; 1 port49d did not answer, or is busy with another store-status; 2 the flags are wrong.",
	"port49-broker store-status":       "0 every store answers; 3 a store does not answer, or is not open yet; 1 the broker did not answer, or is busy with another store-status; 2 the flags are wrong.",
	"port49d init-issuing-ca":          "0 done, or it was there already; 1 refused, and it says why; 2 the flags are wrong.",
	"port49d rotate-issuing-ca":        "0 done; 1 refused, and it says why; 2 the flags are wrong.",
	"port49-broker revoke":             "0 done; 1 refused, or only partly done; 2 the flags are wrong.",
	"port49-broker check-config":       "0 a start would work, though there may be warnings; 1 a start would fail, or you ran this as root without --as-root; 2 the flags are wrong.",
	"port49-broker init-enrollments":   "0 done; 1 refused, and it says why; 2 the flags are wrong.",
	"port49-broker export-enrollments": "0 done; 1 refused, and it says why; 2 the flags are wrong, or the output is a terminal.",
	"port49-broker forget-issuing-ca":  "0 done, or there was no record; 1 refused, and it says why; 2 the flags are wrong.",
	"port49-broker healthcheck":        "0 the check passed; 1 it failed, or the flags are wrong.",
	"port49-broker init-issuing-ca":    "0 done, or it was there already; 1 refused, and it says why; 2 the flags are wrong.",
	"port49-broker rotate-issuing-ca":  "0 done; 1 refused, and it says why; 2 the flags are wrong.",
}
