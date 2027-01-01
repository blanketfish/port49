package main

// The four tables below are the words of each `port49` command's --help (help.go prints them) and of
// its entry in docs/site/reference/commands/port49.md (internal/docgen reads them). The usage and the word for
// what each flag takes come from the usage text in main.go, and a flag's meaning from where it is
// registered. The key is the command as usage spells it, without the leading `port49 `. A command added
// to usage with no purpose here fails `make docs`.

// commandPurposes is what each command is for, in one line.
var commandPurposes = map[string]string{
	"version":                       "Print this program's version.",
	"login":                         "Sign in to the broker, and start the agent that keeps you signed in.",
	"token":                         "Get a single-use login token for one device.",
	"refresh":                       "Extend your signed-in session, and the device sessions you have open.",
	"logout":                        "Sign out: stop the agent that keeps you signed in, and delete the certificate port49 issued you.",
	"identity":                      "Show who the broker says you are.",
	"ssh":                           "Connect to a device with ssh, with a token as the password.",
	"workload token":                "Get login tokens for devices from a script or a job, with no person signed in.",
	"workload identity":             "Show who the broker says a script or a job is.",
	"explain":                       "Show whether someone may use a device, or run one command on it, and why.",
	"policy test":                   "Check a policy file, and run the tests written in it.",
	"policy replay":                 "Decide logged commands again, and list any that now come out differently.",
	"policy diff":                   "Compare two versions of a policy, and list who gains or loses what.",
	"inventory diff":                "Show what a new inventory changes, and whether port49d would accept it.",
	"inventory sync":                "Make the inventory service read its sources now, and approve the removals that wait.",
	"inventory export":              "Save what the inventory service publishes as an inventory file.",
	"access review":                 "List everything the policy grants one subject.",
	"grants remove":                 "Remove a subject, and everything it is granted, from the policy.",
	"platform list":                 "List the device platforms and the platform sets port49 knows.",
	"platform show":                 "Print how port49 handles one platform.",
	"platform export":               "Write platform definitions as files, or the login classes a device needs.",
	"platform upgrade":              "Show what a newer platform set would change, and switch to it with --write.",
	"devices check-config":          "Check a device's saved configuration against what port49 needs on it.",
	"devices capabilities":          "Find devices whose logs contradict what the inventory says they support.",
	"keys status":                   "Show how many devices still use an old TACACS+ key.",
	"keys show":                     "Show which TACACS+ key, and which version, to put on a device.",
	"hwkey setup":                   "Check your security key, and save its two keys in your config file.",
	"hwkey status":                  "Check that your security key is ready for port49. It changes nothing.",
	"revoke":                        "End access now: a person's, a certificate's or one session's. Or undo that.",
	"directory forget":              "Forget which directory entry belongs to a person or workload.",
	"directory reset-second-factor": "Let someone who lost their authenticator set up a new one.",
	"directory unlock":              "Clear someone's failed password sign-ins, so they can try again.",
	"directory import-enrollments":  "Restore people's second factors from an export.",
}

// commandNotes is what a reader needs beside the flags: what the command changes, and what it can break.
var commandNotes = map[string]string{
	"login": "There are three ways to sign in: --oidc, --directory, or your own certificate with --cert and --key. " +
		"The first two get a certificate from the broker, and later logins use it without asking you again while " +
		"more than a quarter of its life is left.\n\n" +
		"Each flag overrides its setting in your config file, and each setting there overrides " +
		"/etc/port49/config.yaml. With the settings in a file, `port49 login` needs no flags.\n\n" +
		"If an agent is already running for the same broker and certificate, this refreshes its session.",
	"token": "Needs `port49 login` first. The token is printed on standard output and works as your password on " +
		"that device once, so treat it as one. Put the flags before DEVICE.",
	"refresh": "Needs `port49 login` first. A device session is extended only if your policy still grants it. You " +
		"may be asked for your second factor.",
	"logout": "Stops your agent, so your session ends, and deletes the certificate port49 issued you (and its key, when " +
		"the key is a file), so your next `port49 login` asks you to sign in again. It never deletes a key on a security " +
		"key or in a TPM, or a certificate and key of your own. It does not end device sessions that are open: a device " +
		"keeps the session it has until its own timeout; to end them too, run `port49 revoke --mine` before you sign out. " +
		"It is not `port49 revoke`, which ends someone's access at the broker: a certificate copied before you signed " +
		"out still works until it expires or is revoked.\n\nIf nobody is signed in, it says so and exits 0. If your agent holds its socket and does not answer for 20 seconds, it ends it only when it can prove the process is your port49 agent, and otherwise says how; it exits 1 when it could not sign you out. If the agent's broker is not known, it says a certificate may be left: run it again with `--broker URL`. A `port49 login` still waiting in another terminal is not seen: when it finishes it signs you in again, so run `port49 logout` once it has.",
	"identity": "Needs `port49 login` first.",
	"ssh": "Needs `port49 login` first, and OpenSSH 8.5 or later. A device's host key is saved to your known_hosts " +
		"the first time, and a changed one is refused. Put the flags before DEVICE.",
	"workload token": "Each output line holds a password. Under cron, use --out, because cron mails whatever a job " +
		"prints.",
	"explain": "With --policy and --inventory it reads those files and needs no broker. Without them it asks the " +
		"broker about the policy in use, which needs `port49 login` first. Asking about someone else there needs the " +
		"explain_others right.",
	"policy test": "It also fails on problems no test covers, such as a device port49d would refuse, a deny rule " +
		"that an earlier permit hides, or a policy where nobody holds the revoke_others right. It reads no secret. Run it in CI on every policy change. " +
		"It also fails when a word of a `permit` or `deny` rule, or a value that picks devices or groups, has a letter of another alphabet that looks like an " +
		"ASCII one (a name written only in such letters prints a notice and passes), and when the file holds a character nobody can see, or one that reverses text or hides a line break. Type the word again.",
	"policy replay": "Each command is decided by the rules the log recorded with it, so this finds a changed or " +
		"damaged log, or a port49 version that decides differently. To see what a policy edit changes, use " +
		"`port49 policy diff`.\n\n" +
		"Give --policy and --inventory only when a record can't be checked because the log hides part of it. They must " +
		"be the files that were in use then.",
	"policy diff": "It fails on new access that no test in the new policy expects. Run it in CI on every policy change.\n\n" +
		"It also fails if many devices would get another TACACS+ key, because their logins fail until you change the devices. If " +
		"that is planned, it prints the line to add to the policy. " +
		"It also fails when the new file holds a character that `port49 policy test` fails on.",
	"inventory diff": "Give two files with --old and --new, or use --service to compare an older published inventory with the current " +
		"one. With --service it waits up to 1 minute for an answer.",
	"inventory sync": "It goes through your agent and a broker, so run `port49 login` first. It needs the right sync_inventory in your policy, " +
		"and an approval needs a touch of your security key. It waits up to 6 minutes. " +
		"On the service's own host, root can use `port49-inventory sync`.\n\n" +
		"If many devices disappear from your source of truth, or would get another TACACS+ key or address, or move between TCP and TLS, the " +
		"service keeps them as they were and prints an ID. Look at the devices with --dry-run, and approve them with --approve and the ID.",
	"inventory export": "The other commands can then use the file as --inventory. Nothing is written if the " +
		"signature doesn't match --verify-key.",
	"grants remove": "By default this changes nothing: it prints the new policy. It removes every grant that names " +
		"the subject, the subject itself and its tests. Access already in use goes on until port49d loads the new " +
		"policy, so use `port49 revoke` to end it now.",
	"platform upgrade": "Without --write it changes nothing. Read the report first: a new set can change which " +
		"commands are allowed, or stop port49d from serving a device.",
	"devices check-config": "It reads the file and never contacts the device. Passwords and keys in the file are " +
		"hidden in what it prints.",
	"devices capabilities": "It reads the log and never contacts a device.",
	"keys status":          "Needs port49 login first, and the read_key_status right. port49d stores the key each device used, so a device counts after its next login. Times can be 10 minutes behind. Read this before you remove an old version: a device that still uses it would lose port49 and fall back to its local login. With log files it reads those and needs no broker. Use that when the broker is down, after a restart of a port49d without etcd, or for several regions.",
	"keys show":            "It never prints the key itself.",
	"hwkey setup": "It changes nothing on the security key. If something is missing there, it prints the ykman " +
		"commands that add it. It writes sign_in_key and touch_key to your config file only when every check passes, " +
		"and asks before it replaces a key already there.",
	"revoke": "Needs `port49 login` first. --mine needs no right. Ending someone else's access needs revoke_others, " +
		"--undo needs undo_revocations, and --list needs either. Every change except --mine also needs a press of " +
		"your security key.\n\n" +
		"Revoking someone else's principal, or any certificate, locks it out until someone undoes it. Naming your own " +
		"principal only ends your sessions, as --mine does: to lock your own account, ask someone else who has " +
		"revoke_others. The other forms end sessions, and the person can sign in again.\n\n" +
		"port49 can't close a session on a device. It refuses the next command, but a device that asks port49 only at " +
		"login, such as Junos, lets the session go on. The output lists those sessions. Close them on the device.\n\n" +
		"If every broker is down, use `port49-broker revoke --offline` on the broker's host.",
	"directory forget": "Use it when someone's directory entry was deleted and made again, so port49 refuses the new " +
		"one. First confirm that the new entry is the same person: the next sign-in ties the name to whatever entry " +
		"the directory returns. Needs the forget_principal right and a press of your security key.",
	"directory reset-second-factor": "Their old authenticator stops working at once. Until they set up a new one, or " +
		"the time the broker allows (reopen_for) ends, their password alone is enough to do it, so confirm who is " +
		"asking first. If they haven't set one up by then, run this again. It doesn't end a certificate from an earlier " +
		"sign-in, which works until it ends, 12 hours after the sign-in by default: if someone else may have the authenticator, run `port49 revoke` for " +
		"the person first. Needs the reset_second_factor right and a press of your security key.",
	"directory unlock": "Needs the unlock_sign_in right and a press of your security key.",
	"directory import-enrollments": "It replaces every second factor the broker holds with those in the export. Make an export on " +
		"the broker's host with `port49-broker export-enrollments` (or `port49d export-enrollments`, if port49d runs " +
		"the broker). Needs the import_enrollments right and a press of your security key.",
}

// commandExamples is one command line a person would type. The names are made up.
var commandExamples = map[string]string{
	"version":                       "port49 version",
	"login":                         "port49 login --oidc",
	"token":                         "port49 token --ttl 2m leaf1",
	"refresh":                       "port49 refresh",
	"logout":                        "port49 logout",
	"identity":                      "port49 identity",
	"ssh":                           "port49 ssh leaf1 -- show version",
	"workload token":                "port49 workload token --broker https://broker.example.com:8443 --broker-ca ca.pem \\\n  --cert backup.pem --key backup-key.pem --out ~/tokens.tsv leaf1 leaf2",
	"workload identity":             "port49 workload identity --broker https://broker.example.com:8443 --broker-ca ca.pem \\\n  --cert backup.pem --key backup-key.pem",
	"explain":                       "port49 explain --policy policy.yaml --inventory inventory.yaml \\\n  --principal user:alice@example.com --device leaf1 --command \"show version\"",
	"policy test":                   "port49 policy test --policy policy.yaml --inventory inventory.yaml",
	"policy replay":                 "port49 policy replay decisions.jsonl",
	"policy diff":                   "port49 policy diff --old policy.yaml --new policy-new.yaml --inventory inventory.yaml",
	"inventory diff":                "port49 inventory diff --policy policy.yaml --old inventory.yaml --new inventory-new.yaml",
	"inventory sync":                "port49 inventory sync --dry-run",
	"inventory export":              "port49 inventory export --service https://port49-inventory.example.com:8445 \\\n  --ca ca.pem --cert alice.pem --key alice-key.pem \\\n  --verify-key signing.pub --out inventory.yaml",
	"access review":                 "port49 access review --policy policy.yaml --inventory inventory.yaml --subject netops",
	"grants remove":                 "port49 grants remove --policy policy.yaml --inventory inventory.yaml \\\n  --subject backup-job > policy-new.yaml",
	"platform list":                 "port49 platform list",
	"platform show":                 "port49 platform show arista_eos",
	"platform export":               "port49 platform export arista_eos > arista_eos.yaml",
	"platform upgrade":              "port49 platform upgrade --policy policy.yaml --inventory inventory.yaml --to 1.4.0",
	"devices check-config":          "port49 devices check-config --policy policy.yaml --inventory inventory.yaml \\\n  --device leaf1 leaf1.conf",
	"devices capabilities":          "port49 devices capabilities --policy policy.yaml --inventory inventory.yaml \\\n  --since 168h decisions.jsonl",
	"keys status":                   "port49 keys status",
	"keys show":                     "port49 keys show --policy policy.yaml --inventory inventory.yaml leaf1",
	"hwkey setup":                   "port49 hwkey setup",
	"hwkey status":                  "port49 hwkey status",
	"revoke":                        "port49 revoke --principal user:alice@example.com\nport49 revoke --undo --principal user:alice@example.com\nport49 revoke --undo --unknown-kind KIND --unknown-key KEY",
	"directory forget":              "port49 directory forget user:alice@example.com",
	"directory reset-second-factor": "port49 directory reset-second-factor user:alice@example.com",
	"directory unlock":              "port49 directory unlock user:alice@example.com",
	"directory import-enrollments":  "port49 directory import-enrollments < enrollments.sealed",
}

// commandExits is the exit codes the code defines for a command, where a script needs them. The
// longer tables are in docs/site/_snippets/client-output.md, the end of the client's page.
var commandExits = map[string]string{
	"logout":               "0 you are signed out, or nobody was signed in; 1 the agent or a file could not be stopped or deleted; 2 the flags or the config file are wrong.",
	"login":                "0 signed in, or the running agent's session was refreshed; 1 not signed in; 2 the flags or the config file are wrong.",
	"token":                "0 the token was printed; 1 there is no token; 2 the flags are wrong.",
	"ssh":                  "ssh's own status; 255 the connection failed; 1 port49 stopped before it ran ssh; 2 the flags or the device name are wrong.",
	"workload token":       "0 every device has a token; 1 some have one and some don't; 2 the flags or a file they name are wrong; 75 the broker did not answer in time, or the output could not be written, so try again; tokens it already got are still written if they can be; 77 no device has a token, and running it again won't help.",
	"explain":              "0 there is an answer, whether it is permit or deny; 1 there is none; 2 the flags are wrong.",
	"policy test":          "0 no problem; 1 a problem, or the policy does not load; 2 the flags are wrong.",
	"policy replay":        "0 every record agrees; 1 one does not, or the log can't be read; 2 the flags are wrong.",
	"policy diff":          "0 nothing needs a test or a fix; 1 something does, or a file does not load; 2 the flags are wrong.",
	"inventory sync":       "0 the service published a new inventory, or found nothing changed; 1 it did neither, or did not answer, or a dry run shows changes it would hold back; 2 the flags are wrong; 3 as 0, but without an answer from every source.",
	"devices check-config": "0 no problem found; 1 a problem, or a file can't be read; 2 the flags are wrong, or port49 has no checks for the platform.",
	"devices capabilities": "0 no contradiction; 1 a contradiction or a possible one, or a file can't be read; 2 the flags are wrong.",
	"hwkey setup":          "0 ready, and your config file names the keys; 1 something is left for you to do; 2 an error.",
	"hwkey status":         "0 ready; 1 something is left for you to do; 2 an error.",
	"revoke":               "0 done; 1 refused, or it is not known whether it ran; 2 the flags are wrong; 3 the revocation holds but a step failed, so run it again.",
}
