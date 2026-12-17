package main

// commandPurposes is what each `port49` command is for, in one line. internal/docgen reads it, with
// the usage text and each command's flags, to write docs/site/reference/commands.md, so a command added
// to usage and not listed here fails `make docs` and TestEveryCommandHasAPurpose. The key is the command as
// usage spells it, without the leading `port49 `.
var commandPurposes = map[string]string{
	"version":                       "Print the version.",
	"login":                         "Sign in to the broker and start the agent that holds your session.",
	"token":                         "Mint a login token for one device through your agent.",
	"refresh":                       "Re-authenticate your session and extend the live sessions your policy still grants.",
	"identity":                      "Show who the broker takes you to be.",
	"ssh":                           "Mint a token and run your OpenSSH to a device with it.",
	"workload token":                "Mint tokens for devices as a workload, with no agent.",
	"workload identity":             "Show who the broker takes a workload to be.",
	"explain":                       "Show the decision for a device, a subject and a command, with its one reason.",
	"policy test":                   "Run a policy file's tests against an inventory.",
	"policy replay":                 "Replay decision log records against a policy and report any whose decision changes.",
	"policy diff":                   "Compare two versions of a policy and list the changes that need a review.",
	"inventory diff":                "Show what a change to the inventory does to the bundle, and whether port49d would load it.",
	"inventory sync":                "Ask the inventory service to sync now and say what it did.",
	"inventory export":              "Write the bundle the inventory service publishes as an inventory file.",
	"inventory keygen":              "Make the inventory service's signing key pair.",
	"access review":                 "List every grant one subject holds, for an access review.",
	"grants remove":                 "Remove a subject's grants from the policy file.",
	"platform list":                 "List the platforms, where each adapter comes from and how it was verified.",
	"platform show":                 "Print one platform's adapter.",
	"platform export":               "Write platform adapters as files, for an upstream pull request.",
	"platform upgrade":              "Report what moving to a newer platform set changes.",
	"devices check-config":          "Check a device's configuration file against what its platform needs.",
	"devices capabilities":          "Compare what each device declares with what it did, from decision logs.",
	"keys status":                   "Show each key's versions and their roles, from the policy and decision logs.",
	"keys show":                     "Show which key a device matches and which version to provision.",
	"hwkey setup":                   "Check the security key, then write issued_key and touch_key to the config.",
	"hwkey status":                  "Check the security key that hardware_key_touch needs, changing nothing.",
	"store status":                  "Show each store as a running port49d or port49-broker sees it.",
	"revoke":                        "Revoke a principal, a certificate, a session or a device login, lift a revocation, or list them.",
	"directory forget":              "Forget a principal's directory membership and the entry it is pinned to.",
	"directory reset-second-factor": "Let a person who lost their authenticator enroll again.",
	"directory unlock":              "Clear a person's failed directory password sign-ins.",
	"directory import":              "Restore the enrollment store from an export.",
}

// commandExits is the exit codes the code defines for a command, where its source states them. The
// longer tables are in docs/site/reference/client-commands.md, which the command reference links to.
var commandExits = map[string]string{
	"workload token":       "0 every device written; 1 some devices written and some not; 2 usage; 75 the broker did not answer by the deadline; 77 nothing was minted and a run again will not change that.",
	"inventory sync":       "0 the service published, or found nothing changed; 1 otherwise.",
	"hwkey setup":          "0 ready, or the keys written; 1 action needed; 2 an error.",
	"hwkey status":         "0 ready; 1 action needed; 2 an error.",
	"store status":         "0 every store answers; 3 a store does not answer; 1 the listener did not answer, or another status is running; 2 usage.",
	"devices capabilities": "1 a finding a cron job should page on: a contradiction between what a device declares and what it did.",
}
