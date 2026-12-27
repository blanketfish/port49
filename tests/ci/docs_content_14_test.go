package ci

// Task 14: signing in, the agent and hardware keys. Each string is a fact the page owes its reader. The
// exit-code and --json rows of the old login page live in docs_content_25_test.go
// (_snippets/client-output.md, the end of the client's command page).
func init() {
	mustSay["use/log-in.md"] = append(mustSay["use/log-in.md"],
		"port49 login", "port49 ssh core-sw01", "no agent at", "`port49 ssh: core-sw01:`",
		"Check the new SSH host key before you remove the old one", "ssh-keygen -R", "They can end your access everywhere",
		"install -m 600",
	)
	mustSay["use/hardware-keys.md"] = append(mustSay["use/hardware-keys.md"],
		"port49 hwkey setup", "port49 hwkey status", "Take that file only from whoever runs port49", "install-client.md",
		"port49 never replaces a key", "you can't log in to it with a key kept in a file", "Too many wrong PINs lock the YubiKey",
		"Run `port49 login` to log in again", "Never lend them", "We've tested a YubiKey 5C Nano FIPS (firmware 5.4.3) and a YubiKey 5C NFC (firmware 5.8.0)",
	)
	// How the client behaves in detail, and what is measured on a hardware key.
	mustSay["agents/client.md"] = append(mustSay["agents/client.md"],
		"agent.log", "XDG_RUNTIME_DIR", "max_session_age", "`port49 ssh:`", "accept-new", "known_hosts",
		"roots: from broker", "roots: --roots", "!!! warning \"Unmeasured\"", "L60", "L63", "L91",
	)
}
