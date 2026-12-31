package ci

// Task 16: the secrets and key-rotation pages. Each string is a fact the page owes its reader.
func init() {
	mustSay["install/secret-managers.md"] = append(mustSay["install/secret-managers.md"],
		"subPath", "agent-run-as-same-user", "defaultMode", "fsGroup",
		"L82-kind.md", "L83-kind.md",
	)
	mustSay["install/secret-managers.md"] = append(mustSay["install/secret-managers.md"],
		"ssl-cert", "key_secret_refs", "env_prefix", "file_dir", "secret_ref", "port49_key_secret_files_changed",
	)
	// The key-rotation page was split by what the reader rotates; each fact moved with its section.
	mustSay["operate/keys/device-key.md"] = append(mustSay["operate/keys/device-key.md"],
		"port49_key_secret_files_changed", "every 30 seconds", "port49 keys status",
	)
	// What port49d does with a key version in every case, and what the directory pins wait for, are on the agent page.
	mustSay["agents/operate.md"] = append(mustSay["agents/operate.md"],
		"single_device", "port49_key_version_devices", "held_refused",
		"port49_directory_entries_unreadable", "finish step 2 promptly", "Begin one only after the last one's step 3",
	)
	mustSay["operate/keys/encryption-key.md"] = append(mustSay["operate/keys/encryption-key.md"],
		"encryption.previous", "Always give a new key a new id", "reference/config/port49d.md",
	)
	mustSay["operate/keys/encryption-key.md"] = append(mustSay["operate/keys/encryption-key.md"],
		"port49_directory_entries_under_previous_key",
		"port49_directory_entries_reencrypt_last_complete_timestamp_seconds",
		"port49_store_upkeep_held", "Finish one rotation, step 3 too, before you begin another",
	)
	mustSay["operate/keys/issuing-ca.md"] = append(mustSay["operate/keys/issuing-ca.md"],
		"init-issuing-ca", "rotate-issuing-ca", "forget-issuing-ca", "issuance: this broker's issuing CA",
	)
	// The pin re-seal lines and the forget steps moved to the log-lines page with their entry.
	// What to do is on the page for people, and every line of the pass on the complete one.
	mustSay["reference/log-lines.md"] = append(mustSay["reference/log-lines.md"],
		"encryption.previous", "port49_directory_entries_under_previous_key", "port49 directory forget", "forget_principal",
		"does not match its seal",
	)
	mustSay["agents/reference/log-lines.md"] = append(mustSay["agents/reference/log-lines.md"],
		"ErrUnknownKey", "record=\"membership\"", "port49 directory forget", "forget_principal", "no offline forget",
		"the re-seal of pins stopped", "ran out of its <budget> budget", "could not be written under the current key",
		"the first 20 in sorted order", "does not match its seal",
	)
}
