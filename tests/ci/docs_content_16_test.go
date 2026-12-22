package ci

// Task 16: the secrets and key-rotation pages. Each string is a fact the page owes its reader.
func init() {
	mustSay["install/secret-managers.md"] = append(mustSay["install/secret-managers.md"],
		"subPath", "agent-run-as-same-user", "defaultMode", "fsGroup",
		"L82-kind.md", "L83-kind.md",
	)
	mustSay["how-it-works/secret-files.md"] = append(mustSay["how-it-works/secret-files.md"],
		"ssl-cert", "key_secret_refs", "env_prefix", "file_dir", "secret_ref", "port49_key_secret_files_changed",
	)
	// The key-rotation page was split by what the reader rotates; each fact moved with its section.
	mustSay["admin/key-rotation-device-keys.md"] = append(mustSay["admin/key-rotation-device-keys.md"],
		"port49_key_secret_files_changed", "every 30 seconds",
	)
	mustSay["admin/key-rotation-retire.md"] = append(mustSay["admin/key-rotation-retire.md"],
		"single_device", "port49 keys status", "port49_key_version_devices", "held_refused",
	)
	mustSay["admin/key-rotation-encryption.md"] = append(mustSay["admin/key-rotation-encryption.md"],
		"encryption.previous", "Always give a new key a new id", "reference/config/port49d.md",
	)
	mustSay["admin/key-rotation-encryption-waits.md"] = append(mustSay["admin/key-rotation-encryption-waits.md"],
		"port49_directory_pins_sealed_previous", "port49_directory_pins_unopenable",
		"port49_directory_pins_reseal_last_complete_timestamp_seconds",
		"finish step 2 promptly", "port49_store_keyspace_held", "Rotating again",
	)
	mustSay["admin/key-rotation-issuing-ca.md"] = append(mustSay["admin/key-rotation-issuing-ca.md"],
		"init-issuer", "rotate-issuer", "forget-issuer", "issuance: this broker's issuing CA",
	)
	// The pin re-seal lines and the forget steps moved to the log-lines page with their entry.
	mustSay["fix/log-lines.md"] = append(mustSay["fix/log-lines.md"],
		"ErrUnknownKey", "record=\"membership\"", "port49 directory forget", "forget_principals", "no offline forget",
		"the re-seal of pins stopped", "ran out of its <budget> budget", "could not be written under the current key",
		"the first 20 in sorted order", "does not match its seal",
	)
}
