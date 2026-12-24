package ci

// Task 13: Install, clients and versions. Each string is a fact the page owes its reader.
func init() {
	mustSay["install/index.md"] = append(mustSay["install/index.md"],
		"externalTrafficPolicy: Local", "port49-broker", "Nothing warns about the etcd members'",
	)
	// The memory-store steps are on the trial page.
	mustSay["start/try-it.md"] = append(mustSay["start/try-it.md"],
		"init-revocations",
		"`broker.revocations_file` itself",
	)
	mustSay["reference/versions.md"] = append(mustSay["reference/versions.md"],
		"v0.1.0", "1.0.0", "--version",
		"| `v0.1.0` | The beta. |",
		"| `1.0.0` | The compatibility promise.",
	)
	mustSay["use/install-client.md"] = append(mustSay["use/install-client.md"],
		"0755", "setgid",
		"with mode `0755`, owned by root, with no setgid bit and no file capabilities",
		"--module", "libykcs11",
		"No path is probed.",
		"the libykcs11.dylib of your yubico-piv-tool install",
	)
}
