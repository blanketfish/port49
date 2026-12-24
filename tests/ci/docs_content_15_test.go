package ci

// Task 15: the stores and RFC 9887 pages. Each string is a fact the page owes its reader.
func init() {
	mustSay["operate/people/recreated-directory-entry.md"] = append(mustSay["operate/people/recreated-directory-entry.md"],
		"port49 directory forget", "--bump-revision",
	)
	mustSay["operate/check-health.md"] = append(mustSay["operate/check-health.md"],
		"port49d store-status", "port49-broker store-status", "logouts pending",
	)
	// The outage sections are on fix/etcd.md.
	mustSay["fix/etcd.md"] = append(mustSay["fix/etcd.md"],
		"port49_store_directory_reachable", "/readyz", "staleness_ceiling",
	)
	mustSay["install/tls.md"] = append(mustSay["install/tls.md"],
		"tls_name_clash", "identity_mismatch", "tls mutual-authentication certificate-id",
		"no_client_certificate", "ignoring(component)", "listen: none", "reference/decision-log.md#tls_outcome",
		"We don't know whether these three check",
	)
	// The "Change the policy or the inventory" sections left the three upgrade guides for this page.
	mustSay["operate/policy/put-in-place.md"] = append(mustSay["operate/policy/put-in-place.md"],
		"sha256sum ", "grep -E 'policy (and inventory )?reload|is the policy in force again'",
		"reference/alerts.md#port49_policy_file_refused", "Never restart port49d", "NetBox or",
	)
	// The platform table and its warning are on the agent page of the device list. A person sets the port, and needs neither.
	mustSay["agents/inventory.md"] = append(mustSay["agents/inventory.md"],
		"A device may still send a plain header", "| IOS XE | 6049 |", "lab-register.md#l73",
	)
	mustSay["operate/devices/move-to-tls.md"] = append(mustSay["operate/devices/move-to-tls.md"],
		"**set its port to 300**", "agents/inventory.md#tls",
	)
}
