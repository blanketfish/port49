package ci

// Task 15: the stores and RFC 9887 pages. Each string is a fact the page owes its reader.
func init() {
	mustSay["operate/stores.md"] = append(mustSay["operate/stores.md"],
		"port49 directory forget", "--bump-revision",
	)
	mustSay["operate/check-health.md"] = append(mustSay["operate/check-health.md"],
		"port49d store-status", "port49-broker store-status", "logouts pending",
	)
	// The outage sections moved from operate/stores.md to fix/etcd.md.
	mustSay["fix/etcd.md"] = append(mustSay["fix/etcd.md"],
		"port49_store_directory_reachable", "/readyz", "staleness_ceiling",
	)
	mustSay["operate/tls.md"] = append(mustSay["operate/tls.md"],
		"tls_name_clash", "identity_mismatch", "tls mutual-authentication certificate-id",
		"no_client_certificate", "ignoring(component)", "listen: none", "reference/decision-log.md#tls_outcome",
		"We don't know whether these three check",
	)
}
