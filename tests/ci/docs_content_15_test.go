package ci

// Task 15: the stores and RFC 9887 pages. Each string is a fact the page owes its reader.
func init() {
	mustSay["operate/stores.md"] = append(mustSay["operate/stores.md"],
		"port49d store-status", "port49-broker store-status", "port49 directory forget", "--bump-revision",
		"logouts pending",
	)
	// The outage sections moved from operate/stores.md to operate/store-outages.md.
	mustSay["operate/store-outages.md"] = append(mustSay["operate/store-outages.md"],
		"port49_store_directory_reachable", "/readyz", "staleness_ceiling",
	)
	mustSay["operate/tls.md"] = append(mustSay["operate/tls.md"],
		"tls_name_clash", "identity_mismatch", "tls mutual-authentication certificate-id",
		"no_client_certificate", "ignoring(component)", "listen: none", "reference/decision-log.md#tls_outcome",
		"Unmeasured",
	)
}
