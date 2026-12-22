package ci

// Task 17: backup and restore. Each string is a fact the page owes the person reading it mid-restore.
func init() {
	mustSay["install/backups-and-monitoring.md"] = append(mustSay["install/backups-and-monitoring.md"],
		"restore.json",
		"marks.json",
		"witness.json",
		"enrollments.json",
		"issuing-ca.key",
		"revocations_file",
		"init-enrollments",
		"export-enrollments",
		"key-rotation-encryption-waits.md",
		"directory holding [`broker.revocations_file`]",
		"the key current at export time",
	)
	// The restore steps moved to operate/restore.md, and why a restored token is refused to how-it-works/restore.md.
	mustSay["operate/restore.md"] = append(mustSay["operate/restore.md"],
		"port49 directory import",
		"restore-unspent",
		"export-enrollments",
		"!!! warning \"Unmeasured\"",
		"--bump-revision",
		"every unspent token is purged",
		"etcdutl snapshot restore",
		"--mark-compacted",
		"revoke-offline.sh",
		"no bundle has been judged on this keyspace",
		"on every broker host** before any broker starts",
		"suspend every GitOps controller",
		"restart every port49d only after",
	)
	mustSay["how-it-works/restore.md"] = append(mustSay["how-it-works/restore.md"],
		"token_spent",
		"port49_redemption_restored_refused_total",
		"L35-restore-arista_eos.md",
	)
	mustSay["operate/helm/velero.md"] = append(mustSay["operate/helm/velero.md"],
		"--8<-- \"deploy/helm/port49/examples/velero/README.md", "L89-kind.md",
	)
	// The lines and metrics a restore leaves moved to the log-lines page with their entry.
	mustSay["fix/log-lines.md"] = append(mustSay["fix/log-lines.md"],
		"port49_redemption_restore_unjudged", "port49_store_restore_detected",
		"port49_store_restore_detected_timestamp_seconds", "the session store was restored from a snapshot",
		"port49_broker_mint_gate_closed",
	)
}
