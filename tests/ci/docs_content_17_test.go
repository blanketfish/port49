package ci

// Task 17: backup and restore. Each string is a fact the page owes the person reading it mid-restore.
func init() {
	mustSay["install/backups.md"] = append(mustSay["install/backups.md"],
		"export-enrollments",
		"encryption-key.md#backups-and-exports-need-every-key-that-sealed-their-records",
		"never beside the snapshots",
		"What warns you when a backup fails",
		"restores.md#what-each-backup-holds",
	)
	// What each backed-up file is for moved to agents/restores.md.
	mustSay["agents/restores.md"] = append(mustSay["agents/restores.md"],
		"restore.json",
		"marks.json",
		"witness.json",
		"enrollments.json",
		"issuing-ca.key",
		"init-enrollments",
		"directory holding [`broker.revocations_file`]",
		"the key current at export time",
	)
	// The restore steps moved to operate/servers/restore.md, and why a restored token is refused to agents/restores.md.
	mustSay["operate/servers/restore.md"] = append(mustSay["operate/servers/restore.md"],
		"port49 directory import-enrollments",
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
	)
	mustSay["agents/restores.md"] = append(mustSay["agents/restores.md"],
		"token_spent",
		"restart every port49d only after",
		"port49_redemption_restored_refused_total",
		"L35-restore-arista_eos.md",
	)
	mustSay["install/velero.md"] = append(mustSay["install/velero.md"],
		"examples/velero/README.md#restore", "L89-kind.md",
		"Whoever reads the bucket gets every key", "brings back access that you revoked",
		"README.md:velero_hostpath\"", "README.md:velero_claims\"",
	)
	// The lines and metrics a restore leaves moved to the log-lines page with their entry.
	mustSay["reference/log-lines.md"] = append(mustSay["reference/log-lines.md"],
		"port49_redemption_restore_unjudged", "port49_store_restore_detected",
		"the session store was restored from a snapshot", "port49_broker_minting_paused", "Don't delete `restore.json`",
	)
	mustSay["agents/reference/log-lines.md"] = append(mustSay["agents/reference/log-lines.md"],
		"port49_store_restore_detected_timestamp_seconds", "port49_redemption_restored_refused_total",
	)
}
