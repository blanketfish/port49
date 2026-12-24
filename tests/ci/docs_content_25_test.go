package ci

// Docs second pass, task 4: the reference pages and the contributor docs that became the one home of a topic.
// Each string is a fact the page owes its reader.
func init() {
	mustSay["reference/requirements.md"] = append(mustSay["reference/requirements.md"],
		"10 ms", "port49_token_clock_skew", "node_timex_sync_status == 0", "externalTrafficPolicy: Local", "etcd_disk_slow", "port49_accounting_spool_disk_slow",
		"3.4.24, 3.5.8 or 3.6", "## Clocks", "## etcd disk", "## Device source address",
	)
	mustSay["agents/reference/requirements.md"] = append(mustSay["agents/reference/requirements.md"],
		"load-beehive-gates.md", "lease_grace",
	)
	mustSay["_snippets/client-output.md"] = append(mustSay["_snippets/client-output.md"],
		"--json", "per_login_mfa_required", "broker_unavailable", "reason-codes.md",
		"- `255`:", "- `3`: the revocation is in force, but", "or it is not known", "port49 revoke --list",
	)
	mustSay["_snippets/client-output-full.md"] = append(mustSay["_snippets/client-output-full.md"],
		"- `255`: ssh's own failure",
		"- `3`: the revocation is in force but incomplete",
		"| `port49 hwkey` | 1 |",
		"revocation_unconfirmed", "store_unavailable",
	)
	mustSay["reference/health-checks.md"] = append(mustSay["reference/health-checks.md"],
		"--ready", "/healthz", "docker stack deploy", "service_healthy",
		"`retries` from 3 to 6",
	)
	mustSay["agents/reference/health-checks.md"] = append(mustSay["agents/reference/health-checks.md"], "start_timeout")
	mustSay["../deployment-design.md"] = append(mustSay["../deployment-design.md"],
		"ProtectSystem=true", "CAP_NET_BIND_SERVICE", "3770", "make systemd-smoke", "make compose-smoke",
		"make kind-smoke",
	)
}
