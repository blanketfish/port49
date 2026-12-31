package ci

// Task 20: identity providers, workloads and inventory. Each string is a fact the page owes the operator.
func init() {
	mustSay["install/sign-in/oidc.md"] = append(mustSay["install/sign-in/oidc.md"],
		"We have tested Keycloak only", "**Front channel logout** off", "`auth_time`", "scopes: [profile]", "`preferred_username` is a bare",
		"Run `port49 revoke` for everyone who leaves", "The name decides who a person is",
	)
	mustSay["install/sign-in/client-certificate.md"] = append(mustSay["install/sign-in/client-certificate.md"],
		"The wrong choice refuses everyone", "name the root's list too", "A list that runs out locks everyone out", "port49_broker_crl_next_update_passed",
	)
	mustSay["install/sign-in/groups.md"] = append(mustSay["install/sign-in/groups.md"],
		"Do this before the restart", "nested_groups", "userAccountControl", "Whoever can write these fields can become someone else",
		`outcome="refused"`,
	)
	mustSay["install/sign-in/directory-password.md"] = append(mustSay["install/sign-in/directory-password.md"],
		"enrollment_closed", "the password alone is enough", "**Wrong passwords.**", "reset-second-factor --all",
	)
	mustSay["install/admin-access.md"] = append(mustSay["install/admin-access.md"],
		"revoke_others", "undo_revocations", "Choose at least two port49 admins", "group: ", "principal: [", "If your directory is down",
	)
	mustSay["install/script-identities.md"] = append(mustSay["install/script-identities.md"],
		"workload_group", "step-ca", "step-ca-workload.tpl", "Use a separate CA", "wWWHomePage",
	)
	mustSay["agents/sign-in.md"] = append(mustSay["agents/sign-in.md"],
		"POST /v1/certificate", "idp_mfa", "`sid`", "trust_domain_unresolved", "jwks_max_age",
		"certificate_lifetime", "`sub`", "port49 revoke --undo",
		"certificate_status_unavailable", "issuer_file", "disabled: true", "admitted with its revocation status unchecked",
		"identity_unmapped", "multi-valued", "X509:<I>", "nested_groups", "enrollment_closed", "new_entries_for",
		"systemctl reload port49-broker", "kill -s HUP", "attestationRootsConfigMap",
		"per_login_mfa_weakened", "new or changed", "Do not put the", "requirement on an `on_missing: exclude` scope",
		"workload_group:", "identity_ambiguous", "port49 directory forget", "directory_unavailable", "spiffe_id",
		"tls_name_clash", "identity_mismatch", "ignoring(component)", "reference/decision-log.md#tls_outcome",
		"We don't know whether Junos, NX-OS and XRd check",
	)
	mustSay["install/devices/index.md"] = append(mustSay["install/devices/index.md"], "inventory.service")
	mustSay["troubleshoot/devices-left-out.md"] = append(mustSay["troubleshoot/devices-left-out.md"], "device_quarantined")
	mustSay["start/background/identities.md"] = append(mustSay["start/background/identities.md"], "quarantine")
	mustSay["operate/devices/remove-many.md"] = append(mustSay["operate/devices/remove-many.md"], "max_removed_percent")
	mustSay["operate/devices/start-a-sync.md"] = append(mustSay["operate/devices/start-a-sync.md"], "`interval`")
	mustSay["install/devices/what-the-sync-reads.md"] = append(mustSay["install/devices/what-the-sync-reads.md"], "HTTPS_PROXY")
	mustSay["install/devices/file.md"] = append(mustSay["install/devices/file.md"], "unadmitted_source")

}
