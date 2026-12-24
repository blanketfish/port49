package ci

// Task 20: identity providers, workloads and inventory. Each string is a fact the page owes the operator.
func init() {
	mustSay["install/sign-in/oidc.md"] = append(mustSay["install/sign-in/oidc.md"],
		"POST /v1/certificate", "idp_mfa", "`sid`", "trust_domain_unresolved", "jwks_max_age",
		"certificate_lifetime", "`sub`", "port49 revoke --lift",
	)
	mustSay["install/sign-in/groups.md"] = append(mustSay["install/sign-in/groups.md"],
		"identity_unmapped", "multi-valued", "X509:<I>", "nested_groups",
	)
	mustSay["install/sign-in/directory-password.md"] = append(mustSay["install/sign-in/directory-password.md"],
		"enrollment_closed", "new_entries_for",
	)
	mustSay["install/admin-access.md"] = append(mustSay["install/admin-access.md"],
		"attestation_roots_file", "revoke_others", "lift_revocations", "`identity:`", "`group:`",
		"systemctl reload port49-broker", "kill -s HUP", "attestationRootsConfigMap",
	)
	mustSay["install/scripts-and-services.md"] = append(mustSay["install/scripts-and-services.md"],
		"machine_group:", "step-ca", "step-ca-workload.tpl", "identity_ambiguous", "port49 directory forget",
		"directory_unavailable", "spiffe_id",
	)
	mustSay["install/devices/index.md"] = append(mustSay["install/devices/index.md"], "inventory.service")
	mustSay["fix/devices-left-out.md"] = append(mustSay["fix/devices-left-out.md"], "device_quarantined")
	mustSay["start/background/identities.md"] = append(mustSay["start/background/identities.md"], "quarantine")
	mustSay["operate/devices/remove-many.md"] = append(mustSay["operate/devices/remove-many.md"], "max_removed_percent")
	mustSay["operate/devices/start-a-sync.md"] = append(mustSay["operate/devices/start-a-sync.md"], "`interval`")
	mustSay["install/devices/what-the-sync-reads.md"] = append(mustSay["install/devices/what-the-sync-reads.md"], "HTTPS_PROXY")
	mustSay["install/devices/file.md"] = append(mustSay["install/devices/file.md"], "unadmitted_source")

}
