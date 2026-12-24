package ci

// Task 19: policy, roles and grants, revocation. Each string is a fact the page owes the operator.
func init() {
	// A typing mistake in the break-glass password shows only in an emergency, so every platform page says to test it.
	mustSay["install/device/index.md"] = append(mustSay["install/device/index.md"], "Test break-glass on each platform before you need it")
	for _, p := range []string{"arista-eos", "cisco-ios-xe", "cisco-ios-xr", "cisco-nx-os", "juniper-junos", "nokia-sr-linux"} {
		mustSay["install/device/"+p+".md"] = append(mustSay["install/device/"+p+".md"], "test that it gets you in when port49d is stopped, before you need it")
	}
	mustSay["operate/policy/examples.md"] = append(mustSay["operate/policy/examples.md"],
		"Don't deny `show running-config **` instead", "Be in one of the groups before you use it", "Add this to the policy you have",
	)
	mustSay["operate/policy/roles-scopes-grants.md"] = append(mustSay["operate/policy/roles-scopes-grants.md"],
		"on_missing: exclude", "on_missing: include", "Denies on Junos", "In a scope that blocks something, nobody notices", "security_log: false",
	)
	mustSay["operate/policy/test-and-review.md"] = append(mustSay["operate/policy/test-and-review.md"],
		"acknowledge:", "reason: no_permit_dominates_deny", "per_login_mfa_weakened", "new `group:` or `machine_group:` subject",
		"A passing diff still needs a reader",
	)
	mustSay["operate/policy/platform-sets.md"] = append(mustSay["operate/policy/platform-sets.md"],
		"don't just change the number", "agents/platform-sets-junos.md",
	)
	mustSay["agents/policy.md"] = append(mustSay["agents/policy.md"],
		"deny_scope_unlogged", "no match key", "acknowledge_stale", "is refused at load, whatever its roles carry",
	)
	mustSay["agents/platform-sets-junos.md"] = append(mustSay["agents/platform-sets-junos.md"],
		"rpc_entry_denies", "view-configuration", "First the login classes on every device, then the policy",
	)
	mustSay["install/second-factor-per-login.md"] = append(mustSay["install/second-factor-per-login.md"],
		"per_login_mfa_weakened", "new or changed", "core_access", "Do not put the requirement on an `on_missing: exclude` scope",
	)
	mustSay["operate/people/revoke.md"] = append(mustSay["operate/people/revoke.md"],
		"--cert-serial", "reference/commands/port49.md#exit-codes-revoke",
	)
	mustSay["install/sign-in/client-certificate.md"] = append(mustSay["install/sign-in/client-certificate.md"],
		"certificate_status_unavailable", "issuer_file", "disabled: true", "admitted with its revocation status unchecked",
	)
}
