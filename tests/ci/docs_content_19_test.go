package ci

// Task 19: policy, roles and grants, revocation. Each string is a fact the page owes the operator.
func init() {
	// A typing mistake in the break-glass password shows only in an emergency, so every platform page says to test it.
	mustSay["install/device/index.md"] = append(mustSay["install/device/index.md"], "Test break-glass on each platform before you need it")
	for _, p := range []string{"arista-eos", "cisco-ios-xe", "cisco-ios-xr", "cisco-nx-os", "juniper-junos", "nokia-sr-linux"} {
		// "test" starts a sentence on some of them.
		mustSay["install/device/"+p+".md"] = append(mustSay["install/device/"+p+".md"], "est that it gets you in")
	}
	mustSay["operate/policy/examples.md"] = append(mustSay["operate/policy/examples.md"],
		"Don't deny `show running-config **` instead", "Be in one of the groups before you use it", "Add this to the policy you have",
	)
	mustSay["operate/policy/roles-scopes-grants.md"] = append(mustSay["operate/policy/roles-scopes-grants.md"],
		"on_missing: exclude", "on_missing: include", "Denies on Junos", "or asks for a second factor, nobody notices", "security_log: false",
	)
	mustSay["operate/policy/test-and-review.md"] = append(mustSay["operate/policy/test-and-review.md"],
		"acknowledge:", "reason: no_rule_matched", "per_login_mfa_weakened", "new `group:` or `workload_group:` subject",
		"A passing diff still needs a reader",
	)
	mustSay["operate/policy/platform-sets.md"] = append(mustSay["operate/policy/platform-sets.md"],
		"don't just change the number", "install/device/juniper-junos.md#junos-classes-first",
	)
	mustSay["agents/policy.md"] = append(mustSay["agents/policy.md"],
		"deny_scope_unlogged", "no match key", "acknowledge_stale", "is refused at load, whatever its roles carry",
	)
	mustSay["install/device/juniper-junos.md"] = append(mustSay["install/device/juniper-junos.md"],
		"First the login classes on every device, then the policy",
	)
	mustSay["agents/platforms/juniper-junos.md"] = append(mustSay["agents/platforms/juniper-junos.md"],
		"rpc_entry_denies", "view-configuration", "are made for `p49-remote`",
	)
	mustSay["install/second-factor-per-login.md"] = append(mustSay["install/second-factor-per-login.md"],
		"Someone without the proof can't log in", "on_missing: include", "a device with no role also asks for a touch", "port49 refuses a grant on an `include` scope",
	)
	mustSay["operate/people/revoke.md"] = append(mustSay["operate/people/revoke.md"],
		"--cert-serial", "reference/commands/port49.md#exit-codes-revoke",
	)
	mustSay["install/sign-in/client-certificate.md"] = append(mustSay["install/sign-in/client-certificate.md"],
		"certificate_status_unavailable", "issuer_file", "disabled: true", "on_unavailable",
	)
}
