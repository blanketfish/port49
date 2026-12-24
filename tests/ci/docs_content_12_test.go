package ci

// Task 12: the Concepts pages. Each string is a fact the page owes its reader.
func init() {
	mustSay["start/how-a-login-works.md"] = []string{
		"port49 gives people and workloads their own identity on network devices that only speak TACACS+.",
		"Two things follow from how a login works.",
	}
	mustSay["reference/words-we-use.md"] = []string{"## Glossary {#glossary}"}
	mustSay["start/background/tokens-and-sessions.md"] = []string{
		"receipt_idle_ttl", "receipt_max_age", "token_spent", "(nas, username)",
		"## The session", "**Logging in again joins it.**", "**It belongs to one principal.**",
		"session.replaced_ctx_id", "never from anything the device sends",
	}
	mustSay["start/background/revocation.md"] = []string{"port49 revoke", "credential_revoked"}
	mustSay["start/background/identities.md"] = []string{"trust_domain_unresolved"}
}
