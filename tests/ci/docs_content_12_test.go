package ci

// Task 12: the Concepts pages. Each string is a fact the page owes its reader.
func init() {
	mustSay["start/how-a-login-works.md"] = []string{
		"Devices still refuse break-glass", "Not every device asks about each command",
	}
	mustSay["reference/words-we-use.md"] = []string{"## Glossary {#glossary}"}
	mustSay["start/background/tokens-and-sessions.md"] = []string{
		"receipt_idle_ttl", "receipt_max_age", "token_spent", "## The session", "A second login joins the first.",
		"never from anything the\n  device sends", "can't close a session",
	}
	// Every case behind those two pages is for agents.
	mustSay["agents/stores.md"] = []string{
		"(nas, username)", "**Logging in again joins it.**", "**It belongs to one principal.**", "session.replaced_ctx_id",
	}
	mustSay["start/background/revocation.md"] = []string{"port49 revoke", "credential_revoked", "an open session goes on",
		"revoke --mine` is not enough"}
	mustSay["start/background/identities.md"] = []string{"trust_domain_unresolved", "**Wrong passwords.**", "The broker won't start if one signed the other"}
}
