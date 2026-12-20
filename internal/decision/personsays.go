package decision

// PersonSay is what a person is told when port49 refuses a device, in place of the bare code: what happened and what to do.
type PersonSay struct {
	Reason Reason
	Says   string
}

// personSays is the sentence for each refusal that `port49 token` and `port49 ssh` can show. The sentence gives away no more
// than the bare code: a device the policy does not know and one the person has no grant on both get no_grants_matched, and the
// sentences that follow a matched grant say nothing about the inventory. per_login_mfa_required has its own flow (the person is
// asked for the second factor) and is not here. reason_codes.yaml is the operator's text for the same codes.
var personSays = []PersonSay{
	{NoGrantsMatched, "The policy gives you no access to this device. Check the name. If you should have access, ask whoever manages the port49 policy."},
	{DeviceUnknown, "port49 does not serve this device right now. Ask whoever runs port49."},
	{DeviceQuarantined, "port49 refuses logins to this device because the policy doesn't work on it. Ask whoever runs port49."},
	{IdentityUnmapped, "port49 has no device user name for your sign-in. Ask whoever runs port49."},
	{CompositionRefused, "The access the policy gives you can't be combined on this device. Ask whoever manages the port49 policy."},
	{CandidateCapReached, "You have too many unused tokens for this device. Use one you still have, or wait: they expire within 15 minutes."},
	{SessionExpired, "Your sign-in is too old for this device. Run `port49 refresh`. If that is refused, run `port49 login`."},
	{StoreUnavailable, "port49 could not reach its store in time. Try again in a minute. If it keeps happening, tell whoever runs port49."},
	{PerLoginMFAUnavailable, "This device asks for a second factor that port49 can't check. Ask whoever runs port49."},
}

// PersonSays is the sentence for r, and false for a code it has none for (a newer broker's): the caller then prints the
// bare line it always printed.
func PersonSays(r Reason) (string, bool) {
	for _, e := range personSays {
		if e.Reason == r {
			return e.Says, true
		}
	}
	return "", false
}

// PersonSaysTable is every sentence, in the order above, as a copy: the docs page is written from it.
func PersonSaysTable() []PersonSay { return append([]PersonSay(nil), personSays...) }
