| What port49 says | Code at the end of the line |
|---|---|
| The policy gives you no access to this device. Check the name. If you should have access, ask whoever manages the port49 policy. | `no_grants_matched` |
| port49 does not serve this device right now. Ask whoever runs port49. | `device_unknown` |
| port49 refuses logins to this device because the policy doesn't work on it. Ask whoever runs port49. | `device_quarantined` |
| port49 has no device user name for your sign-in. Ask whoever runs port49. | `identity_unmapped` |
| The access the policy gives you can't be combined on this device. Ask whoever manages the port49 policy. | `composition_refused` |
| You have too many unused tokens for this device. Use one you still have, or wait: they expire within 15 minutes. | `candidate_cap_reached` |
| Your sign-in is too old for this device. Run `port49 refresh`. If that is refused, run `port49 login`. | `session_expired` |
| port49 could not reach its store in time. Try again in a minute. If it keeps happening, tell whoever runs port49. | `store_unavailable` |
| This device asks for a second factor that port49 can't check. Ask whoever runs port49. | `per_login_mfa_unavailable` |

Each code has two texts. This one is what you are told. The other is what it means to whoever runs port49, and is in the [reason codes](../reference/reason-codes.md).
