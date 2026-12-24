Every message behind each code is in the [complete entries](../../agents/reference/commands/port49.md#exit-codes-and-json).

### port49 token --json

Standard output is one JSON object, whether you get a token or not. It holds the tokens, so don't log it.

If it worked:

| Key | Meaning |
|---|---|
| `device`, `address`, `platform`, `username` | where to connect, and as whom |
| `verdict` | `permit` |
| `login` | the login token |
| `enable` | the enable token, with `--enable` only |
| `expires_at` | until when the token can be used to log in |
| `session_expires_at` | until when the session may last; absent if your roles say never |

If it didn't, the exit code is 1:

- The policy refused you: `verdict` is `deny`, and `reason` is one of the [reason codes](../reason-codes.md).
- Something else went wrong: `error` is one of these. `detail` says more in both cases.

| `error` | What to do |
|---|---|
| `no_agent`, `agent_too_old`, `session_over` | Run `port49 login`. |
| `credential_revoked` | Ask an admin: your access was revoked. |
| `revocation_running` | A revocation of yours is still running. Try again when it is done. |
| `per_login_mfa_required` | Give the second factor in `per_login_mfa`, then try again. |
| `connection_changed`, `touch_timeout` | Try again, and touch the key when it blinks. |
| `broker_refused` | Read `detail`. The broker refused the request, or its certificate is revoked. |
| `broker_unavailable` | Try again later: the broker didn't answer. |
| `key_locked` | Run `port49 login` and type the PIN ([Hardware keys](../../use/hardware-keys.md)). |
| `key_absent` | Plug in your security key. |
| `no_token` | Tell whoever runs the broker: it said yes and gave no token. |
| `agent_error` | Read `detail`. |

If the broker couldn't decide about this device, `error` is the broker's own code.

### Exit codes of port49 login {#exit-codes}

- `0`: signed in, or the running agent was refreshed.
- `1`: not signed in. The message says why.
- `2`: the flags or the config file are wrong, or others can write the config file or read your key.

`port49 token` and `port49 refresh` exit 0 when they worked, 1 when they didn't, and 2 for wrong flags.

### Exit codes of port49 ssh {#exit-codes-ssh}

- `0`: ssh ended with 0.
- `1`: port49 stopped before it ran ssh, and a line starting `port49 ssh:` says why. It is also ssh's own code when the command on
  the device exits 1.
- `2`: a wrong flag or device name.
- `255`: the connection, the host key or the login failed.

### Exit codes of port49 hwkey {#exit-codes-hwkey}

- `0`: ready.
- `1`: something is left for you to do, and the output says what.
- `2`: an error. If it says that the broker `did not present a certificate from the configured broker CA`, find out why before you
  use `--roots`: you may be talking to another server.

### Exit codes of port49 revoke {#exit-codes-revoke}

- `0`: done.
- `1`: nothing was revoked, **or it is not known**. Read the message. If it says `may be in force`, `could not confirm it` or
  `the broker says`, run `port49 revoke --list`, then run the revoke again.
- `2`: the flags are wrong.
- `3`: the revocation is in force, but a step failed. Run the same command again: until it finishes, unused tokens and some open
  sessions can still work.

`--lift` has the same codes.
