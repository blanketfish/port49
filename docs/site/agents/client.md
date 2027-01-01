---
title: "Client and Python library: every case"
description: "How the port49 client and port49 ssh behave in each case, what we measured on a hardware key, and every error of the Python library."
---

# Client and Python library: every case

This page is for AI agents and for anyone who needs every case. For a task, use the menu: [Log in to a device](../use/log-in.md),
[Hardware keys](../use/hardware-keys.md) and [Python library](../use/python.md). An AI agent itself uses neither `port49 login` nor
`port49 ssh` ([the rules](rules.md#the-rules)).

## The client's session {#session}

[`port49 login`](../reference/commands/port49.md#port49-login) starts a background process, the client's agent, which holds the
person's session. `port49 token`, `ssh`, `refresh`, `identity` and `revoke` ask it over a socket.

- The socket is `$XDG_RUNTIME_DIR/port49/agent.sock`. With `XDG_RUNTIME_DIR` unset, it is `port49-<uid>/agent.sock` under the system's
  temporary directory. No flag moves it. A `sudo`, a cron job or a container with another value looks in the wrong place and says
  `no agent at <path>`.
- The socket's directory is made with mode `0700`. One that is not the user's alone is refused, because whoever reaches the socket can
  mint as that person.
- The log is `agent.log` in the same directory. If the agent exits at start, `port49 login` prints the log's last lines.
- The agent marks itself non-dumpable where the platform allows, so a crash doesn't write the key to disk. Its log says so if it
  couldn't.

Where the settings come from: the flags first, then the user's own config file, then `/etc/port49/config.yaml`, key by key. The
broker's CA is required, and the system's roots are never used for the broker.

`--oidc` and `--directory` keep the certificate the broker issues. They sign in again only when it has under a quarter of its life left,
or with `--sign-in`. Neither goes with `--cert`, `--key` or the other one.

The agent exits at whichever comes first:

- the session's end, [`max_session_age`](../reference/config/policy.md#roles-max_session_age) after the sign-in. The log says
  `the session reached max_session_age`.
- the end of its certificate
- the broker ending the session, for a revocation or a certificate it no longer trusts
- `SIGTERM` or `SIGINT`, or [`port49 logout`](../reference/commands/port49.md#port49-logout), which also deletes the certificate port49 issued

A token already minted stays single use and short-lived whether or not an agent runs. If the connection drops, the agent dials again at
its next request, and a hardware key may ask for its PIN or a touch again
([the session](../start/background/tokens-and-sessions.md#the-session)).

A second `port49 login` to a running agent refreshes it (piped, `already logged in to <broker>; refreshing`; at a terminal, `Signed in as ... until ...`). For another broker or another
certificate it is refused with `already holds the agent`, so nobody extends one identity's sessions while believing they switched. Run
[`port49 logout`](../reference/commands/port49.md#port49-logout) to switch.

## What `port49 ssh` does {#port49-ssh}

- It runs the user's own OpenSSH (8.5 or later) with `SSH_ASKPASS` set to `port49` itself, by the path `/proc/<pid>/exe` on Linux. A
  `port49` with a setgid bit or file capabilities can't be run that way, and `ssh` then sends an empty password. That is why the
  install page fixes the mode.
- The options it passes are fixed: no public-key offers, one password prompt, no connection sharing, no agent forwarding.
- Only the device the token was minted for gets it. A jump host that asks for a password doesn't. If the device asks a second time,
  `port49 ssh` ends the connection.
- A device name may hold letters, digits, `.`, `_` and `-`. For another name, use `port49 token` and an ssh client.
- Host keys are OpenSSH's. It passes `StrictHostKeyChecking=accept-new`, unless the user's config says `yes`. Keys are filed under the
  device's name in lower case, or under the user's `HostKeyAlias`.
- If the first `UserKnownHostsFile` can't keep a key (such as `/dev/null`), it refuses before it sends anything, because every
  connection would be a first contact. With `StrictHostKeyChecking yes` that refusal doesn't apply.
- A line that starts `port49 ssh:` is port49's own. ssh's lines have no such prefix. When ssh exits 255, a `port49 ssh:` line says
  whether the token was sent.

## Getting many tokens at once {#many-devices-at-once}

- When the broker's store isn't ready, `port49 token` tries again by itself for up to 30 seconds, with a line on standard error each
  time.
- `--ttl` can only shorten the token's life below the subject's [`token_ttl`](../reference/config/policy.md#subjects-token_ttl).
- The enable token of `--enable` is printed only with `--json`.
- The agent's connection carries one request at a time. Requests that queue, such as Ansible's with `forks: 20`, go out as one request
  of up to [`batch_max`](../reference/config/port49d.md#broker-batch_max) devices, and each caller gets its own token or refusal. The
  first goes alone.
- A mint that waits longer than 30 seconds for the connection fails with "busy", and nothing is minted. One that isn't finished after
  about 85 seconds fails with the wait it was in.
- A mint whose caller gave up after its batch was sent still happens, and its token goes unused.

## Hardware keys {#hardware-keys}

A device that accepts `hardware_key_touch` needs two keys on one YubiKey:

| Key | Slot | Made with | Config key |
|---|---|---|---|
| The sign-in key, which signs the login and each refresh | `9a`, or `9e` with `--sign-in-slot 9e` | PIN once, touch never | [`sign_in_key`](../reference/config/client.md#sign_in_key) |
| The touch key, which signs a challenge for each device that asks | `9c`, or `82` to `95` with `--touch-slot` | touch always | [`touch_key`](../reference/config/client.md#touch_key) |

The broker checks that both attestations chain to Yubico's roots and name the same device. [`port49 hwkey status`](../reference/commands/port49.md#port49-hwkey-status) says which roots it uses: piped, on its first line, `roots: from broker <host>` or
`roots: --roots <file>`; at a terminal, on the `Roots:` line under `Security key:`. A wrong `--roots` file can make `status` say ready for a key the broker refuses, or the reverse. It can't grant
anything, because the broker applies its own roots.

- The checks are `sign_in_slot`, `touch_slot`, `attestation_roots`, `sign_in_attested`, `touch_attested`, `touch_policy` and
  `same_token`. `status` alone adds `config_sign_in_key`, `config_touch_key`, `issued_certificate`, `certificate_expiry` and `agent`.
- If the roots can't be fetched, it exits 2: the broker is unreachable, its certificate isn't from the configured CA (a trust failure:
  find out why before you use `--roots`), or it serves no roots because
  [`attestation_roots_file`](../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file)
  isn't set.
- `setup` asks before it replaces a `sign_in_key` or `touch_key` that names another key. With no terminal it changes nothing and exits
  1. It reports a key from `/etc/port49/config.yaml` and doesn't edit it. With several tokens it lists them and exits 2: use
  `--security-key N`. A sign-in key in the TPM, a file or the Secure Enclave is reported as not on a token.
- The PKCS#11 module is the `--module` flag, else the `module-path` of a key in the config, else a probe: `libykcs11.so.2` and
  `libykcs11.so` under `/usr/lib/<multiarch>/`, and `/usr/lib64/libykcs11.so.2`. On macOS nothing is probed. A module that another user
  could replace is refused. On macOS the `admin` group may write it, because it owns Homebrew's prefix.
- A static build of `port49` (in `port49-server` and the container image) refuses a key store set to `pkcs11`, and `auto` passes over
  the key and says so.
- A wrong PIN typed in another process logs the client's agent off the key. The next refresh says
  `your key needs its PIN: run port49 login`.

What was measured, on a YubiKey 5C Nano FIPS (firmware 5.4.3, libykcs11 2.7.2, Linux;
[the lab note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L60-ser8.md)): the touch timeout, the low-tries
warnings and the wrong-PIN behavior. On a YubiKey 5 with firmware 5.8.0, in WSL2 ([the lab note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L105-ser8.md)):
`port49 hwkey setup` and `status`, and logins that need a touch, by directory password and by OIDC. An untouched request ended after 14.4 seconds, and a touch right after it signed with no PIN.

On a YubiKey 5C NFC (firmware 5.8.0, libykcs11 2.2.0, WSL2 on Ubuntu 24.04;
[the lab note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L108-yubikey-5c-nfc.md)): `port49 hwkey setup` and `status` with the touch key in slot 95, a key made by the line port49 prints, the
attestation chain that Yubico gives from firmware 5.7.4 accepted by the shipped roots, and `Ready.` Also, libykcs11 2.2.0 gives an
imported key with no certificate a curve that port49 can't read (by Yubico's source, 2.2.1 and 2.3.0 do too, and 2.3.1 fixes it). port49 can't use an imported key in any case, so it counts that slot as in use.

!!! warning "Unmeasured"
    - We haven't run `port49 hwkey status` after `setup` with a port49 agent logged in ([L91](lab-register.md#l91), open).
    - We haven't tested other YubiKey models, other tokens, or other firmware or libykcs11 versions ([L60](lab-register.md#l60), open).
    - We haven't tested, after a wrong PIN typed in another process, whether `port49 login` puts the running agent back on the key, or
      whether `port49 token` still mints on the held connection.
    - We haven't tested whether parallel forks that share one agent are asked for one touch or several.
    - We haven't tested a YubiKey on a Mac, end to end.
    - We haven't tested the macOS Secure Enclave key store ([L63](lab-register.md#l63), open). It is experimental and opt-in.

## Python: errors {#errors}

Every exception is a `Port49Error` with `.code`, `.detail` and `.device`.

| Code | Class | What to do |
|---|---|---|
| `not_installed` | `NotInstalled` | Install port49 or pass `port49=`. |
| `no_agent`, `agent_too_old` | `NoAgent` | A person runs `port49 login`. |
| `session_over`, `credential_revoked` | `SessionOver` | A person runs `port49 login` again. |
| a deny (`verdict: deny`) | `Denied`, with `.reason`, `.verdict` and `.detail` | Not retried. Match on `.reason`, not on the message, which is the sentence `port49 token` prints. A code with no sentence reads `port49: <device>: deny <reason>: <detail>`. |
| `per_login_mfa_required` | `MFARequired`, with `.requirement` | A person runs `port49 ssh DEVICE` at a terminal. One proof covers further logins for the requirement's `reuse_for_seconds`. An AI agent stops and asks a person. |
| `touch_timeout`, `key_locked`, `key_absent` | `KeyUnavailable` | Touch the key, unlock it, or plug it in. Not retried. |
| `broker_refused` | `BrokerRefused` | The broker refused a proof, or its certificate was refused. Not retried. |
| `revocation_running`, `connection_changed` | `Temporary` | `Agent` retries it, `Workload` doesn't. |
| `broker_unavailable` | `Temporary` | Not retried: the request may have minted. Run it again when the broker is back. |
| `device_unconfigured`, `attribute_too_long`, `attribute_unsafe`, `broker_error`, `no_token` | `DeviceFault` | This one device got no usable token. `device_unconfigured` is a device with no address or a name port49 doesn't hand on (fix it in the device list) or an entry the broker couldn't decide (fix its inventory entry). `attribute_unsafe` is a username the policy gives that port49 doesn't hand on: change it in the policy. `attribute_too_long` is an attribute of the device that is too long for a token. `broker_error` is the broker's own failure (read its log), or an address in its answer that is not an IP address (tell whoever runs port49). `no_token` is a request that minted none. |
| `agent_error`, `exit_N`, `timeout` | `Port49Error` | Read `.detail`. |
| `answer_too_large` | `Port49Error` | The answer passed 64 MiB, some 200,000 devices. The tokens may be minted. Split the sweep, or use [`port49 workload token --out`](../reference/commands/port49.md#port49-workload-token). |

- `not_installed`, `timeout` and `answer_too_large` have no `.results`: what was minted is unknown, not empty.
- `Agent.tokens()` puts what belongs to one device (a deny, a second factor, a `DeviceFault`) into `.refused`. Anything else stops the
  sweep, and the exception's `.results` holds the tokens minted so far.
- Test a refusal with `r.per_login_mfa is not None` or `isinstance(r.exception(), MFARequired)`, not `r.error`: the condition comes from
  the client's code (`error`) or from a broker deny (`reason`).
- `.results` holds live tokens. `str`, `repr`, pickle and `copy` of the exception leave them out, but `vars(e)` and `e.results` don't.

## Python: what is retried {#retries}

`Agent.token` tries at most `attempts` times (default 3), with 1, 2, 4 seconds between. It retries only `revocation_running` and
`connection_changed`, which mean that nothing was sent to mint with. The second asks for another touch.

It never retries `broker_unavailable` (a second run could mint again and hold another of the device's unspent-token places), a key or PIN
failure (it would burn tries), `touch_timeout`, a deny, `broker_refused` or a lost session.

**The library never reruns a `Workload` run.** The client already retries each page of devices within its `--deadline` under one
idempotency key. When the deadline runs out, the page in flight may be minted with its answer lost, and a new run would mint it again.

- A run that stopped raises the class of its code. `.results.tokens` has what was minted, and `.results.refused` names every device the
  run left. No answer at all is `Temporary` for exit 75 and `Final` for exit 77, where the certificate expired and nothing can mint
  until someone acts.
- A rerun of a scope mints every page again, the ones already minted included.
- A run where every device was denied returns: the denies are in `.refused`. A scope that selects nothing returns both empty.
- `Workload` also takes `touch_key=` (a `pkcs11:` reference with a `pin-source`), `broker_crl=` and `deadline=` in seconds.
- `ValueError` for a device name that is empty, padded with spaces, starts with `#` or holds a line break.

## Python: where the token is {#secrets}

- It is never in the arguments, the environment, a log or a `repr`. The library reads it from the client's standard output and hands it
  to Netmiko only.
- `connect`'s connection holds it as Netmiko's `password` and `secret` as long as the object exists, also after `disconnect()`: Netmiko logs in again with it.
- An exception from `connect` has its frames' locals cleared, and so have the ones it chains.
- The client's standard error (a touch prompt, a sign-in address) goes to yours. `Agent(stderr=file)` sends it elsewhere.

`connect` takes `agent=` or `workload=`. Both together are a `ValueError`, and a wrong type is a `TypeError`, before anything is minted.
It knows the platforms `arista_eos`, `cisco_iosxe`, `cisco_nxos` and `juniper_junos`. Another platform is a `ValueError` after the mint,
and that token expires unused.

## Python: host keys {#host-keys}

`connect` keeps a device's key in the user's `known_hosts`, under the inventory name or the user's `HostKeyAlias`: the entry `port49 ssh`
uses. It reads the ssh config through `ssh -G` and the key files through `ssh-keygen -F`. Many workers that reach a new device at once
each write one whole line.

Refused, with the setting named, and never filed past:

| Code | When |
|---|---|
| `address` | The address or username the broker gave for the device cannot be handed to ssh: no address, one that is not an IP address, or a username with a character ssh does not take. Checked before ssh starts, and no token is used. |
| `device_name` | A name known_hosts would read as a pattern or a marker (`leaf*`, `a,b`, `@x`, ...). Checked before the mint. |
| `ssh_config_unread` | `ssh -G` failed on your ssh_config. |
| `known_hosts_unread` | `ssh-keygen -F` failed on a known_hosts file. |
| `host_key_uncheckable` | The client can't check the key the way ssh would. The cases are listed below the table. |
| `host_keys_not_kept` | Under accept-new, the first `UserKnownHostsFile` is `/dev/null`, `none`, a link to either, or not a file you can write (or create). Every connection would be a first contact. |
| `host_key_revoked` | An `@revoked` line or `RevokedHostKeys` names the key, filed beside your entry or presented at first contact. |
| `host_key_unknown` | No key is filed under the name, and your ssh config says `StrictHostKeyChecking yes`. |
| `host_key_changed` | The key presented is not one filed under the name: another key, a key of another type, or another host at the address. |

Only the host-key types filed under the name are negotiated, on the first connect and on every
rebuild (so OpenSSH 8.8 and later, which do not offer `ssh-rsa`, still present the filed RSA key).

The returned connection keeps the key its connect accepted, in memory. A reconnect
(`establish_connection()`) or an SCP transfer on it does this:

1. It loads that key into the new Paramiko client.
2. It looks the files up again. A key revoked or removed since is not loaded, and with none left nothing
   connects.
3. It refuses any other key before authenticating.

Every such refusal is `HostKeyError` with code `host_key_changed` (or `host_key_revoked`). It is never
Netmiko's `NetmikoTimeoutException` and never Paramiko's `BadHostKeyException`.

Paramiko compares against the first key of the presented type. So after a rotation that appended a second
key of one type, `connect` can refuse with `host_key_changed` until you remove the old line.

A refusal after the mint leaves that token unused. It expires.

### When you get `host_key_uncheckable`

The client refuses when it meets any of these:

- a `KnownHostsCommand` (use `port49 ssh`)
- a `RevokedHostKeys` that `ssh-keygen -Q` cannot read (a plain key list, which ssh honours and this client does not: make a KRL with `ssh-keygen -k`)
- a path in `GlobalKnownHostsFile` or `UserKnownHostsFile` that cannot be resolved
- a host covered only by `@cert-authority`, which Paramiko cannot check
- a `ProxyJump` or `ProxyCommand` (Paramiko dials the address itself, so a key filed or checked could be another host's: use `port49 ssh`)
- a `Port` that is not the one `connect` dials (`port=`)
- a `BindAddress` or `BindInterface` (Paramiko takes the default route)
- keys filed only in types Paramiko cannot load (`ssh-dss`, `sk-*`)
- a device with nothing filed that offers only types Paramiko cannot check
- in the Ansible lookup, a port49 name that is not an inventory host, minted on a host that connects with `network_cli` (mint for `inventory_hostname`)

??? info "How we tested this"
    That Paramiko refuses a wrong key before it authenticates was measured on 2026-10-14
    (`tests/lab/results/L65-<platform>.md`).
