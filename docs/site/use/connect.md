---
title: Connect to a device
description: Reach a network device with port49 ssh, or get a token from port49 token for your own tool.
---

# Connect to a device

This page shows how to reach a device without typing a password. You need to be [logged in](login.md).
[`port49 ssh`](../reference/commands/port49.md#port49-ssh) [mints](../start/words-we-use.md) a token and connects in one command. [`port49 token`](../reference/commands/port49.md#port49-token)
prints the token for a tool of your own. Run both on your workstation.

## 1. Connect with port49 ssh

Run one of these on your workstation. Flags go before the device name.

```sh title="On your workstation"
port49 ssh core-sw01                          # a shell
port49 ssh core-sw01 -- show version          # one command
port49 ssh --port 2222 --ttl 30s core-sw01    # another port, a shorter token
```

You should get the device's prompt without typing a password. The command asks the agent for a token and
runs your own OpenSSH (8.5 or later) with the token ready for the device's password prompt. It exits with
ssh's status.

Other flags are `--ssh PATH` for another OpenSSH, `--ssh-config FILE` for another `ssh_config`, and `-v`.
The device name may hold only letters, digits, `.`, `_` and `-`. For any other name, use [`port49 token`](../reference/commands/port49.md#port49-token) and
your own `ssh`. Every flag is in the [command reference](../reference/commands/port49.md#port49-ssh).

A login costs one attempt. The options [`port49 ssh`](../reference/commands/port49.md#port49-ssh) passes to ssh are fixed: no public-key offers, one
password prompt, no connection sharing and no agent forwarding. The token goes only to the device it was
minted for. Anything else on the way that asks for a password, such as a jump host, does not get it. If the
device asks for the password a second time, `port49 ssh` ends the connection.

### Host keys

OpenSSH owns the device's host key. port49 does not pin one or keep a list. `port49 ssh` runs ssh with
`StrictHostKeyChecking=accept-new`:

- A device met for the first time is accepted and filed in your `known_hosts`.
- A device whose key has changed is refused.
- If your own `ssh_config` says `StrictHostKeyChecking yes`, that stands. The key must already be in
  `known_hosts`.

Keys are filed under the device's name, lowercased, unless your `ssh_config` sets a `HostKeyAlias`.

If ssh says `Host key verification failed`, the key filed under the device's name is not the one it
presented. Do this:

!!! warning "Verify the key first"
    Do not remove the old key first and then accept whatever answers.

1. Check the new key on the device's console.
2. Remove the old one with `ssh-keygen -R <device>`. The message prints the exact command.
3. Connect again.

If your `ssh_config` points `UserKnownHostsFile` somewhere that can't keep a key, such as `/dev/null`,
`port49 ssh` refuses before sending anything, because every connection would be a first contact. With your
own `StrictHostKeyChecking yes`, that refusal does not apply.

### Telling port49's refusals from ssh's

A remote command can exit 1, and so can `port49 ssh`. To tell them apart, look at standard error:

1. A line that starts `port49 ssh:` means port49 refused and sent nothing to the device.
2. ssh messages with no such prefix mean ssh or the device failed.
3. If ssh exits 255 after the device was sent the token, `port49 ssh:` adds a line saying so. The next step
   it names is [`port49 explain --device <device>`](../reference/commands/port49.md#port49-explain).

The codes are in [Client exit codes and JSON](../reference/commands/port49.md#exit-codes).

### When port49 refuses a device

`port49 token` and `port49 ssh` say what happened and what to do. The code comes last, for whoever looks it
up in the log.

--8<-- "docs/site/_snippets/refusals.md"

If the broker can't reach its store, `port49 token` tries again by itself for up to 30 seconds. It prints a
line on standard error each time. With `--json` you get the code and the broker's detail instead of the
sentence.

## 2. Get a token with port49 token

Run one of these on your workstation. Give the token to the device where it asks for a password.

```sh title="On your workstation"
port49 token core-sw01            # prints the login token, and nothing else, on stdout
port49 token --ttl 30s core-sw01  # shorten the token's life below your token_ttl; never lengthens it
port49 token --json core-sw01     # the broker's whole answer as one JSON object
port49 token --enable core-sw01   # an enable token beside the login token
```

The token is the one secret port49 writes to standard output. It works once and expires soon.

Policy sets how long it lasts. Each subject's [`token_ttl`](../reference/config/policy.md#subjects-token_ttl) (`30s` to `900s`, in the
[policy reference](../reference/config/policy.md#subjects-token_ttl)) is how long it stays usable before its
one login. `--ttl` can only ask for less. How long the session on the device then lasts is the role's
[`max_session_age`](../operate/policy/roles-and-grants.md#max_session_age).

If a device's policy requires a second factor, [`port49 token`](../reference/commands/port49.md#port49-token) asks for it before the mint. That is a touch
on your security key or a sign-in at the identity provider, and the command says which. If the broker's
store is not ready, the command retries for up to 30 seconds and then fails with the last answer.

With `--json`, standard output is one JSON object whether the mint worked or not. A script should check
the exit code, not the text. The keys, the error codes and the exit codes are in
[Client exit codes and JSON](../reference/commands/port49.md#exit-codes-and-json). The reason codes are in
[Reason codes](../reference/reason-codes.md).

### Many devices at once

A run that asks for hundreds of devices at once, such as Ansible with `forks: 20`, queues in the agent. The
agent's connection carries one request at a time. It sends what is queued as one request of up to the
broker's [`batch_max`](../reference/config/port49d.md#broker-batch_max) devices, and gives each caller its own token or its own refusal.

- The first mint goes alone.
- A mint that waits longer than 30 seconds for the connection fails with "busy", and nothing is minted.
- A mint that does not finish within about 85 seconds of being asked fails with the wait it was in.
