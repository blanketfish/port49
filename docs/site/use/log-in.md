---
title: Log in to a device
description: Sign in once with port49 login, then connect to a device with port49 ssh or get a token for your own tool.
---

# Log in to a device

You sign in once with [`port49 login`](../reference/commands/port49.md#port49-login), then reach each device with [`port49 ssh`](../reference/commands/port49.md#port49-ssh), or get a token for your
own tool with [`port49 token`](../reference/commands/port49.md#port49-token). Your admin tells you which method applies to you.

| Method | You sign in with |
|---|---|
| Client certificate | a certificate and key you already hold, in a file, a TPM or a hardware key |
| OIDC | your company's identity provider, in a browser |
| Directory password | your directory name, password and an authenticator code |

| Part | Where it runs |
|---|---|
| The `port49` client | your workstation |
| The agent, started by `port49 login` | your workstation, holding your session |
| The device | unmodified: it asks for a password and you give it a token |

Before you start, install the [client](install-client.md) and get the broker's URL and CA from your admin.
Then run these on your workstation. The first signs you in and starts the agent, and the second connects to
a device and prints its prompt with no password to type:

```sh title="On your workstation"
port49 login        # add your method's flags: see Log in
port49 ssh core-sw01
```

[Log in](#sign-in) covers each method, [Connect to a device](#connect-to-a-device) covers `port49 ssh` and
`port49 token`, and [Hardware keys](hardware-keys.md) covers a YubiKey. How it all fits together is in
[Concepts](../start/how-a-login-works.md).

## Sign in

This page shows how to sign in with [`port49 login`](../reference/commands/port49.md#port49-login). At the end you have a session, held by an agent on your
machine, and you can reach devices. Your admin tells you which method to use. You need the
[client installed](install-client.md), plus the broker's URL and CA from your admin. Run every command on
this page on your workstation.

### 1. Sign in

Pick your method's tab and run its command. Each one ends the same way.

=== "Certificate"

    Use a client certificate and key you already hold:

    ```sh title="On your workstation"
    port49 login --broker https://broker.example.com:8443 --broker-ca <broker-ca.pem> \
      --cert <client-cert.pem> --key <client-key.pem>
    ```

    The key may be on a hardware token. A `key` that starts `pkcs11:` asks for its PIN once, on the
    terminal. See [Hardware keys](hardware-keys.md).

=== "OIDC"

    Sign in at your organization's identity provider. The broker then issues you a short-lived certificate:

    ```sh title="On your workstation"
    port49 login --oidc
    ```

=== "Directory password"

    Enter your directory name, password and an authenticator code at the terminal prompts:

    ```sh title="On your workstation"
    port49 login --directory
    ```

You should see `port49: logged in to <broker>; the session ends at <time>`, with the agent's process id and
the path of its log. Then run [`port49 identity`](../reference/commands/port49.md#port49-identity) to see who the broker thinks you are.

Good to know:

- Instead of a flag, set the method once in your config file with
  [`method:`](../reference/config/client.md#method). A flag always overrides its config key.
- The broker and its CA come from flags first, then your own config file, then `/etc/port49/config.yaml`,
  key by key. The broker's CA is required. The system's roots are never trusted for the broker.
- `--oidc` and `--directory` hold the certificate the broker issues. They sign in again only when that
  certificate has under a quarter of its life left, or when you pass `--sign-in`.
- `--cert` and `--key` belong to the certificate method. Combining them with `--oidc` or `--directory` is
  refused, and so is naming both of those two together.

Every flag is in the [command reference](../reference/commands/port49.md#port49-login). The config keys are in the
[client configuration reference](../reference/config/client.md).

### The agent

The agent holds your session. Every other `port49` command (`token`, `ssh`, `refresh`, `identity`,
`revoke`) asks it over a socket. So a second terminal needs no second login.

- The socket is `$XDG_RUNTIME_DIR/port49/agent.sock`. With `XDG_RUNTIME_DIR` unset, it is
  `port49-<uid>/agent.sock` under the system's temporary directory.
- The directory is created `0700`. The agent refuses one that is not yours alone, because whoever can reach
  the socket can mint as you.
- Its log is `agent.log` in the same directory. [`port49 login`](../reference/commands/port49.md#port49-login) prints its path. If the agent exits at
  start, it also prints the last lines of the log.
- The agent marks itself non-dumpable where the platform allows, so a crash does not write your key to
  disk. It says so in its log if it could not.

If a command says `no agent at <path>`, it is looking where its own `XDG_RUNTIME_DIR` points. A `sudo`, a
cron job or a container with a different value looks in the wrong place, and no flag moves the socket. Run
`port49 login` in the shell that needs it, or give both shells the same `XDG_RUNTIME_DIR`.

### How long a session lasts

The agent exits at whichever comes first:

- The session's end: [`max_session_age`](../reference/config/policy.md#roles-max_session_age) counted from
  the sign-in. The log says `the session reached max_session_age`.
- The end of its certificate. For a certificate `port49` issued, the next [`port49 login`](../reference/commands/port49.md#port49-login) signs you in
  again.
- The broker ending the session, for a [revocation](../reference/words-we-use.md) or a certificate it no
  longer trusts.
- `SIGTERM` or `SIGINT`. To end your session now, send one to the agent: `kill <pid>`, with the `agent pid` that
  [`port49 login`](../reference/commands/port49.md#port49-login) printed. No command signs you out.

When the agent is gone, every command says `no agent at <path>` and names `port49 login`. A token already
minted is single use and short-lived whether or not an agent runs.

To extend a session, run [`port49 refresh`](../reference/commands/port49.md#port49-refresh). It signs the session in again and extends each live device
session that policy still grants. You should see `this login lasts until <time>`, which is when the agent
exits next, and one line per device.

If the connection drops, the agent dials again by itself. A hardware key asks for its PIN or a touch again
when that happens. [The session](../start/background/tokens-and-sessions.md#the-session) explains why.

If the broker does not answer, `port49 login` says `the broker at <broker> did not answer`. A new sign-in
fails at the same place, so try again when the broker is back. A device login already in progress carries
on, because `port49d` answers it from the store.

### One agent, one identity

A second [`port49 login`](../reference/commands/port49.md#port49-login) to a running agent refreshes it (`already logged in to <broker>; refreshing`). That
works only when the broker and the certificate are the same ones.

A login for another broker, or with another certificate, is refused with `already holds the agent`. Without
that refusal, you would extend one identity's device sessions while believing you had switched. To switch,
stop the first agent or let its session end.

Next, [connect to a device](#connect-to-a-device).

## Connect to a device

This page shows how to reach a device without typing a password. You need to be [logged in](#sign-in).
[`port49 ssh`](../reference/commands/port49.md#port49-ssh) [mints](../reference/words-we-use.md) a token and connects in one command. [`port49 token`](../reference/commands/port49.md#port49-token)
prints the token for a tool of your own. Run both on your workstation.

### 1. Connect with port49 ssh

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

#### Host keys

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

#### Telling port49's refusals from ssh's

A remote command can exit 1, and so can `port49 ssh`. To tell them apart, look at standard error:

1. A line that starts `port49 ssh:` means port49 refused and sent nothing to the device.
2. ssh messages with no such prefix mean ssh or the device failed.
3. If ssh exits 255 after the device was sent the token, `port49 ssh:` adds a line saying so. The next step
   it names is [`port49 explain --device <device>`](../reference/commands/port49.md#port49-explain).

The codes are in [Client exit codes and JSON](../reference/commands/port49.md#exit-codes).

#### When port49 refuses a device

`port49 token` and `port49 ssh` say what happened and what to do. The code comes last, for whoever looks it
up in the log.

--8<-- "docs/site/_snippets/refusals.md"

If the broker can't reach its store, `port49 token` tries again by itself for up to 30 seconds. It prints a
line on standard error each time. With `--json` you get the code and the broker's detail instead of the
sentence.

### 2. Get a token with port49 token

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
[`max_session_age`](../operate/policy/roles-scopes-grants.md#max_session_age).

If a device's policy requires a second factor, [`port49 token`](../reference/commands/port49.md#port49-token) asks for it before the mint. That is a touch
on your security key or a sign-in at the identity provider, and the command says which. If the broker's
store is not ready, the command retries for up to 30 seconds and then fails with the last answer.

With `--json`, standard output is one JSON object whether the mint worked or not. A script should check
the exit code, not the text. The keys, the error codes and the exit codes are in
[Client exit codes and JSON](../reference/commands/port49.md#exit-codes-and-json). The reason codes are in
[Reason codes](../reference/reason-codes.md).

#### Many devices at once

A run that asks for hundreds of devices at once, such as Ansible with `forks: 20`, queues in the agent. The
agent's connection carries one request at a time. It sends what is queued as one request of up to the
broker's [`batch_max`](../reference/config/port49d.md#broker-batch_max) devices, and gives each caller its own token or its own refusal.

- The first mint goes alone.
- A mint that waits longer than 30 seconds for the connection fails with "busy", and nothing is minted.
- A mint that does not finish within about 85 seconds of being asked fails with the wait it was in.
