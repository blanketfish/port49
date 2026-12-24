---
title: Log in
description: Sign in with port49 login using a certificate, OIDC or a directory password, and what the agent it starts does.
---

# Log in

This page shows how to sign in with [`port49 login`](../reference/commands/port49.md#port49-login). At the end you have a session, held by an agent on your
machine, and you can reach devices. Your admin tells you which method to use. You need the
[client installed](install-client.md), plus the broker's URL and CA from your admin. Run every command on
this page on your workstation.

## 1. Sign in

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

## The agent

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

## How long a session lasts

The agent exits at whichever comes first:

- The session's end: [`max_session_age`](../reference/config/policy.md#roles-max_session_age) counted from
  the sign-in. The log says `the session reached max_session_age`.
- The end of its certificate. For a certificate `port49` issued, the next [`port49 login`](../reference/commands/port49.md#port49-login) signs you in
  again.
- The broker ending the session, for a [revocation](../start/words-we-use.md) or a certificate it no
  longer trusts.
- `SIGTERM` or `SIGINT`. To end your session now, send one to the agent: `kill <pid>`, with the `agent pid` that
  [`port49 login`](../reference/commands/port49.md#port49-login) printed. No command signs you out.

When the agent is gone, every command says `no agent at <path>` and names `port49 login`. A token already
minted is single use and short-lived whether or not an agent runs.

To extend a session, run [`port49 refresh`](../reference/commands/port49.md#port49-refresh). It signs the session in again and extends each live device
session that policy still grants. You should see `this login lasts until <time>`, which is when the agent
exits next, and one line per device.

If the connection drops, the agent dials again by itself. A hardware key asks for its PIN or a touch again
when that happens. [The session](../how-it-works/tokens-receipts-contexts.md#the-session) explains why.

If the broker does not answer, `port49 login` says `the broker at <broker> did not answer`. A new sign-in
fails at the same place, so try again when the broker is back. A device login already in progress carries
on, because `port49d` answers it from the store.

## One agent, one identity

A second [`port49 login`](../reference/commands/port49.md#port49-login) to a running agent refreshes it (`already logged in to <broker>; refreshing`). That
works only when the broker and the certificate are the same ones.

A login for another broker, or with another certificate, is refused with `already holds the agent`. Without
that refusal, you would extend one identity's device sessions while believing you had switched. To switch,
stop the first agent or let its session end.

Next, [connect to a device](connect.md).
