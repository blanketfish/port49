---
title: "Python host keys: every case"
description: "Every host-key refusal the port49 Python library can raise, with its code, and how a reconnect checks the key."
---

# Python host keys: every case

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

This page lists every host-key refusal that `port49.netmiko.connect` can raise, and how a reconnect checks the
key. For the normal case, see [Python library](../automate/python.md#netmiko-and-host-keys). Open this page when
`connect` raises a `HostKeyError`.

Refused, with the setting named, and never filed past:

| Code | When |
|---|---|
| `device_name` | A name known_hosts would read as a pattern or a marker (`leaf*`, `a,b`, `@x`, ...). Checked before the mint. |
| `ssh_config_unread` | `ssh -G` failed on your ssh_config. |
| `known_hosts_unread` | `ssh-keygen -F` failed on a known_hosts file. |
| `host_key_uncheckable` | The client can't check the key the way ssh would. The cases are listed below the table. |
| `host_keys_not_kept` | Under accept-new, the first `UserKnownHostsFile` is `/dev/null`, `none`, a link to either, or not a file you can write (or create). Every connection would be a first contact. |
| `host_key_revoked` | An `@revoked` line or `RevokedHostKeys` names the key, filed beside your entry or presented at first contact. |
| `host_key_unknown`, `host_key_changed` | As above. |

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

## When you get `host_key_uncheckable`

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
