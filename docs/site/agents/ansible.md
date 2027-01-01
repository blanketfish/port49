---
title: "Ansible collection: every case"
description: "What the port49.client lookup does about host keys in each case, its options and errors, and when it asks for a new token."
---

# Ansible collection: every case

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

For the normal setup, see [Ansible collection](../use/ansible.md). Open this page when the lookup fails, when a device's address changed,
or when you need an option the short page leaves out.

## The lookup's options {#options}

- `field` is `login` (the default), `enable` (needs `enable=true`), `username`, `address`, `platform`, or `all`: a dict of those plus
  `device` and `expires_at`. With `address`, `username`, `platform` or `all`, the lookup leaves out a device whose address is not an IP address, whose
  platform holds more than letters, digits, `.`, `_` and `-`, or whose username holds a character port49 doesn't hand on, and says why.
- `port49` is the path of the client, if it isn't on `PATH`. `ttl` asks for a shorter token life, in seconds.
- `broker`, `broker_ca`, `cert` and `key` together turn on workload mode. One given without the other three, or given empty (an unset
  variable), is an error: the lookup never falls back to a person's agent. `touch_key` (a `pkcs11:` reference with a `pin-source`) and
  `deadline` (seconds) go with them.

## Tokens and logins {#tokens}

- Each call of the lookup is a mint. Ansible templates connection variables many times in a task. With the lookup in `ansible_password`,
  a ten-task play minted 10 tokens in its first 2 tasks, and the ninth unspent token is refused `candidate_cap_reached`
  ([`token.candidate_cap`](../reference/config/port49d.md#token-candidate_cap), 8 by default).
- `network_cli` templates the three connection variables for every task, the mint's `set_fact` included. Without `| default(omit)` the
  mint fails with `Error processing keyword 'remote_user': 'port49' is undefined` (or `'password'`, `'become_pass'`).
- `network_cli` closes an idle connection after `persistent_connect_timeout` (30 seconds by default), and `meta: reset_connection`
  closes it too. The next task logs in again with the same token, and port49 passes it as `receipt_replayed` until
  [`receipt_idle_ttl`](../reference/config/port49d.md#receipt_idle_ttl) after the last use or
  [`receipt_max_age`](../reference/config/port49d.md#receipt_max_age) after the first. Then it is `token_spent`, and the device reports
  an authentication error that doesn't mention port49.
- With `no_log`, `-v`, `-vvv` and `-vvvvv` print `censored` for the mint. With `persistent_log_messages` the log had the token in the
  clear. Ansible can't mark one value as a secret, so a `debug` of the fact prints it.

## Errors {#errors}

A failed lookup raises `port49: <device>: <sentence> (<code>)`. It never carries a token or the client's output.

- A deny, a missing second factor or a device the broker can't decide fails that host only.
- The code is in square brackets when the detail doesn't hold it: `port49: leaf2: the device has no platform [device_unconfigured]`.
- ansible-core 2.16 to 2.18 censor the message of a failed `no_log` task, so the lookup also raises it as a `[WARNING]`. We measured this
  on 2.16, 2.17 and 2.18. On 2.19 to 2.21 the error itself is printed.
- The lookup retries nothing beyond what the library does for a person's agent: a running revocation or a changed connection, three
  tries. It never reruns a workload run. The codes are on
  [Client and Python library: every case](client.md#errors).

## Host keys {#host-keys}

port49 stores no host key. Ansible keeps them its own way: `network_cli` files a device's key under its
address (`ansible_host`), not under the port49 name. Before it mints, the lookup compares the keys filed
under the name with the keys filed under the address in `~/.ssh/known_hosts`.

### The five cases

| # | What's in known_hosts | What the lookup does | What you do |
|---|---|---|---|
| 1 | The name has keys, the address has none | Files the keys under the address, then mints | Nothing |
| 2 | Both have keys, and a key type in both differs | Mints nothing and fails with `host_key_changed`. The message gives both fingerprints and the command that clears the stale address, such as `ssh-keygen -R '[10.0.0.9]:2222' -f /home/<user>/.ssh/known_hosts` | Check the device's key on its console. Run the command only if the address now belongs to this device |
| 3 | The name has none, the address has keys | Copies them under the name, then mints. If no user known_hosts file is writable, it warns and mints anyway | Nothing |
| 4 | Neither has a key | A first contact, as before | Connect once with [`port49 ssh`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-ssh), or file a key from `ssh-keyscan` after checking it on the console |
| 5 | A key of the address is revoked by `@revoked` or `RevokedHostKeys` | Fails with `host_key_revoked` | Don't connect: someone marked this key as no longer trusted. Ask whoever keeps your known_hosts or `RevokedHostKeys` file why. If the device has a new key since then, check it on the console and file that one |

With the lookup, run `network_cli` without `host_key_auto_add`, for either ssh type. Only a device's very
first contact (row 4) needs its key filed some other way.

### The details of the check

- `known_hosts_file` is the file to check, if `ansible_ssh_common_args` or the ssh type points Ansible
  elsewhere. It defaults to `~/.ssh/known_hosts`.
- A device is on `network_cli` when `ansible_connection` is `network_cli` or `ansible.netcommon.network_cli`,
  or when none is visible and `ansible_network_os` is set.
- The address is `ansible_host`, else the inventory name. It is `[address]:port` when the port is not 22.
  The port is `ansible_port`, else `ansible_ssh_port`.
- In workload mode, every device is checked before the one mint.
- If your ssh_config gives the device a `HostKeyAlias`, the keys filed under the alias count as the name's.
  A key type where the name and the alias disagree fails with `host_key_changed`. A `KnownHostsCommand` fails
  with `host_key_uncheckable`, because the lookup can't run it as ssh does.
- The check runs before the connection. It can't see a key that changes later, and libssh accepts one (see
  below).
- A device not on `network_cli` is not checked. Use the `HostKeyAlias` setting below there.

Which settings decide whether a device is on `network_cli`:

- For a device other than the current host, only its own `hostvars` count. A `localhost` play's
  `ansible_connection: local` does not turn off the check for it.
- For the current host, its inventory `ansible_connection` and its play's `vars:` both count, and either one
  naming `network_cli` runs the check. So an inventory `ssh` under a play's `network_cli` is checked.
- An `ansible_connection` that reaches the lookup still templated (`"{{ conn }}"`) counts as `network_cli`.

A port49 name that is not a host in Ansible's inventory has no address the lookup can check. An example is an
inventory name `l66a` minting `lookup('port49.client.token', p49_name)` for `srx1`.

- Minted on a host that connects with `network_cli`, it fails with `host_key_uncheckable` and mints nothing.
  Name the inventory host by its port49 name and mint for `inventory_hostname`.
- On any other connection it mints, unchecked, as for any device not on `network_cli`.

### What each ssh type does

- **Never set `host_key_auto_add` with `ansible_network_cli_ssh_type: libssh`.** libssh appended the first
  contact and kept the file's comments and `@revoked` and `@cert-authority` lines. But given a changed key
  for a host it knew, **it accepted the new key, logged in and presented the token**. Without
  `host_key_auto_add`, and with the lookup's copy of the name's key at the address, libssh refused another
  host's key and presented nothing.
- **`paramiko` with `host_key_auto_add` refused a changed key before authentication.** No TACACS+ exchange
  happened and the token was never presented. Of the two `network_cli` paths, this is the one that refuses a
  changed key. A first contact is still accepted. It has two costs:
    - It refuses a known_hosts file that holds an `@revoked` or `@cert-authority` line (`InvalidHostKey`),
      so the play fails before connecting. That fails loudly and closed, but it means `port49 ssh`'s
      revocation lines and Paramiko can't share a file.
    - On a first contact it rewrites the file and drops every comment.
- **An address changed in the inventory** is not a first contact when the device's name holds a key. The
  lookup copies the name's key to the new address first, so `paramiko` meets a changed key and refuses it.
  It stays a first contact for a device whose name holds no key.
- **Where the connection runs OpenSSH** (`ansible.builtin.ssh`), set this:

    ```yaml title="group_vars/all.yml"
    ansible_ssh_extra_args: "-o HostKeyAlias={{ inventory_hostname }} -o StrictHostKeyChecking=accept-new"
    ```

    This files keys under the port49 name, as `port49 ssh` and the Python client do (the name is lowercased,
    as they lowercase it). With the alias, an address moved to another host was refused, and the token was
    never presented to it. Without `accept-new`, a first contact is `Host key verification failed.`

    **Do not set `host_key_checking = False`.** Ansible then passes `StrictHostKeyChecking=no` ahead of your
    extra args, which overrides `accept-new`. OpenSSH still withholds a password from a host whose key
    changed, but a first contact is accepted unchecked.

    - **One inventory name per address.** `ansible.builtin.ssh` keys its ControlPath on address, port and
      user. A second inventory name at the same address reuses the first name's open master, and its own
      `HostKeyAlias` is never looked up.
    - **For `raw` against Junos, also set `ansible_ssh_use_tty: false`.** The plugin runs `raw` with
      `ssh -tt`. The Junos CLI ran the command at once, then held the session open until the play was killed.

### A re-keyed device has two entries

The name (`port49 ssh`, Python, `ansible.builtin.ssh` with the alias) and the address (`network_cli`). Remove
both, in the known_hosts file that the error names:

```sh title="On your computer"
ssh-keygen -R leaf1 -f ~/.ssh/known_hosts
ssh-keygen -R 10.0.0.11 -f ~/.ssh/known_hosts
```

??? info "How we tested this"
    Measured with ansible-core 2.21.4, ansible.netcommon 8.7.1, ansible-pylibssh 1.4.0 (libssh 0.12.0) and
    paramiko 5.0.0. Each platform gave the same reading: EOS, NX-OS, IOS-XE, vJunos-router and vSRX (lab entry
    [L66](https://blanketfish.github.io/port49/latest/agents/lab-register/#l66),
    `tests/lab/results/L66-<platform>.md`). It is the client's behavior, not the device's.

    - **Address keying.** Both ssh types filed the first contact under the address.
      `ansible_libssh_config_file` naming an ssh_config with `HostKeyAlias` is not honored: the key still
      went under the address. With `host_key_auto_add`, both `libssh` and `paramiko` connected to another
      host at the new address and presented it the token (e).
    - **The lookup's check** (e3, 2026-10-16, `tests/lab/results/L66-arista_eos.md`). With a different key
      already filed under the new address, it refused for both `libssh` and `paramiko` before any mint. At a
      new address with no entry, it copies the device's key there. `libssh` with `host_key_auto_add` still
      accepted the other host's key and presented the token (`paramiko` refused).
    - **Without `host_key_auto_add`** (e3d). The lookup copies the name's key to a new address, and the play
      logs in at the device's own address. Both `libssh` and `paramiko` refuse another host's key at a moved
      address without presenting the token.
    - **libssh with `host_key_auto_add`** (c, e3b). It accepted a changed key and presented the token.
    - **paramiko** (e3b, e3d). A changed key was refused before authentication, once the lookup had copied
      the name's key to the new address.
    - **ansible.builtin.ssh with the alias** (e). An address moved to another host was refused, and the token
      was never presented to it.
    - **One inventory name per address** (e2). A second inventory name at the same address reused the first
      name's open master.
