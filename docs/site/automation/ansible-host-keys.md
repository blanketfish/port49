---
title: "Ansible host keys: every case"
description: "What the port49.client lookup does about host keys in each case, and what was measured for each ssh type."
---

# Ansible host keys: every case

This page lists every host-key case for the Ansible collection, with what was measured. For the normal
setup, see [Ansible collection](ansible.md#host-keys). The rest of this page is for when something
unusual happens.

port49 stores no host key. Ansible keeps them its own way.

What follows was measured with ansible-core 2.21.4, ansible.netcommon 8.7.1, ansible-pylibssh 1.4.0
(libssh 0.12.0) and paramiko 5.0.0. Each platform gave the same reading: EOS, NX-OS, IOS-XE,
vJunos-router and vSRX (lab entry [L66](https://blanketfish.github.io/port49/latest/reference/lab-register/#l66),
`tests/lab/results/L66-<platform>.md`). It is the client's behaviour, not the device's.

- **`network_cli` keys a host by `ansible_host`, the address in Ansible's inventory, not by the
  port49 name.** Both ssh types filed the first contact under the address.
    - `ansible_libssh_config_file` naming an ssh_config with `HostKeyAlias` is not honoured. The key
      still went under the address.
    - So an address changed for a device in the source of truth (a dynamic inventory built from it,
      the usual case) is a first contact for Ansible.
    - Measured
  ([L66](https://blanketfish.github.io/port49/latest/reference/lab-register/#l66) (e)): with `host_key_auto_add`, both `libssh` and `paramiko` connected to another host at
  the new address and presented it the token.
- **The lookup closes that gap before it mints.** For a device on `network_cli`, it compares the
  keys filed under the port49 name with the keys filed under the address in `~/.ssh/known_hosts`.

    A device is on `network_cli` when `ansible_connection` is `network_cli` or
    `ansible.netcommon.network_cli`, or when none is visible and `ansible_network_os` is set. The
    address is `ansible_host`, else the inventory name, and `[address]:port` when `ansible_port` is
    not 22.

    *Measured on [L66](https://blanketfish.github.io/port49/latest/reference/lab-register/#l66) (e3),
    2026-10-16 (`tests/lab/results/L66-arista_eos.md`):*

    - *With a different key already filed under the new address, it refused for both `libssh` and
      `paramiko` before any mint.*
    - *At a new address with no entry, it copies the device's key there. `libssh` with
      `host_key_auto_add` still accepted the other host's key and presented the token (`paramiko`
      refused), so do not enable `host_key_auto_add` with `ssh_type: libssh`.*
    - *Measured also without `host_key_auto_add`
      ([L66](https://blanketfish.github.io/port49/latest/reference/lab-register/#l66) (e3d)): the lookup
      copies the name's key to a new address, and the play logs in at the device's own address.
      Both `libssh` and `paramiko` refuse another host's key at a moved address without presenting
      the token.*

    **With the lookup, run `network_cli` without `host_key_auto_add`, for either ssh type.** Only a
    device's very first contact (case 4 in the list below) needs its key filed some other way: connect once with
    [`port49 ssh`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-ssh), or file a key from `ssh-keyscan` after checking it on the console.

    What the lookup does for each case:

    1. Name has keys, address has none: it files them under the address, then mints.
    2. Both have keys, and a key type in both differs: it mints nothing and fails with
       `host_key_changed`. The message gives both fingerprints and the command that clears the stale
       address, for example `ssh-keygen -R '[10.0.0.9]:2222' -f /home/<user>/.ssh/known_hosts`. Check
       the device's key on its console first. Run the command only if the address now belongs to
       this device.
    3. Name has none, address has keys: it copies them under the name, then mints. If no user
       known_hosts file is writable, it warns and mints anyway.
    4. Neither has a key: a first contact, as before.
    5. A key of the address that `@revoked` or `RevokedHostKeys` revokes fails with
       `host_key_revoked`.

    The details of the check:

    - `known_hosts_file` is the file to check, if `ansible_ssh_common_args` or the ssh type points
      Ansible elsewhere. It defaults to `~/.ssh/known_hosts`.
    - In workload mode, every device is checked before the one mint.
    - The port is `ansible_port`, else `ansible_ssh_port`.
    - If your ssh_config gives the device a `HostKeyAlias`, the keys filed under the alias count as
      the name's. A key type where the name and the alias disagree fails with `host_key_changed`. A
      `KnownHostsCommand` fails with `host_key_uncheckable`: the lookup cannot run it as ssh does.
    - The check runs before the connection. It cannot see a key that changes later, and libssh
      accepts one (see the libssh bullet below).
    - A device not on `network_cli` is not checked. Use the `HostKeyAlias` setting below there.
      Which settings decide that:
        - For a device other than the current host, only its own `hostvars` count. A `localhost`
          play's `ansible_connection: local` does not turn off the check for it.
        - For the current host, its inventory `ansible_connection` and its play's `vars:` both
          count, and either one naming `network_cli` runs the check. So an inventory `ssh` under a
          play's `network_cli` is checked, as Ansible connects with `network_cli`.
        - An `ansible_connection` that reaches the lookup still templated (`"{{ conn }}"`) counts
          as `network_cli`.
    - A port49 name that is not a host in Ansible's inventory has no address the lookup can check.
      An example is an inventory name `l66a` minting `lookup('port49.client.token', p49_name)` for
      `srx1`.
        - Minted on a host that connects with `network_cli`, it fails with `host_key_uncheckable` and
          mints nothing. Name the inventory host by its port49 name and mint for `inventory_hostname`.
        - On any other connection it mints, unchecked, as for any device not on `network_cli`.

- **Never set `host_key_auto_add` with `ansible_network_cli_ssh_type: libssh`.** libssh appended
  the first contact and kept the file's comments and `@revoked` and `@cert-authority` lines. But
  given a changed key for a host it knew, **it accepted the new key, logged in and presented the
  token** ([L66](https://blanketfish.github.io/port49/latest/reference/lab-register/#l66) (c), (e3b)).
  Without `host_key_auto_add`, and with the lookup's copy of the name's key at the address, libssh
  refused another host's key and presented nothing
  ([L66](https://blanketfish.github.io/port49/latest/reference/lab-register/#l66) (e3d)).
- **`paramiko` with `host_key_auto_add` refused a changed key before authentication.** No TACACS+
  exchange happened and the token was never presented. It has two costs:

    - **It refuses a known_hosts file that holds an `@revoked` or `@cert-authority` line**
      (`InvalidHostKey`), so the play fails before connecting. That fails loudly and closed, but it
      means `port49 ssh`'s revocation lines and Paramiko cannot share a file.
    - **On a first contact it rewrites the file** and drops every comment.

    Of the two `network_cli` paths, this is the one that refuses a changed key. A first contact is
    still accepted.

    With the lookup, an address changed in the inventory is not a first contact when the
    device's name holds a key. The lookup copies the name's key to the new address first, so
    `paramiko` meets a changed key and refuses it
    ([L66](https://blanketfish.github.io/port49/latest/reference/lab-register/#l66) (e3b), (e3d)). It
    stays a first contact for a device whose name holds no key.

- **Where the connection runs OpenSSH** (`ansible.builtin.ssh`), set:

    ```yaml title="group_vars/all.yml"
    ansible_ssh_extra_args: "-o HostKeyAlias={{ inventory_hostname }} -o StrictHostKeyChecking=accept-new"
    ```

    This files keys under the port49 name, as `port49 ssh` and the Python client do (the name is
    lowercased, as they lowercase it). This is the measured path that closes the gap
    ([L66](https://blanketfish.github.io/port49/latest/reference/lab-register/#l66) (e)): with the alias,
    an address moved to another host was refused, and the token was never presented to it.

    Without `accept-new`, a first contact is `Host key verification failed.`

    **Do not set `host_key_checking = False`.** Ansible then passes `StrictHostKeyChecking=no`
    ahead of your extra args, which overrides `accept-new`. OpenSSH still withholds a password from
    a host whose key changed, but a first contact is accepted unchecked.

    - **One inventory name per address.** `ansible.builtin.ssh` keys its ControlPath on address,
      port and user. Measured ([L66](https://blanketfish.github.io/port49/latest/reference/lab-register/#l66) (e2)): a second inventory name at the same address reused the
      first name's open master, and its own `HostKeyAlias` was never looked up.
    - **For `raw` against Junos, also set `ansible_ssh_use_tty: false`.** The plugin runs `raw`
      with `ssh -tt`. The Junos CLI ran the command at once, then held the session open until the
      play was killed.

- **A re-keyed device has two entries**: the name (`port49 ssh`, Python, `ansible.builtin.ssh` with
  the alias) and the address (`network_cli`). Remove both with `ssh-keygen -R`:

    ``` title="On your workstation"
    ssh-keygen -R leaf1
    ssh-keygen -R 10.0.0.11
    ```

