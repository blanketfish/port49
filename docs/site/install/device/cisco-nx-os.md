---
title: Cisco NX-OS
description: Set up a Cisco NX-OS switch so people log in through port49, and what to do when you are locked out partway.
---

# Cisco NX-OS

## Before you start

This page sets up a Cisco NX-OS switch so people log in through port49, and port49 decides what each may run. It is the [Set up a device](index.md) step of the install and ends when the switch works.

You need:

- SSH access to the switch.
- One running port49d server, or two. Leave the switch out of the inventory until the step that adds it ([why and how](../devices/index.md#set-up-later)).
- NX-OS 10.6(1)F or later for TLS. Plain TCP works on older releases.
- The break-glass account's name in [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames) in `port49d.yaml`. Without it, port49's log leaves that name out.

!!! warning "While port49 answers, the switch refuses break-glass"
    [Break-glass](index.md#break-glass) is the switch's own local account, and port49 refuses it on purpose, so that everyone logs in under their own name. If port49 has a problem, the switch can refuse logins for a while, break-glass included. [Get in with break-glass](../../fix/break-glass.md) has what to do.

## Load the configuration

Load one file from `deploy/device-aaa/`:

- [`cisco_nxos.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_nxos.cfg) uses TACACS+ on port 49.
- [`cisco_nxos-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_nxos-tls.cfg) uses TLS.

Replace every placeholder first. The [placeholders table](index.md#placeholders) says what each one is, and which lines to delete if you have one port49d server.

What the file does, in the order it does it:

- **Who may log in:** the switch asks port49 for every login. It uses its own accounts only when no port49d answers.
- **What they may run:** every command is asked of port49 first, then local if no port49d answers.
- **What port49 hears:** the switch sends port49 an accounting record of what runs.
- **Configuration commands:** once `aaa authorization config-commands` is on, port49 decides every configuration line.
- **The console** follows the login list, so port49 refuses break-glass there too.

Keep the file's order. The accounting line must come before `aaa authorization config-commands`. Once that line is on, a later accounting line is refused, and the switch is left without accounting records.

The file has no `deadtime` line. [What you gain and lose if you add one](../../reference/platforms/cisco-nx-os.md#deadtime). With a single port49d, leave it out.

### If you use TLS, do this first

The TLS file needs a device certificate on the switch, and a port.

1. Make the key.

    ```text title="On the device"
    crypto key generate rsa label <CERT_ID> exportable modulus 2048
    ```

2. Authenticate your root and your intermediate with `crypto ca authenticate`, then run `crypto ca enroll <CERT_ID>`. Name `<SERVER_NAME>` as the alternate subject name.
3. Have your CA sign the request, then load the answer.

    ```text title="On the device"
    crypto ca import <CERT_ID> certificate
    ```

4. Always set the port in the file to port49d's TLS port: without it the switch dials 49.

## Paste it, step by step

On a switch that doesn't use port49 yet:

1. Log in with the admin account you use today, and create the break-glass account.

    ```text title="On the device"
    configure terminal
    username <BREAKGLASS_USER> role network-admin password <a password only you know>
    end
    ```

2. Log in over SSH with break-glass.

    ```sh title="On your workstation"
    ssh <BREAKGLASS_USER>@<SWITCH>
    ```

3. Type `configure terminal`, paste the whole file, in its order, and look for an error line. The prompt stays at `(config)#` after `end` for break-glass. That is expected.
4. If the switch isn't in the inventory yet, add it on every port49d it uses ([how](index.md#add-to-the-inventory)).
5. Save as a port49 user: log in ([`port49 login`](../../reference/commands.md#port49-login)), then over SSH ([`port49 ssh`](../../reference/commands.md#port49-ssh)), then save. Until then the new configuration is only in memory.

    ```sh title="On your workstation"
    port49 login
    port49 ssh <SWITCH>
    ```

    ```text title="On the device"
    copy running-config startup-config
    ```

On a switch that uses port49 already, paste with a port49 login that may configure it. port49 also gets accounting records for the user `admin`, with no address. They are not changes of yours.

The paste steps were tested over plain TCP only.

## Check that it works

1. Check that the accounting line is there. With the switch in the inventory and port49d answering, do this as a port49 user: break-glass's commands are refused by then.

    ```sh title="On your workstation"
    port49 login
    port49 ssh <SWITCH> -- show running-config aaa
    ```

    The output must show `aaa accounting default group port49`. If it doesn't, the switch has the old order, or the line was refused. port49 still decided every command. Add the line:

    ```text title="On the device"
    configure terminal
    aaa accounting default group port49
    end
    copy running-config startup-config
    ```

    To find such switches in your backups, look for `aaa authorization config-commands default group port49 local` without `aaa accounting default group port49`.

2. Check that port49d saw the login. Look for a `redeem` record with `"verdict":"permit"` (with containers or Helm, read the port49d container's log instead).

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

3. Check that the switch refuses break-glass while port49d answers, over SSH and on the console. That is correct. Also test that it gets you in when port49d is stopped, before you need it: [how to test it](index.md#break-glass-password).

## Locked out partway

You are locked out when your session can run nothing more, or a port49 user can't log in. Break-glass is refused while port49d answers, over SSH and on the console.

**Can you log in with a port49 account that may configure this switch?**

**Yes.** Log in over SSH, type `configure terminal`, and paste the whole file again.

**No.** Take the switch out of port49's hands, and use break-glass:

1. Take the switch out of the inventory on every port49d it uses. If the inventory is synced from NetBox or Nautobot, change it there, or the next sync puts the switch back. port49 users can't log in until you put it back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. With an inventory file, one removal always passes. With NetBox or Nautobot in a fleet of fewer than ten devices, the sync's 10% limit refuses it, so [raise the limits for this change](../../operate/devices/remove-many.md#a-deliberate-large-removal).
3. Log in over SSH with break-glass, type `configure terminal`, paste the whole file again, and save. The lab did this over SSH only.
4. Put the switch back in the inventory, and lower the limit again.

If a paste stopped after the login list, the pasting session could still run a command. If it stopped after the `commands` line or the `config-commands` line, its next command was refused.

### If you can't leave port49d running

Stopping port49d takes port49 away from every device it serves. If you can't take the switch out of the inventory, stop every port49d the switch uses. Break-glass then gets in, over SSH and on the console. The lab pasted the file again over SSH only.

## Turn it off again

We haven't tested taking port49 off an NX-OS switch. Before you try, take the switch out of the inventory so break-glass can log in, and keep a session open.

## What we haven't tested

- Pasting the TLS file. The paste order was tested over plain TCP.
- Taking port49 off the switch.
- Other releases. We tested Nexus 9300v 10.4(2)F over plain TCP and 10.6(2)F over both.

[How Cisco NX-OS behaves, and how we tested it](../../reference/platforms/cisco-nx-os.md) has every measurement behind this page.
