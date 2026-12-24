---
title: Arista EOS
description: Set up an Arista EOS switch so people log in through port49, and what to do when you are locked out partway.
---

# Arista EOS

## Before you start

This page sets up an Arista EOS switch so people log in through port49, and port49 decides what each may run. It needs a short wait for the inventory to load. It is the [Set up a device](index.md) step of the install and ends when the switch works.

You need:

- SSH access to the switch.
- One running port49d server, or two. Leave the switch out of the inventory until the step that adds it ([why and how](../devices/index.md#set-up-later)).
- EOS 4.36.1F or later for TLS. Plain TCP works on older releases.
- The break-glass account's name in [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames) in `port49d.yaml`. Without it, port49's log leaves that name out.

!!! warning "While port49 answers, the switch refuses break-glass"
    [Break-glass](index.md#break-glass) is the switch's own local account, and port49 refuses it on purpose, so that everyone logs in under their own name. If port49 has a problem, the switch can refuse every login for a few seconds, break-glass included. Wait ten seconds and try again. [Get in with break-glass](../../fix/break-glass.md) has what to do when port49 is down.

!!! warning "A switch on the earlier enable list is open"
    The earlier reference file had `aaa authentication enable default group port49 local`. With no enable password set, anyone at the console can get full control. Set an enable password now, then change the list to the reference's. [The details](../../reference/platforms/arista-eos.md#still-on-the-earlier-enable-list).

## Load the configuration

Load one file from `deploy/device-aaa/`:

- [`arista_eos.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/arista_eos.cfg) uses TACACS+ on port 49.
- [`arista_eos-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/arista_eos-tls.cfg) uses TLS.

Replace every placeholder first. The [placeholders table](index.md#placeholders) says what each one is, and which lines to delete if you have one port49d server.

What the file does, in the order it does it:

- **Who may log in:** the switch asks port49 for every login and exec session. It uses its own accounts only when no port49d answers.
- **What they may run:** every command is asked of port49 first.
- **What happens without port49:** the enable password is asked of port49 alone, with no local fallback.
- **What port49 hears:** the switch sends port49 a record of every login and command.

Keep the file's order. Its last line turns on command authorization, and from then on port49 refuses break-glass's commands.

The file also carries two console lines, commented out. Leave them off: [why, and how to turn them on](../../reference/platforms/arista-eos.md#turn-on-the-console-lines).

### If you use TLS, do this first

The TLS file needs a device certificate on the switch, and two settings.

1. Make the key and a signing request on the switch.

    ```text title="On the device"
    security pki key generate rsa 2048 <CERT_ID>.key
    security pki certificate generate signing-request key <CERT_ID>.key parameters common-name <SERVER_NAME>
    ```

2. Have your CA sign the request. Copy the signed certificate, the intermediate and the root into `certificate:` on the switch, under the names in the file's ssl profile.
3. Always set the `port` in the file to port49d's TLS port: without it EOS dials 300. Configure the host by the address its certificate names, because EOS refuses a certificate that doesn't name it.
4. EOS sends only its own certificate. Set [`tls_listener.intermediates_file`](../../reference/config/port49d.md#tls_listener-intermediates_file) in `port49d.yaml`, so port49d can verify it.

## Paste it, step by step

On a switch that doesn't use port49 yet:

1. Log in with the admin account you use today. Create the break-glass account and the enable password, and keep both together.

    ```text title="On the device"
    enable
    configure
    username <BREAKGLASS_USER> privilege 15 role network-admin secret <a password only you know>
    enable password <a password only you know>
    end
    show running-config | include ^enable password
    ```

    The last command must print a line.

2. Log in over SSH with break-glass. Keep that session open.

    ```sh title="On your workstation"
    ssh <BREAKGLASS_USER>@<SWITCH>
    ```

3. Type `enable`, then `configure`, and paste the whole file, in its order and without a pause. When it has finished, look for refused lines.
4. If the switch isn't in the inventory yet, add it on every port49d it uses ([how](index.md#add-to-the-inventory)). Then wait 1 minute over TCP, or 2 minutes over TLS, in case the switch still answers by itself.
5. Log in over SSH as a port49 user, and save from there ([`port49 ssh`](../../reference/commands.md#port49-ssh)). Do this before you close the pasting session. Once port49 serves the switch, it refuses break-glass's commands, also in that session.

    ```sh title="On your workstation"
    port49 login
    port49 ssh <SWITCH>
    ```

    ```text title="On the device"
    write memory
    ```

A refused line shows one of two messages:

- `port49: this session was not authenticated by port49`: you are locked out partway. Go to [Locked out partway](#locked-out-partway).
- `% Invalid input`: if break-glass still works in this session, probably a placeholder wasn't replaced. Correct it and paste the whole file again.

These steps were tested over plain TCP only. On a switch that uses port49 already, paste with a port49 login that may configure it.

## Check that it works

1. Log in as a port49 user ([`port49 login`](../../reference/commands.md#port49-login), then [`port49 ssh`](../../reference/commands.md#port49-ssh)), and ask the switch for your privilege level.

    ```sh title="On your workstation"
    port49 login
    port49 ssh <SWITCH> -- show privilege
    ```

    ```text title="You should see"
    Current privilege level is 15
    ```

    The level is the one your policy gives you. With [your first policy](../first-policy.md) you are an admin, so it is 15.

2. Check that port49d saw the login. Look for a `redeem` record with `"verdict":"permit"` With containers, run `docker compose logs port49d | grep '"event":"redeem"'` in the Compose folder. With Helm, run `kubectl -n port49 logs port49-port49d-0 | grep '"event":"redeem"'`.

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

3. Check that the switch refuses break-glass while port49d answers. That is correct. Also test that it gets you in when port49d is stopped, before you need it: [how to test it](index.md#break-glass-password).

    ```sh title="On your workstation"
    ssh <BREAKGLASS_USER>@<SWITCH>
    ```

## Locked out partway

You are locked out when a refused line shows `port49: this session was not authenticated by port49`, or when your session can run nothing more. Break-glass can't paste the file while port49d answers, over SSH or on the console.

**Can you log in with a port49 account that may configure this switch?**

**Yes.**

1. Log in over SSH, as in step 5 above, and type `configure`. If the prompt ends in `>`, type `enable` before `configure`. Until the line `aaa authentication enable default group port49` is in, it asks for the switch's own enable password. After that line, it asks port49 alone.
2. Paste the whole file again. The switch can stay in the inventory.

**No.** Use break-glass, which means taking the switch out of port49's hands:

1. Take the switch out of the inventory on every port49d it uses. If the inventory is synced from NetBox or Nautobot, change it there, or the next sync puts the switch back. port49 users can't log in until you put it back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. With an inventory file, one removal always passes. With NetBox or Nautobot in a fleet of fewer than ten devices, the sync's 10% limit refuses it, so [raise the limits for this change](../../operate/devices/remove-many.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2 minutes over TLS.
3. Log in over SSH with break-glass. Type `enable`, then `configure`, and paste the whole file again.
4. Put the switch back in the inventory, and lower the limit again. Then go on with step 4 of the paste.

### If you can't leave port49d running

Stopping port49d takes port49 away from every device it serves. In two cases only, stop port49d on every server the switch uses, in place of steps 1 and 2:

- port49d can't reach its store. port49 works for no device then anyway. After the paste, type `end` and save with `write memory` in that session before you start port49d again.
- The switch is the only device in the inventory. port49d refuses an empty inventory.

## Turn it off again

!!! warning "Set an enable password and keep a session open"
    Check that the switch's own enable password is set. If the two console lines are on, take them off first, the enable line first. Keep your session open until break-glass has logged in again over SSH and on the console.

1. Take the switch out of the inventory and wait, as in steps 1 and 2 of [Locked out partway](#locked-out-partway).
2. Log in over SSH with break-glass, type `enable`, then `configure`, and enter these lines in this order, with your own values:

    ```text title="On the device"
    no aaa authorization commands all default group port49 local
    no aaa accounting commands all default start-stop group port49
    no aaa accounting exec default start-stop group port49
    no aaa authentication enable default group port49
    no aaa authorization exec default group port49 local
    no aaa authentication login default group port49 local
    no aaa group server tacacs+ port49
    no tacacs-server host <PORT49_2> vrf <MGMT_VRF>
    no tacacs-server host <PORT49_1> vrf <MGMT_VRF>
    no ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>
    ```

3. Check that break-glass logs in again over SSH and on the console, and reaches configuration mode in both.
4. Save with `write memory`. `show startup-config | include tacacs|port49` should print nothing.

## What we haven't tested

- Pasting on a switch that already had a finished file.
- Saving after stopping port49d so that it can't reach its store.
- Taking port49 off: saving, a reload, or the TLS file.
- The source-interface clause, and a `timeout` or dead-time line.
- Other releases and hardware. We tested vEOS-lab 4.31.2F over plain TCP and cEOS-lab 4.36.3M over both.

[How Arista EOS behaves, and how we tested it](../../reference/platforms/arista-eos.md) has every measurement behind this page.
