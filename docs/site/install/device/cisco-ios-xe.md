---
title: Cisco IOS XE
description: Set up a Cisco IOS XE router so people log in through port49, and what to do when you are locked out partway.
---

# Cisco IOS XE

## Before you start

This page sets up a Cisco IOS XE router so people log in through port49, and port49 decides what each may run. It needs a short wait for the inventory to load. It is the [Set up a device](index.md) step of the install and ends when the router works.

You need:

- SSH access to the router.
- One running port49d server, or two. Leave the router out of the inventory until the step that adds it ([why and how](../devices/index.md#set-up-later)).
- IOS XE 17.18.1 or later for TLS. Plain TCP works on older releases.
- The break-glass account's name in [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames) in `port49d.yaml`. Without it, port49's log leaves that name out.

!!! warning "While port49 answers, the router refuses break-glass"
    [Break-glass](index.md#break-glass) is the router's own local account, and port49 refuses it on purpose, so that everyone logs in under their own name. If port49 has a problem, the router can refuse every login for a few seconds, break-glass included. Wait ten seconds and try again. [Get in with break-glass](../../fix/break-glass.md) has what to do when port49 is down.

## Load the configuration

Load one file from `deploy/device-aaa/`:

- [`cisco_iosxe.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxe.cfg) uses TACACS+ on port 49. Over plain TCP the shared secret only obscures the traffic.
- [`cisco_iosxe-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxe-tls.cfg) uses TLS.

Replace every placeholder first. The [placeholders table](index.md#placeholders) says what each one is, and which lines to delete if you have one port49d server.

What the file does, in the order it does it:

- **Who may log in:** the router asks port49 for every login and exec session. It uses its own accounts only when no port49d answers.
- **What they may run:** commands at levels 1, 7 and 15, and configuration commands, are each asked of port49 first.
- **What happens without port49:** the enable password is asked of port49 alone. The router never falls back to a local enable.
- **What port49 hears:** the router sends port49 a record of every login and command.
- **The console** follows the same lists as SSH.

Keep the file's order. Its last line turns on command authorization, and from then on port49 refuses break-glass's commands over SSH.

### If you use TLS, do this first

The TLS file needs a device certificate on the router. Do these steps before the paste, and always set `tls port` to port49d's TLS port: without it the router dials 6049.

1. Make the key. If your CA publishes no revocation list, set `revocation-check` in the two `crypto pki trustpoint` blocks at the top of the file to match what your CA publishes.

    ```text title="On the device"
    crypto key generate ec keysize 256 label <CERT_ID>
    ```

2. Paste the two `crypto pki trustpoint` blocks from the top of the file, then give the router your root and your intermediate. At each prompt, paste the certificate, then type `quit` on a line by itself, and answer `yes` when it asks whether to accept it.

    ```text title="On the device"
    crypto pki authenticate port49-root
    crypto pki authenticate <CERT_ID>
    ```

3. Ask for the certificate, have your CA sign the request, and load the answer. Paste the signed certificate at the prompt, then type `quit`.

    ```text title="On the device"
    crypto pki enroll <CERT_ID>
    crypto pki import <CERT_ID> certificate
    ```

Then paste the rest of the file in step 3 of the next section, from `aaa new-model` on.

## Paste it, step by step

!!! warning "Set an enable secret first, and paste without a pause"
    Right after `aaa new-model`, anyone at the console gets a prompt at level 1, and `enable` gives level 15. That lasts until the default login list is in. Without an enable secret, `enable` asks for nothing.

On a router that doesn't use port49 yet:

1. Log in with the admin account you use today, and create the break-glass account and the enable secret. Keep both together.

    ```text title="On the device"
    configure terminal
    username <BREAKGLASS_USER> privilege 15 secret <a password only you know>
    enable secret <a secret only you know>
    end
    ```

2. Log in over SSH with break-glass. Keep that session open.

    ```sh title="On your workstation"
    ssh <BREAKGLASS_USER>@<ROUTER>
    ```

3. Type `configure terminal`, then paste the whole file, in its order and without a pause. When it has finished, look for refused lines.
4. If the router isn't in the inventory yet, add it on every port49d it uses ([how](index.md#add-to-the-inventory)). Then wait 1 minute over TCP, or 2 minutes over TLS. The router can answer by itself that long without asking port49.
5. Log in over SSH as a port49 user, and save ([`port49 ssh`](../../reference/commands.md#port49-ssh)). Do this before you close the pasting session. Once port49 serves the router, it refuses break-glass's commands, also in that session.

    ```sh title="On your workstation"
    port49 login
    port49 ssh <ROUTER>
    ```

    ```text title="On the device"
    write memory
    ```

A refused line shows one of two messages:

- `port49: this session was not authenticated by port49`: you are locked out partway. Go to [Locked out partway](#locked-out-partway).
- `% Invalid input detected`: probably a placeholder wasn't replaced. If break-glass still works in this session, correct it and paste again.

On 17.18.02 over plain TCP, the router prints a security warning for each `tacacs server`. The line is accepted, so keep pasting.

These steps were tested over plain TCP only. On a router that uses port49 already, paste with a port49 login that may configure it.

## Check that it works

1. Log in as a port49 user ([`port49 login`](../../reference/commands.md#port49-login), then [`port49 ssh`](../../reference/commands.md#port49-ssh)), and ask the router for your privilege level.

    ```sh title="On your workstation"
    port49 login
    port49 ssh <ROUTER> -- show privilege
    ```

    ```text title="You should see"
    Current privilege level is 15
    ```

    The level is the one your policy gives you. With [your first policy](../first-policy.md) you are an admin, so it is 15.

2. Check that port49d saw the login. Look for a `redeem` record with `"verdict":"permit"` (with containers or Helm, read the port49d container's log instead).

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

3. Check that the router refuses break-glass while port49d answers. That is correct. Also test that it gets you in when port49d is stopped, before you need it: [how to test it](index.md#break-glass-password).

    ```sh title="On your workstation"
    ssh <BREAKGLASS_USER>@<ROUTER>
    ```

## Locked out partway

You are locked out when a refused line shows `port49: this session was not authenticated by port49`, or when your session can run nothing more. Break-glass can't paste the file while port49d answers, over SSH or on the console.

**Can you log in with a port49 account that may configure this router?**

**Yes.**

1. Log in over SSH, as in step 5 above, and type `configure terminal`. If the prompt ends in `>`, type `enable` first. Until the line `aaa authentication enable default group port49` is in, it asks for the router's own secret. After that line, it asks port49 alone, and the router never falls back to its own secret.
2. Paste the whole file again. For the TLS file, start at `aaa new-model`. The router can stay in the inventory, and port49d can keep running. This works once the default exec list is in.

**No.** Use break-glass, which means taking the router out of port49's hands:

1. Take the router out of the inventory on every port49d it uses. If the inventory is synced from NetBox or Nautobot, change it there, or the next sync puts the router back. port49 users can't log in until you put it back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. With an inventory file, one removal always passes. With NetBox or Nautobot in a fleet of fewer than ten devices, the sync's 10% limit refuses it, so [raise the limits for this change](../../operate/devices/remove-many.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2 minutes over TLS.
3. Log in over SSH with break-glass, type `configure terminal`, and paste the whole file again. For the TLS file, start at `aaa new-model`.
4. Put the router back in the inventory, and lower the limit again. Then go on with step 4 of the paste.

### If you can't leave port49d running

Stopping port49d takes port49 away from every device it serves. In two cases only, stop port49d on every server the router uses, in place of steps 1 and 2:

- port49d can't reach its store. port49 works for no device then anyway. After the paste, type `end` and save with `write memory` in that session before you start port49d again.
- The router is the only device in the inventory. port49d refuses an empty inventory.

## Turn it off again

!!! warning "Set an enable secret and keep a session open"
    Check that an enable secret is set. Keep your session open until break-glass has logged in again over SSH and on the console. If you stop partway, a port49 user can't log in once `aaa authorization exec default local` is in.

1. Take the router out of the inventory and wait, as in steps 1 and 2 of [Locked out partway](#locked-out-partway).
2. Log in over SSH with break-glass, type `configure terminal`, and enter these lines in this order. If you named the servers differently, use your names in the last two lines:

    ```text title="On the device"
    no aaa authorization commands 15 default group port49 local
    no aaa authorization config-commands
    no aaa authorization commands 7 default group port49 local
    no aaa authorization commands 1 default group port49 local
    no privilege exec level 7 clear counters
    no aaa accounting commands 15 default start-stop group port49
    no aaa accounting commands 7 default start-stop group port49
    no aaa accounting commands 1 default start-stop group port49
    no aaa accounting exec default start-stop group port49
    no aaa authentication enable default group port49
    aaa authorization exec default local
    aaa authentication login default local
    no aaa authorization console
    line con 0
     no authorization commands 15 CONSOLE
     no authorization commands 7 CONSOLE
     no authorization commands 1 CONSOLE
     no authorization exec CONSOLE
     no login authentication CONSOLE
    exit
    no aaa authorization commands 15 CONSOLE local
    no aaa authorization commands 7 CONSOLE local
    no aaa authorization commands 1 CONSOLE local
    no aaa authorization exec CONSOLE local
    no aaa authentication login CONSOLE local
    no aaa group server tacacs+ port49
    no tacacs server port49-1
    no tacacs server port49-2
    ```

3. Check that break-glass logs in again over SSH and on the console. On the console it starts at level 1, and `enable` with the router's own secret raises it.
4. Save with `write memory`.

The `CONSOLE` lines are for a router with the console's own lists on. After the last line, the router doesn't ask port49 any more.

## What we haven't tested

- Pasting the TLS file in two parts, and pasting on a router that already had a finished file.
- Pasting the file while port49d can't reach its store, then saving in that same session before you start port49d again.
- A hardware console, and the console over TLS.
- Taking port49 off: saving, a reload, or the TLS file. The list leaves the TLS trustpoints.
- Other releases and hardware. We tested a Catalyst 8000V on 17.13.01a and 17.18.02.

[How Cisco IOS XE behaves, and how we tested it](../../reference/platforms/cisco-ios-xe.md) has every measurement behind this page.
