---
title: Set up Cisco IOS XE
description: Set up a Cisco IOS XE router so people log in through port49, and what to do when you are locked out partway.
---

# Cisco IOS XE

Set up an IOS XE router or switch to use port49 for logins and to check every command.

## Before you start

You need:

- An admin login over SSH, and a copy of the running configuration to go back to.
- port49d running, and a [policy](../first-policy.md) that lets you configure this router.
- The router [out of the inventory](../devices/index.md#set-up-later) until step 4 adds it.
- A name and password for [break-glass](index.md#break-glass), the router's own local account. Put the name in
  [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames), or port49's log leaves it out.
- For TLS, IOS XE 17.18.1 or later.

!!! warning "While port49 answers, the router refuses break-glass"
    It does so [on purpose](index.md#break-glass), over SSH and on the console. To use it, take the router out of the inventory or stop
    port49d: [Get in with break-glass](../../troubleshoot/break-glass.md).

## Load the configuration

Copy the configuration and replace every [placeholder](index.md#placeholders).

=== "TCP (port 49)"

    ```text title="On the device"
    --8<-- "deploy/device-aaa/cisco_iosxe.cfg"
    ```

=== "TLS"

    ```text title="On the device"
    --8<-- "deploy/device-aaa/cisco_iosxe-tls.cfg"
    ```

What it does:

- **Who may log in:** port49 decides. Local accounts count only when no port49d answers.
- **What they may run:** port49 is asked about every command at levels 1, 7 and 15. `enable` asks port49 alone.
- **What port49 records:** every login and command.
- **The console** asks port49 too, unless you add the [optional console lines](#console-lines).

Keep the order: after its last line, port49 refuses break-glass's commands over SSH. Never add `if-authenticated`, which permits
every command when port49d reports an error.

### If you use TLS, do this first

1. Set `tls port` in the configuration to port49d's TLS port. Without it the router dials 6049.
2. Set `revocation-check` in the two `crypto pki trustpoint` blocks to match what your CA publishes. In configuration mode, make the router's private key,
   then paste only those two blocks.

    ```text title="On the device"
    crypto key generate ec keysize 256 label <CERT_ID>
    ```

3. Load your root and your intermediate, ask for the certificate, and load what your CA signed. After each certificate you paste, type
   `quit` on a line by itself.

    ```text title="On the device"
    crypto pki authenticate port49-root
    crypto pki authenticate <CERT_ID>
    crypto pki enroll <CERT_ID>
    crypto pki import <CERT_ID> certificate
    ```

In step 3 of the paste, start at `aaa new-model`. IOS XE doesn't check the name in port49d's certificate, so trust only your own CA.

### Optional: let break-glass in on the console {#console-lines}

Leave these lines out unless you need them. With them, the console doesn't ask port49: any local password works there.

Set the enable secret first. Then put the lines into your copy of the configuration, right above `aaa authorization console`, and paste the whole
configuration again:

```text title="On the device"
aaa authentication login CONSOLE local
aaa authorization exec CONSOLE local
aaa authorization commands 1 CONSOLE local
aaa authorization commands 7 CONSOLE local
aaa authorization commands 15 CONSOLE local
line con 0
 login authentication CONSOLE
 authorization exec CONSOLE
 authorization commands 1 CONSOLE
 authorization commands 7 CONSOLE
 authorization commands 15 CONSOLE
exit
```

[All about these lines](../../agents/platforms/cisco-ios-xe.md#console-lists).

## Paste it, step by step

!!! warning "Set the enable secret first, and paste without a pause"
    From `aaa new-model` until the default login list, the console asks for no password. Without an enable secret, anyone there can get
    level 15.

1. Create the break-glass account and the enable secret. Store both together.

    ```text title="On the device"
    configure terminal
    username <BREAKGLASS_USER> privilege 15 secret <a password only you know>
    enable secret <a secret only you know>
    end
    ```

2. Log in over SSH with break-glass from a second window, and keep that session open until the end.
3. Type `configure terminal`. Paste the whole configuration, in its order and without a pause. A security warning for each server is normal over TCP.
   Then look for refused lines:
    - `port49: this session was not authenticated by port49`: go to [Locked out partway](#locked-out-partway).
    - `% Invalid input detected`: probably a placeholder wasn't replaced. Correct it and paste again.
4. If the router isn't in the inventory yet, add it on every port49d it uses ([how](index.md#add-to-the-inventory)). Then wait 1 minute over
   TCP, or 2 minutes over TLS, because the router may still answer by itself.
5. Log in as a port49 user, and save: run [`port49 login`](../../reference/commands/port49.md#port49-login) and
   [`port49 ssh <ROUTER>`](../../reference/commands/port49.md#port49-ssh), then type `write memory` on the router. Break-glass can't save.
   Once port49 serves the router, it refuses break-glass's commands, also in the session you pasted in.

We tested these steps over plain TCP only. On a router that uses port49 already, paste with a port49 login that may configure it.

## Check that it works

1. In the port49 session, type `show privilege`. An admin sees `Current privilege level is 15`.
2. Find the login in port49's log: a line with `"verdict":"permit"` and your router's name.

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

    Containers: `docker compose logs port49d` instead of `journalctl`. Helm:
    `kubectl -n port49 logs -l app.kubernetes.io/component=port49d --tail=-1`.

3. Log in with break-glass. The router must refuse it now. Also
   [test that it gets you in, before you need it](index.md#break-glass-password).

### When port49 can't answer

- **port49d is stopped:** break-glass logs in at once, over SSH and on the console, at level 15.
- **port49d can't reach its store:** nobody gets in, break-glass included, until port49d stops listening. That takes about 6 seconds, at
  most 11.
- **No server answers at all,** as after a power cut: a login takes 10 to 80 seconds and each command 10. Give it two minutes.
- **Sessions already open** get `% Authorization failed.` for each command.
- **After port49d comes back,** the router refuses port49 logins for up to 39 seconds, or 67 over TLS. Break-glass works meanwhile.
- **Every local account works at those times.** Once port49 logins and break-glass both work, delete the others.

## Locked out partway

**Can you log in with a port49 account that may configure this router?**

**Yes.** Log in with it over SSH. If the prompt ends in `>`, type `enable`. It asks for the router's own secret, until the enable line of the configuration is in. Then type `configure terminal` and paste the whole configuration again, for TLS from `aaa new-model` on.

**No.** Use break-glass:

1. Take the router out of the inventory on every port49d it uses. If it comes from NetBox or Nautobot, change it there, or the next sync
   puts the router back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. With fewer than ten devices from NetBox or Nautobot, [approve the removal](../../operate/devices/held-changes.md#allow-a-held-change)
   first. If port49d refuses the change, [raise the limit](../../operate/devices/remove-many.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2
   minutes over TLS.
3. Log in over SSH with break-glass, type `configure terminal`, and paste the whole configuration again. If SSH gives you no session, try again: once
   that lasted four minutes.
4. Put the router back in the inventory, and lower the limit again if you raised it. Go on with step 4 of the paste.

### If you can't take it out of the inventory

In two cases only, stop port49d on every server the router uses, in place of steps 1 and 2. port49 then works for none of their devices.

- port49d can't reach its store.
- The router is the only device in the inventory. port49d refuses an empty one.

After the paste, type `end` and save with `write memory` in that session before you start port49d again.

## Turn it off again

!!! warning "Keep your session open until break-glass has logged in again, over SSH and on the console"
    First check that an enable secret is set. port49 users can't log in any more once `aaa authorization exec default local` is in.

1. Take the router out of the inventory and wait, as in steps 1 and 2 of [Locked out partway](#locked-out-partway).
2. Log in over SSH with break-glass, type `configure terminal`, and enter these lines in this order. The `CONSOLE` lines are for the
   console's own lists.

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

3. Check that break-glass logs in over SSH and on the console. On the console, `enable` with the router's own secret gives level 15.
4. Put your old AAA lines back from the copy you saved, and test your old login.
5. Save with `write memory`. `aaa new-model` and the TLS trustpoints stay.

## What we haven't tested

- Hardware. We ran a Catalyst 8000V on 17.13.01a over TCP, and on 17.18.02 over TCP and TLS.
- Pasting over a finished configuration, or the TLS configuration in two parts.
- The console over TLS, and saving while port49d is stopped.
- Turning port49 off with the TLS configuration, or a save or reload after it.

[Every measurement for Cisco IOS XE](../../agents/platforms/cisco-ios-xe.md). The [lab register](../../agents/lab-register.md) says what each L-number tested.

Next: [Set up admin access](../admin-access.md).

