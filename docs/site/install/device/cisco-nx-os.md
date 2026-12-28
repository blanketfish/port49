---
title: Set up Cisco NX-OS
description: Set up a Cisco NX-OS switch so people log in through port49, and what to do when you are locked out partway.
---

# Cisco NX-OS

Set up an NX-OS switch to use port49 for logins and to check every command.

## Before you start

You need:

- An admin login over SSH, and a copy of the running configuration to go back to.
- port49d running, and a [policy](../first-policy.md) that lets you configure this switch.
- The switch [out of the inventory](../devices/index.md#set-up-later) until step 4 adds it.
- A name and password for [break-glass](index.md#break-glass), the switch's own local account. Put the name in
  [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames), or port49's log leaves it out.
- For TLS, NX-OS 10.6(1)F or later.

!!! warning "While port49 answers, the switch refuses break-glass"
    It does so [on purpose](index.md#break-glass), over SSH and on the console. To use it, take the switch out of the inventory or stop
    port49d: [Get in with break-glass](../../troubleshoot/break-glass.md).

## Load the configuration

Copy the configuration and replace every [placeholder](index.md#placeholders).

=== "TCP (port 49)"

    ```text title="On the device"
    --8<-- "deploy/device-aaa/cisco_nxos.cfg"
    ```

=== "TLS"

    ```text title="On the device"
    --8<-- "deploy/device-aaa/cisco_nxos-tls.cfg"
    ```

What it does:

- **Who may log in:** port49 decides. Local accounts count only when no port49d answers.
- **What they may run:** port49 is asked about every command and every configuration line.
- **What port49 records:** what the switch reports as run. You will also see records for the user `admin` with no address. The switch sends
  those by itself.
- **The console** asks port49 too. We found no line that lets break-glass in there at all times.

Keep the order. The accounting line must come before `aaa authorization config-commands`. After that line the switch refuses it and
stays without accounting.

### If you use TLS, do this first

1. Set `port` in the configuration to port49d's TLS port. Without it the switch dials 49.
2. In configuration mode, make the switch's private key and the two trustpoints. Set `revocation-check` in both to match what your CA publishes.

    ```text title="On the device"
    crypto key generate rsa label <CERT_ID> exportable modulus 2048
    crypto ca trustpoint port49-root
    exit
    crypto ca trustpoint <CERT_ID>
    rsakeypair <CERT_ID>
    exit
    ```

3. Load your root, then your intermediate with the root below it. After each paste, type `END OF INPUT`.

    ```text title="On the device"
    crypto ca authenticate port49-root
    crypto ca authenticate <CERT_ID>
    ```

4. Ask for the certificate, with `<SERVER_NAME>` as the alternate subject name. Load what your CA signed.

    ```text title="On the device"
    crypto ca enroll <CERT_ID>
    crypto ca import <CERT_ID> certificate
    ```

## Paste it, step by step

1. Create the break-glass account.

    ```text title="On the device"
    configure terminal
    username <BREAKGLASS_USER> role network-admin password <a password only you know>
    end
    ```

2. Log in over SSH with break-glass from a second window, and keep that session open until the end.
3. Type `configure terminal` and paste the whole configuration, in its order. Then look for an error line. The prompt stays at `(config)#` after
   `end`, which is normal for break-glass.
    - If a command is refused, go to [Locked out partway](#locked-out-partway).
    - If a line was wrong, probably a placeholder wasn't replaced. Correct it and paste the whole configuration again.
4. If the switch isn't in the inventory yet, add it on every port49d it uses ([how](index.md#add-to-the-inventory)). Then wait 1 minute over TCP, or 2
   minutes over TLS.
5. Log in as a port49 user, and save: run [`port49 login`](../../reference/commands/port49.md#port49-login) and
   [`port49 ssh <SWITCH>`](../../reference/commands/port49.md#port49-ssh), then type `copy running-config startup-config` on the switch.
   Break-glass can't save. Once port49 serves the switch, it refuses break-glass's commands, also in the session you pasted in.

We tested these steps over plain TCP only. On a switch that uses port49 already, paste with a port49 login that may configure it.

## Check that it works

1. In the port49 session, type `show running-config aaa`. The output must have `aaa accounting default group port49`. If it doesn't, paste
   the whole configuration again in that session, and save.
2. Find the login in port49's log: a line with `"verdict":"permit"` and your switch's name.

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

    Containers: `docker compose logs port49d` instead of `journalctl`. Helm:
    `kubectl -n port49 logs -l app.kubernetes.io/component=port49d --tail=-1`.

3. Log in with break-glass. The switch must refuse it now. Also
   [test that it gets you in, before you need it](index.md#break-glass-password).

### When port49 can't answer

- **port49d is stopped:** break-glass logs in at once, over SSH and on the console.
- **port49d can't reach its store:** over SSH break-glass logs in, but the switch refuses every command until port49d stops listening. That
  takes about 5 seconds, at most 11. On the console it works at once.
- **No server answers at all,** as after a power cut: a login takes about 13 seconds and each command 11.
- **One of two servers doesn't answer:** each login takes 6 to 10 seconds and each command about 6, until that server is back.
  [`deadtime 1`](../../agents/platforms/cisco-nx-os.md#deadtime) removes that wait. In return, after an outage of all servers the switch
  refuses users for about a minute more. With one server, leave it out.
- **Sessions already open** run commands without asking port49 once it has stopped listening.
- **Every local account works at those times.** Once port49 logins and break-glass both work, delete the others.

## Locked out partway

**Can you log in with a port49 account that may configure this switch?**

**Yes.** Log in with it over SSH, type `configure terminal`, and paste the whole configuration again.

**No.** Use break-glass:

1. Take the switch out of the inventory on every port49d it uses. If it comes from NetBox or Nautobot, change it there, or the next sync
   puts the switch back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. With fewer than ten devices from NetBox or Nautobot, [approve the removal](../../operate/devices/held-changes.md#allow-a-held-change)
   first. If port49d refuses the change, [raise the limit](../../operate/devices/remove-many.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2
   minutes over TLS.
3. Log in over SSH with break-glass, type `configure terminal`, paste the whole configuration again, and save.
4. Put the switch back in the inventory, and lower the limit again if you raised it.

### If you can't take it out of the inventory

Stop every port49d the switch uses, paste the configuration with break-glass, and save. port49 then works for none of their devices, so do this only
if port49d can't reach its store, or if the switch is the only device in the inventory: port49d refuses an empty one.

## Turn it off again

!!! warning "We haven't tested taking port49 off an NX-OS switch"
    Keep your session open until break-glass has logged in again, over SSH and on the console.

1. Take the switch out of the inventory and wait, as in steps 1 and 2 of [Locked out partway](#locked-out-partway). We tested this part:
   break-glass logs in and can configure.
2. Log in over SSH with break-glass. Undo the lines from the last to the first, so that command authorization goes first.
3. Put your old AAA lines back from the copy you saved.
4. Check that break-glass and your old login work over SSH and on the console. Then save.

## What we haven't tested

- Hardware. We ran a Nexus 9300v on 10.4(2)F over plain TCP, and on 10.6(2)F over TCP and TLS.
- Pasting the TLS configuration step by step, or on a switch that already has a finished file.
- Turning port49 off.

[Every measurement for Cisco NX-OS](../../agents/platforms/cisco-nx-os.md). The [lab register](../../agents/lab-register.md) says what each L-number tested.

Next: [Set up admin access](../admin-access.md).
