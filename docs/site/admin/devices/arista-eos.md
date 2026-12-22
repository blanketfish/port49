---
title: Arista EOS
description: Set up an Arista EOS switch so people log in through port49, and what to do when something goes wrong.
---

# Arista EOS

## What you'll have and what you need

This page sets up an Arista EOS switch so people log in through port49, and port49 decides what each may run. It takes about ten minutes, plus a short wait for the inventory to load.

You need:

- SSH access, and a local [break-glass](../../concepts/index.md#glossary) account: the device's own login for when port49 can't answer.
- Two running port49d servers, with the switch in the inventory.
- A switch with its own enable password set.
- EOS 4.36.1F or later for TLS. We tested vEOS-lab 4.31.2F over plain TCP and cEOS-lab 4.36.3M over both. We haven't tested other releases or hardware.

!!! warning "While port49 answers, it refuses break-glass"
    If port49 has a problem, the switch can refuse every login for a few seconds, your local account included. Wait ten seconds and try again. [The times are below](#what-happens-when-port49-is-down).

## The configuration to load

Load one file from `deploy/device-aaa/`:

- [`arista_eos.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/arista_eos.cfg) uses TACACS+ on port 49.
- [`arista_eos-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/arista_eos-tls.cfg) uses TLS. You install a device certificate first, with the steps at the top of the file.

Replace every placeholder first. The [placeholders table](index.md#placeholders) says what each one is. These lines do the work:

```text
ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>
tacacs-server host <PORT49_1> vrf <MGMT_VRF> key 0 <KEY>
aaa group server tacacs+ port49
   server <PORT49_1> vrf <MGMT_VRF>
   server <PORT49_2> vrf <MGMT_VRF>
aaa authentication login default group port49 local
aaa authorization exec default group port49 local
aaa authentication enable default group port49
aaa authorization commands all default group port49 local
```

Over TLS the host lines carry a profile and a port instead:

```text
tacacs-server tls ssl-profile port49-tacacs
tacacs-server host <PORT49_1> tls vrf <MGMT_VRF> single-connection port <TLS_PORT>
```

For TLS, set the port yourself, because EOS dials 300 otherwise. Configure the host by the address its certificate names. EOS sends only its own certificate, so set `intermediates_file` under `tls_listener` in `port49d.yaml`.

Keep the file's order. Its last line turns on command authorization, and from then on port49 refuses break-glass's commands.

## Paste it, step by step

On a switch that doesn't use port49 yet:

1. Create the break-glass account by hand, and set the switch's own enable password. Keep both together. `show running-config | include ^enable password` must print a line. For the TLS file, install the device certificate now.
2. Log in over SSH with break-glass. Type `enable`, then `configure`. Keep that session open.
3. Paste the whole file, in its order and without a pause. Then look for refused lines.
4. If the switch isn't in the inventory yet, add it on every port49d it uses. Then wait 1 minute over TCP, or 2 minutes over TLS, in case the switch still answers by itself.
5. Log in over SSH as a port49 user, and save from there with `write memory`. Once port49 serves the switch, it refuses break-glass's commands, also in the session you pasted in.

A refused line shows one of two messages:

- `port49: this session was not authenticated by port49`: you are locked out partway. Go to [Locked out partway](#locked-out-partway).
- `% Invalid input`: if break-glass still works in this session, probably a placeholder wasn't replaced. Correct it and paste the whole file again.

Leave the file's two console lines off. [Why, and how to turn them on](arista-eos-details.md#turn-on-the-console-lines).

We tested these steps over plain TCP only. On a switch that uses port49 already, paste with a port49 login that may configure it. We haven't tested that on a switch with a finished file.

## Check that it works

1. Log in over SSH as a port49 user. You should get in, with what your policy allows.
2. Try break-glass over SSH or on the console. While port49d answers, the switch refuses it. That is correct.

## Locked out partway

!!! warning "Break-glass can't do this while port49d answers"
    It is refused over SSH and on the console. You need a port49 login, or the switch out of the inventory.

If you have a port49 login that may configure the switch, log in over SSH, type `configure`, and paste the whole file again. The switch can stay in the inventory. If the prompt ends in `>`, type `enable` before `configure`: it asks for the switch's own enable password.

If you have no such login:

1. Take the switch out of the inventory on every port49d it uses. If the inventory is synced from NetBox or Nautobot, change it there, or the next sync puts the switch back. port49 users can't log in until you put it back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. In a fleet of fewer than ten devices, the 10% limit refuses the removal, so [raise the limit for this change](../inventory.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2 minutes over TLS.
3. Log in over SSH with break-glass. Type `enable`, then `configure`, and paste the whole file again.
4. Put the switch back in the inventory, and lower the limit again. Then go on with step 4 of the paste.

Stopping port49d takes port49 away from every device it serves. In two cases only, stop port49d on every server the switch uses, in place of steps 1 and 2:

- port49d can't reach its store. port49 works for no device then anyway. After the paste, type `end` and save with `write memory` in that session before you start port49d again. We haven't tested that.
- The switch is the only device in the inventory. port49d refuses an empty inventory.

## What happens when port49 is down

| What you see | How long | What to do |
|---|---|---|
| port49d is stopped. Break-glass logs in with full control. Commands in sessions already open run under the switch's local rules, so a command port49 would deny is decided locally. | Until port49d runs | Use break-glass. Start port49d. |
| port49d runs but can't reach its store. A login is thrown out after the exec authorization fails. | Until port49d closes its listeners (we didn't time this on EOS) | See [troubleshooting](../../operate/troubleshooting/index.md#break-glass-does-not-work). |
| No port49d answers at all (power cut, dead link). Break-glass gets in after a wait. | Login about 26 seconds, each command about 10 | Wait a minute before you decide it doesn't work. |
| One port49d silent, one healthy. Users notice little. Break-glass is refused. | Until the silent one answers | Fix the silent port49d. |

Over SSH, break-glass gets full control only while port49d is stopped, or the switch is out of the inventory. On the console, with the file's console lines off, break-glass logs in at level 1 and `enable` is refused when port49d is stopped or can't reach its store. While port49d answers, it can't log in on the console at all.

## Turning it off again {#take-port49-off-the-switch}

!!! warning "Set an enable password and keep a session open"
    Check that the switch's own enable password is set. If the two console lines are on, take them off first, the enable line first. Keep your session open until break-glass has logged in again over SSH and on the console.

1. Take the switch out of the inventory and wait, as in steps 1 and 2 of [Locked out partway](#locked-out-partway).
2. Log in over SSH with break-glass, type `enable`, then `configure`, and enter these lines in this order, with your own values:

    ```text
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

3. Check that break-glass logs in again over SSH and on the console, and that `enable` works in both.
4. Save with `write memory`. `show startup-config | include tacacs|port49` should print nothing.

We haven't tested saving, a reload, or the TLS file.

## Problems you may see

!!! warning "A switch on the earlier enable list is open"
    The earlier reference file had `aaa authentication enable default group port49 local`. With no enable password set, anyone at the console can get full control. Set an enable password now, then change the list to the reference's. [The details](arista-eos-details.md#still-on-the-earlier-enable-list).

| What you see | Why | What to do |
|---|---|---|
| Over TLS, the switch never reaches port49d. | No port is set, so EOS dials 300. | Set the port to port49d's RFC 9887 listener. |
| Over TLS, the switch refuses port49d's certificate. | The certificate doesn't name the address you configured. | Configure the host by the address the certificate names. |
| Over TLS, port49d can't verify the switch's certificate. | EOS sends only its own certificate. | Set `intermediates_file` in `port49d.yaml`. |
| After an ERROR, no local account gets in. | The exec authorization throws the local account out. | Keep a way in that doesn't need port49: [troubleshooting](../../operate/troubleshooting/index.md#break-glass-does-not-work). |

### Turn on the console lines {#turn-on-the-console-lines}

This moved to [the details page](arista-eos-details.md#turn-on-the-console-lines). port49 doesn't recommend it.

For the measurements behind this page, see [How Arista EOS behaves, and how we tested it](arista-eos-details.md).
