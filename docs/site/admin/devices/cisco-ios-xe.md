---
title: Cisco IOS XE
description: Set up a Cisco IOS XE router so people log in through port49, and what to do when something goes wrong.
---

# Cisco IOS XE

## What you'll have and what you need

This page sets up a Cisco IOS XE router so people log in through port49, and port49 decides what each may run. It takes about ten minutes, plus a short wait for the inventory to load.

You need:

- SSH access, and a local [break-glass](../../concepts/index.md#glossary) account: the device's own login for when port49 can't answer.
- Two running port49d servers, with the router in the inventory.
- IOS XE 17.18.1 or later for TLS. We tested a Catalyst 8000V on 17.13.01a and 17.18.02, and nothing else.

!!! warning "While port49 answers, it refuses break-glass"
    If port49 has a problem, the router can refuse every login for a few seconds, your local account included. Wait ten seconds and try again. [The times are below](#what-happens-when-port49-is-down).

## The configuration to load

Load one file from `deploy/device-aaa/`:

- [`cisco_iosxe.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxe.cfg) uses TACACS+ on port 49. Over plain TCP the shared secret only obscures the traffic.
- [`cisco_iosxe-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxe-tls.cfg) uses TLS. You install a device certificate first, and you must set `tls port`: without it the router dials 6049.

Replace every placeholder first. The [placeholders table](index.md#placeholders) says what each one is. The lines that do the work:

```text
aaa group server tacacs+ port49
 server name port49-1
 server name port49-2
 ip vrf forwarding <MGMT_VRF>
 ip tacacs source-interface <SOURCE_INTERFACE>
aaa authentication login default group port49 local
aaa authorization exec default group port49 local
aaa authentication enable default group port49
aaa authorization config-commands
aaa authorization commands 15 default group port49 local
```

Keep the file's order. Its last line turns on command authorization, and from then on port49 refuses break-glass's commands over SSH.

## Paste it, step by step

!!! warning "Set an enable secret, and paste without a pause"
    Right after `aaa new-model`, anyone at the console gets a prompt at level 1, and `enable` gives level 15. That lasts until the default login list is in. Without an enable secret, `enable` asks for nothing.

On a router that doesn't use port49 yet:

1. Create the break-glass account by hand, and set an enable secret. Keep both together. For the TLS file, install the device certificate now: the file's first lines have the steps. We haven't tested pasting the TLS file in two parts.
2. Log in over SSH with break-glass and type `configure terminal`. Keep that session open.
3. Paste the whole file, in its order and without a pause. Then look for refused lines.
4. If the router isn't in the inventory yet, add it on every port49d it uses. Then wait 1 minute over TCP, or 2 minutes over TLS. The router can answer by itself that long without asking port49.
5. Log in over SSH as a port49 user, and save with `write memory`. Do this before you close the pasting session. Once port49 serves the router, it refuses break-glass's commands, also in that session.

A refused line shows one of two messages:

- `port49: this session was not authenticated by port49`: you are locked out partway. Go to [Locked out partway](#locked-out-partway).
- `% Invalid input detected`: probably a placeholder wasn't replaced. If break-glass still works in this session, correct it and paste again.

On 17.18.02 over plain TCP, the router prints a security warning for each `tacacs server`. The line is accepted, so keep pasting.

We tested these steps over plain TCP only. On a router that uses port49 already, paste with a port49 login that may configure it. We haven't tested that on a router with a finished file.

## Check that it works

1. Log in over SSH as a port49 user. You should get in, with what your policy allows.
2. Try break-glass over SSH or on the console. While port49d answers, the router refuses it. That is correct.

## Locked out partway

!!! warning "Break-glass can't do this while port49d answers"
    It is refused over SSH and on the console. You need a port49 login, or the router out of the inventory.

If you have a port49 login over SSH that may configure the router:

1. Log in and type `configure terminal`. If the prompt ends in `>`, type `enable` first. It asks for the router's own secret.
2. Paste the whole file again. For the TLS file, start at `aaa new-model`. The router can stay in the inventory, and port49d can keep running. This works once the default exec list is in.

If you have no such login:

1. Take the router out of the inventory on every port49d it uses. If the inventory is synced from NetBox or Nautobot, change it there, or the next sync puts the router back. port49 users can't log in until you put it back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. In a fleet of fewer than ten devices, the 10% limit refuses the removal, so [raise the limit for this change](../inventory.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2 minutes over TLS.
3. Log in over SSH with break-glass, type `configure terminal`, and paste the whole file again. For the TLS file, start at `aaa new-model`.
4. Put the router back in the inventory, and lower the limit again. Then go on with step 4 of the paste.

Stopping port49d takes port49 away from every device it serves. In two cases only, stop port49d on every server the router uses, in place of steps 1 and 2:

- port49d can't reach its store. port49 works for no device then anyway. After the paste, type `end` and save with `write memory` in that session before you start port49d again. We haven't tested that.
- The router is the only device in the inventory. port49d refuses an empty inventory.

## What happens when port49 is down

| What you see | How long | What to do |
|---|---|---|
| port49d is stopped. Break-glass logs in at once. Commands in sessions already open fail with `% Authorization failed.` | Until port49d runs | Use break-glass. Start port49d. |
| port49d runs but can't reach its store. Every login is refused, break-glass too. | About 6 seconds | Wait ten seconds and try again. |
| No port49d answers at all (power cut, dead link). Break-glass gets in after a wait. | Login 10 to 80 seconds, each command about 10 | Wait two minutes before you decide it doesn't work. |
| One port49d silent, one healthy. Users notice little. Break-glass is refused. | Until the silent one answers | Fix the silent port49d. |
| port49d just came back. A port49 login is refused, and port49d sees nothing. | 30 to 39 seconds over TCP. 57 to 67 over TLS, measured once | Wait, or use break-glass. |

### The console {#the-console}

The console follows the same lists as SSH. While port49d answers, it refuses break-glass. With port49d stopped, it takes break-glass at level 15. With port49d unable to reach its store, it refuses break-glass until port49d closes its listeners.

To get in with break-glass while port49 works, take the router out of the inventory or stop every port49d it uses. [Locked out partway](#locked-out-partway) has the steps. port49 doesn't recommend letting break-glass in on the console at all times, but you can: [the console's own lists](cisco-ios-xe-details.md#console-lists). We haven't tested a hardware console.

## Turning it off again {#take-port49-off-the-router}

!!! warning "Set an enable secret and keep a session open"
    Check that an enable secret is set. Keep your session open until break-glass has logged in again over SSH and on the console. If you stop partway, a port49 user can't log in once `aaa authorization exec default local` is in.

1. Take the router out of the inventory and wait, as in steps 1 and 2 of [Locked out partway](#locked-out-partway).
2. Log in over SSH with break-glass, type `configure terminal`, and enter these lines in this order. If you named the servers differently, use your names in the last two lines:

    ```text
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

The `CONSOLE` lines are for a router with the console's own lists on. After the last line, the router doesn't ask port49 any more. We haven't tested saving, a reload, or the TLS file, and the list leaves the TLS trustpoints.

## Problems you may see

| What you see | Why | What to do |
|---|---|---|
| Over TLS, the router never reaches port49d. | No `tls port` is set, so it dials 6049. | Set the port. |
| Over TLS, the router accepts a certificate that names another address. | It doesn't check what the certificate names. | Trust only your own CA, and set `revocation-check` to match what it publishes. |

For the measurements behind this page, see [How Cisco IOS XE behaves, and how we tested it](cisco-ios-xe-details.md).
