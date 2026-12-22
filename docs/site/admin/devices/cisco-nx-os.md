---
title: Cisco NX-OS
description: Set up a Cisco NX-OS switch so people log in through port49, and what to do when something goes wrong.
---

# Cisco NX-OS

## What you'll have and what you need

This page sets up a Cisco NX-OS switch so people log in through port49, and port49 decides what each may run. It takes about ten minutes.

You need:

- SSH access, and a local [break-glass](../../concepts/index.md#glossary) account: the device's own login for when port49 can't answer.
- Two running port49d servers, with the switch in the inventory.
- NX-OS 10.6(1)F or later for TLS. We tested Nexus 9300v 10.4(2)F over plain TCP and 10.6(2)F over both. We haven't tested other releases.

!!! warning "While port49 answers, it refuses break-glass"
    If port49 has a problem, the switch can refuse logins for a while, your local account included. [The times are below](#what-happens-when-port49-is-down).

## The configuration to load

Load one file from `deploy/device-aaa/`:

- [`cisco_nxos.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_nxos.cfg) uses TACACS+ on port 49.
- [`cisco_nxos-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_nxos-tls.cfg) uses TLS. You enrol a device certificate first, with the steps in the file. Set the port yourself, because without one the switch dials 49.

Replace every placeholder first. The [placeholders table](index.md#placeholders) says what each one is. These lines do the work:

```text
feature tacacs+
aaa group server tacacs+ port49
  server <PORT49_1>
  server <PORT49_2>
  use-vrf <MGMT_VRF>
  source-interface <SOURCE_INTERFACE>
aaa authentication login default group port49 local
aaa authorization commands default group port49 local
aaa accounting default group port49
aaa authorization config-commands default group port49 local
```

Over TLS, these lines differ:

```text
tacacs-server secure tls
tacacs-server host <PORT49_1> port <TLS_PORT> single-connection
tacacs-server host <PORT49_1> tls client-trustpoint <CERT_ID>
```

Keep the file's order. The accounting line must come before `aaa authorization config-commands`. Once that line is on, port49 decides every configuration line, and a later accounting line is refused.

## Paste it, step by step

On a switch that doesn't use port49 yet:

1. Create the break-glass account by hand.
2. Log in over SSH with break-glass and type `configure terminal`.
3. Paste the whole file, in its order, and look for an error line.
4. Run `show running-config aaa`. It must show `aaa accounting default group port49`. With the switch in the inventory and port49d answering, read it back as a port49 user: break-glass's commands are refused by then.
5. If the switch isn't in the inventory yet, add it on every port49d it uses. We haven't measured a wait here on NX-OS.
6. Save as a port49 user: log in over SSH and run `copy running-config startup-config`. Until then the new configuration is only in memory.

Two things look wrong and aren't:

- `end` does not leave configuration mode for break-glass. The prompt stays at `(config)#`.
- port49 also gets accounting records for the user `admin`, with no address. They are not changes of yours.

On a switch that uses port49 already, paste with a port49 login that may configure it. We tested that only for a switch that had lost its accounting line. We haven't tested the TLS file's paste.

## Check that it works

1. Run `show running-config aaa` as a port49 user. It must list the accounting line.
2. Log in over SSH as a port49 user. You should get in, with what your policy allows.
3. Try break-glass over SSH and on the console. While port49d answers, the switch refuses it. That is correct.

## Locked out partway

If a port49 user who may configure the switch can log in over SSH, that user pastes the whole file again.

If no port49 user can log in, stop every port49d the switch uses, or take the switch out of the inventory. Break-glass then gets in, over SSH and on the console, and can paste the file again and save.

!!! warning "Stopping port49d takes port49 away from every device it serves"
    Prefer taking the switch out of the inventory. If NetBox or Nautobot feeds the inventory, change it there.

If a paste stopped after the login list, the pasting session could still run a command. If it stopped after the `commands` line or the `config-commands` line, its next command was refused.

### You pasted the file before the order changed

Your switch may lack `aaa accounting default group port49`. port49 still decided every command and logged each decision. What is missing are the switch's own accounting records.

1. Search your backups for switches that have `aaa authorization config-commands default group port49 local` and not `aaa accounting default group port49`. On one switch, run `show running-config aaa`.
2. Log in over SSH as a port49 user who may configure the switch. If you have none, stop every port49d the switch uses and log in with break-glass.
3. Type `configure terminal`, `aaa accounting default group port49`, `end`, `copy running-config startup-config`.
4. Check with `show running-config aaa`.

## What happens when port49 is down

| What you see | How long | What to do |
|---|---|---|
| port49d is stopped. Break-glass works over SSH and on the console. | Until port49d runs | Use break-glass. Start port49d. |
| port49d runs but can't reach its store (`ERROR`). Over SSH the login works and every command is refused. On the console both work. | Until the store is back | Use the console. |
| port49d runs and nobody can get a token (identity provider down, wrong policy). Break-glass is refused, console too. | Until it is fixed | Stop every port49d the switch uses, or take the switch out of the inventory. |
| No port49d answers at all. Break-glass gets in after about 13 seconds, and each command waits about 11. | Until one answers | Wait before you decide it doesn't work. |
| One port49d silent, one healthy. Every login waits 6 to 10 seconds and every command about 6. Break-glass is refused. | Until the silent one answers | Fix the silent port49d. |

### Break-glass on the console {#break-glass-on-the-console}

The file sets no console list, so the console follows the default login list. While port49d answers with a healthy store, the console refuses break-glass too. It accepts it when port49d is stopped or answers `ERROR`.

The file has no `deadtime` line. Adding `deadtime 1` removes the wait per command when one port49d is dead. After an outage of every port49d, it also refuses users for about a minute. [Both sides](cisco-nx-os-details.md#deadtime). With a single port49d, leave it out.

## Turning it off again

We haven't tested taking port49 off an NX-OS switch. Before you try, take the switch out of the inventory so break-glass can log in, and keep a session open.

## Problems you may see

| What you see | Why | What to do |
|---|---|---|
| One error line during the paste, and no accounting on the switch. | The accounting line came after `aaa authorization config-commands`. | Paste the file in its order, or [add the line now](#you-pasted-the-file-before-the-order-changed). |
| Over TLS, the switch never reaches port49d. | No port is set, so it dials 49. | Set the port. |
| Over TLS, break-glass takes about 5 seconds after an alert or an error. | The device's own retry. | Wait. |
| Commands after a port49d restart are all denied. | Sessions kept in memory are lost in a restart. | Keep sessions in etcd. |

For the measurements behind this page, see [How Cisco NX-OS behaves, and how we tested it](cisco-nx-os-details.md).
