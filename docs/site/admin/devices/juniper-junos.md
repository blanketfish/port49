---
title: Juniper Junos
description: Set up a Juniper Junos device so people log in through port49, and what to do when something goes wrong.
---

# Juniper Junos

## What you'll have and what you need

This page sets up a Juniper Junos device so people log in through port49, and port49 decides what each may do. It takes about ten minutes.

You need:

- SSH access, and a local [break-glass](../../concepts/index.md#glossary) account: the device's own login for when port49 can't answer.
- Two running port49d servers, with the device in the inventory.
- Junos 26.2R1 or later on a routing and switching platform for TLS. We tested virtual machines only: vSRX3 21.4R3.15 and vJunos-router 23.4R2-S2.1 and 26.2R1.7. We haven't tested hardware.

!!! warning "If port49 answers with an error, break-glass waits"
    The error is final. Break-glass waits until port49d closes its listener, about 6 seconds. Keep a console path open for that wait. [The times are below](#what-happens-when-port49-is-down).

## The configuration to load

Load one file from `deploy/device-aaa/` with `load set terminal`:

- [`juniper_junos.set`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/juniper_junos.set) uses TACACS+ on port 49.
- [`juniper_junos-tls.set`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/juniper_junos-tls.set) uses TLS. Always set the port, and the certificate lines the file gives.

Replace every placeholder first. The [placeholders table](index.md#placeholders) says what each one is. These lines do the work:

```text
delete system authentication-order
set system authentication-order tacplus
set system tacplus-server <PORT49_1> secret "<KEY>"
set system tacplus-server <PORT49_1> routing-instance <MGMT_VRF>
set system tacplus-server <PORT49_1> source-address <SOURCE_ADDRESS>
set system login user <BREAKGLASS_USER> class super-user
```

Leave `authentication-order` at `tacplus` alone. If you list `password` after it, a login that port49 denies falls through to the local password. `source-address` must be an address the device holds on that routing instance.

The login classes and the remote template user are not in the files. Run `port49 platform export --classes --config port49d.yaml juniper_junos` and load its `set` and `delete` lines after the reference file.

## Paste it, step by step

1. Set the break-glass account's password by hand: no file holds one. The account can't log in until you do.
2. Log in over SSH and enter configuration mode.
3. Load the file with `load set terminal`, and paste it.
4. Junos answers `unknown command: #` to every comment line. That is harmless. After any other error, type `rollback 0` and find the cause before you commit.
5. Load the lines from `port49 platform export --classes` the same way.
6. Read the candidate with `show | compare`, then `commit`.
7. Add the device to the inventory on every port49d it uses.

We loaded the whole file this way and took it back with `rollback 0`. We haven't tested pasting on a device that already uses port49. Nothing changes before a `commit`, which is why step 6 comes last.

## Check that it works

1. Log in over SSH as a port49 user. You should get in, with what your policy allows.
2. Run `show configuration system authentication-order`. It must show `tacplus` alone.
3. Try break-glass over SSH. While port49d answers, the device refuses it. That is correct.

## Locked out partway

We haven't tested a load that stops partway, or a lockout after the commit. Keep a session open until a port49 user has logged in, and don't `commit` a candidate you haven't read with `show | compare`.

!!! warning "Test break-glass before you need it"
    Stopping port49d takes port49 away from every device it serves, so do it in a maintenance window. The [steps are in troubleshooting](../../operate/troubleshooting/index.md#no-token-way-in).

## What happens when port49 is down

| What you see | How long | What to do |
|---|---|---|
| port49d is stopped. Break-glass logs in in under a second. | Until port49d runs | Use break-glass. Start port49d. |
| port49d runs but can't reach its store. Every login is refused, break-glass too. | About 6 seconds, at most 10.5 | Wait, or use the console. |
| No port49d answers at all. Break-glass gets in after about 6 seconds. Commands don't wait. | Until one answers | Use break-glass. |
| One port49d silent, one healthy. A user's login takes about 3 seconds. Break-glass is refused. | Until the silent one answers | Fix the silent port49d. |

An open shell keeps its access until logout. Junos asks port49 again only if `authorization-time-interval` is set, and then it asks once. If you revoke someone, close the session on the device. We haven't tested the Junos console, so test a break-glass login there before you count on it.

## Turning it off again

We haven't tested taking port49 off a Junos device. Take the device out of the inventory first, so break-glass can log in, and keep a session open.

## Problems you may see

| What you see | Why | What to do |
|---|---|---|
| Over TLS, the device sees an `internal_error` alert. | You set `server_names` on port49d, and the device sends its server address as the name. | List every address the device may dial, or leave `server_names` unset. |
| The device never reaches port49d. | `source-address` is not an address the device holds on that instance. | Use an address it holds. |
| Accounting records never leave the device. | The accounting destination needs the routing instance too. | Set it, as the file does. |
| A user is locked out after a long policy reply. | An operator saw a reply over 255 bytes lock a user out on hardware. We haven't measured it. port49 keeps replies inside that budget. | Test any long policy on your hardware first. |
| A readonly user can write a file. | `| save` works for a readonly. | Keep that in mind when you grant readonly. |

### What the lab measured {#what-the-lab-measured}

The measurements moved to [How Juniper Junos behaves, and how we tested it](juniper-junos-details.md).
