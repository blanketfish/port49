---
title: Devices
description: Set up a network device to log people in through port49, what every device needs, and the page for each platform.
---

# Devices

port49 serves network devices without changing their software. This section tells you how to set up each platform, and what the device does when port49 can't answer.

Each platform has two pages. The setup page has the steps. The details page has what we measured, with the release and the lab note for each fact.

| Platform | Set up | How it behaves, and how we tested it |
|---|---|---|
| Arista EOS | [Set up](arista-eos.md) | [Details](arista-eos-details.md) |
| Cisco IOS XE (and IOL-XE) | [Set up](cisco-ios-xe.md) | [Details](cisco-ios-xe-details.md) |
| Cisco IOS XR | [Set up](cisco-ios-xr.md) | [Details](cisco-ios-xr-details.md) |
| Cisco NX-OS | [Set up](cisco-nx-os.md) | [Details](cisco-nx-os-details.md) |
| Juniper Junos | [Set up](juniper-junos.md) | [Details](juniper-junos-details.md) |
| Nokia SR Linux | [Set up](nokia-sr-linux.md) | [Details](nokia-sr-linux-details.md) |
| Anything else | [Other platforms](other-platforms.md) | none |

## Break-glass {#break-glass}

Break-glass is the device's own local account. It is for when port49 can't answer. While port49 works, everybody logs in through port49, on the console too.

When port49d is stopped, can't be reached, or has closed its listeners because its store is gone, devices take the break-glass account by themselves.

port49 keeps break-glass out of the way while it works, for two reasons:

- A shared account such as `breakglass` or `admin` doesn't say who logged in.
- Where a device checks a login against its own lists, port49 decides nothing, and its log has no decision for what that account did. What still reaches the log differs by platform: for IOS XR, see [the console lines](cisco-ios-xr-details.md#console-lines), and for IOS XE, [the console](cisco-ios-xe-details.md#the-console).

The IOS XR, IOS XE and EOS files carry lines, commented out, that let break-glass in on the console at all times. port49 doesn't recommend them. On NX-OS we found no line that does it. On Junos and SR Linux we didn't measure the console. Each setup page says what its console does.

### Where to keep the password {#break-glass-password}

Keep it in a password manager or a vault that records who read it. A shared account doesn't say who logged in, so that record is how you find out.

- **It must open when the network is down.** Check that you can reach the vault without the devices you would be fixing. Check that you can sign in to it without the identity provider that port49 uses. If you can't, keep a sealed copy offline.
- **Use a different password on each device,** or at least at each site. One that leaks then opens little.
- **Store the enable secret with it** where the device page has you set one.
- **Change it after an emergency,** and when someone who knew it leaves.
- **Try a new password.** While port49 answers, most devices refuse break-glass, so nobody notices a typing mistake until an emergency. The steps are in [troubleshooting](../../operate/troubleshooting/index.md#no-token-way-in).
    - On IOS XE, NX-OS and EOS, take that one device out of the inventory, log in with break-glass, and put it back.
    - On IOS XR, SR Linux and Junos, stop every port49d the device uses. Nobody can log in with port49 on any device they serve until they run again, so do it in a maintenance window.

### When port49d's machine gives no answer {#no-answer}

A power cut, a dead link or a firewall that drops packets gives the device no answer at all. A stopped port49d is different: it refuses the connection at once. Our files list two servers.

- **One port49d dead, one healthy:** users notice little, except on NX-OS, where every command waits about 6 seconds. Break-glass is refused, because a port49d answered.
- **Both dead:** be patient. Break-glass got in on every platform we measured, after the waits below. On IOS XE give it two minutes before you decide that break-glass does not work.

Both silent, logging in as break-glass:

| Platform | Login | Each command after it |
|---|---|---|
| IOS XE | between 10 and 80 seconds | about 10 seconds |
| NX-OS | about 13 seconds | about 11 seconds |
| EOS | about 26 seconds | about 10 seconds |
| Junos (vSRX) | about 6 seconds | no wait |
| IOS XR | under 1 second | no wait |

One silent and listed first, one healthy, logging in as a port49 user:

| Platform | Login | Each command after it | Break-glass |
|---|---|---|---|
| IOS XE | under 1 second | no wait | refused after about 6 seconds |
| NX-OS | 6 to 10 seconds | about 6 seconds | refused after about 13 seconds |
| EOS | under 1 second | no wait | refused at once |
| Junos (vSRX) | about 3 seconds | no wait | refused after about 13 seconds |
| IOS XR | about 1 second | no wait | refused after about 2 seconds |

After a port49d comes back, users are not let in at once on every platform. A user got in after about 6 seconds on EOS, 8 on NX-OS, 17 on IOS XE and half a minute on IOS XR. NX-OS has a `deadtime` line that takes the per-command wait away, at a price: [the NX-OS details](cisco-nx-os-details.md#deadtime) have both sides. Our file ships without it.

We haven't tested SR Linux, the TLS files, or the console this way, except on XRd.

??? info "How we tested this"
    We measured over plain TCP, logging in by SSH, in December 2026, with the timeouts of the files as shipped. No timeout or dead-time line was changed.

    - On IOS XE the login time varied from run to run: six logins in three runs took 10, 15, 15, 25, 80 and 80 seconds.
    - With one silent and one healthy server, EOS and IOS XE stopped asking the silent server once they had found it dead. For how long is not measured. NX-OS asks it again for every login and every command.
    - On IOS XR, the first command after the file was committed waited 10 seconds once ([L103-paste-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-paste-cisco_xrd.md)).
    - **When a port49d comes back:** the lab stopped the healthy port49d while the first server was silent, started it again, and tried a login every 5 seconds. The times above were the same in both runs on IOS XE and IOS XR.
    - On IOS XE the first login was refused in both runs and the second one worked. On IOS XR the five logins before that were refused without port49d being asked.
    - On Junos the first login worked, but the lab does not show that Junos had found port49d dead before. A login may itself keep the device from asking again, which the lab did not exclude.
    - The very first login after an outage begins is not measured: the servers had been silent for a minute or more.

    Both silent: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe.md) (and [run 2](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe-run2.md), [run 3](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe-run3.md)), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-arista_eos.md), [Junos](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-juniper_vsrx.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_xrd.md) (and [run 2](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_xrd-run2.md)).

    One silent: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-arista_eos.md), [Junos](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-juniper_vsrx.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd.md). Second runs for [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe-run2.md) and [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd-run2.md).

## How to read a device page

Each setup page has the same sections in the same order:

1. Before you start
2. Load the configuration
3. Paste it, step by step
4. Check that it works
5. Locked out partway
6. Turn it off again
7. What we haven't tested

If something doesn't exist on a platform, the section says so in one sentence. What happens when port49 is down is not on these pages: [Get in with break-glass](../../operate/troubleshooting/index.md#break-glass-does-not-work) has it for every platform.

The details page lists every measured fact, sorted by topic, with the release it was measured on and a link to the lab note. A fact is measured when a linked results note shows it. A fact is unmeasured when it appears only in a yellow "Unmeasured" box.

A box that says a device is "reported" to do something means a person saw it and the lab did not measure it. Treat that as an expectation, not a limit.

A result for one release is not a result for another release or hardware family the page does not name. A platform not listed was not tested.

## Qualified platforms

--8<-- "docs/qualified-platforms.md:3"

## What the status column means

- **qualified**: every cell that applies read yes in the lab's golden run. `none` is a cell that does not apply, such as TLS on a device with no RFC 9887 client, and a `none` that names a register entry says why. Where that entry is "open", the `none` records what the golden run saw, and the device's details page says what is unknown.
- **partial**: at least one cell that applies read no, or the device's per-request TLS login does not carry command authorization (a bypass never reads as a pass). The command authorization over TLS column says which.
- **re-vet pending**: the row's golden is waiting for a new lab run, so the cells are not current. Read the device's details page.

A row says only what its golden shows port49 answering. Everything else is on the device's details page.

## Single-connection

Every TLS reference configuration turns `single-connection` on. It lets a device send many sessions over one connection. port49 offers it to NX-OS over TLS whether or not the device asks.

- NX-OS and IOS XR share one connection among sessions.
- EOS, Junos and IOS XE open one connection per login.

port49d answers each session at once. A login that waits out its failure delay (up to `limits.auth_failure_delay_max`, 2 s by default), or a request waiting on a slow store, holds only its own session. The packets of one session are still answered in order.

At most 16 packets on one connection are in progress at a time, with no setting for it. A packet that breaks the protocol closes the connection at once. That includes a CONTINUE for a session it never started, more than 64 unfinished logins, and a `seq_no` of 255. The device's other sessions on that connection then time out, as after any close.

RFC 8907 says nothing about the order of replies on a shared connection, so a reply can leave before an earlier request's reply on another session. We haven't tested replies out of order on vSRX, which the lab can't run, or on any platform not listed below.

??? info "How we tested this"
    - NX-OS 10.6(2)F takes replies out of request order, offered and with `single-connection`. With three failing logins on one NX-OS connection, a command answered in under 1 s; before, it waited up to 7.3 s and the device marked port49 dead ([L94-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-cisco_nxos.md)).
    - XRd 26.1.1 shares one connection among sessions. With three failing logins on one XRd connection, a command answered in 0.25 s; before, it waited up to 2 s ([L94-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-cisco_xrd.md)).
    - EOS 4.36.3M, vJunos-router 26.2R1.7 and IOS-XE 17.18.02 open a new connection for each login even with `single-connection` set, so a failing login there never held up another session's command. How EOS, Junos and IOS-XE take replies out of order is not exercised ([L94-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-arista_ceos.md), [L94-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-juniper_vjunos-router.md), [L94-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-cisco_iosxe.md)).

!!! warning "Unmeasured: replies out of order on other platforms"
    vSRX cannot be run in the harness. On it, and on any platform not listed above, whether the device takes replies out of request order is unknown ([L94](../../reference/lab-register.md#l94), open).

## Reference configurations

--8<-- "deploy/device-aaa/README.md:reference"

The files are in [`deploy/device-aaa/`](https://github.com/blanketfish/port49/tree/main/deploy/device-aaa) in the repository.
