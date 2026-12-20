---
title: Devices
description: What every device needs to talk to port49, how to read a device page, and the page for each qualified platform.
---

# Devices

port49 serves unmodified network devices, so what a device does when port49 answers, refuses, errors or stops answering (port49d closes its listeners) is the device's own behavior, measured in the lab. One page per platform says what the lab measured, what bites, and what nobody measured.

| Platform | Page |
|---|---|
| Arista EOS | [Arista EOS](arista-eos.md) |
| Cisco IOS XE (and IOL-XE) | [Cisco IOS XE](cisco-ios-xe.md) |
| Cisco IOS XR | [Cisco IOS XR](cisco-ios-xr.md) |
| Cisco NX-OS | [Cisco NX-OS](cisco-nx-os.md) |
| Juniper Junos | [Juniper Junos](juniper-junos.md) |
| Nokia SR Linux | [Nokia SR Linux](nokia-sr-linux.md) |
| Anything else | [Other platforms](other-platforms.md) |

## Break-glass {#break-glass}

Break-glass is for when port49 can't answer. While port49 works, everybody logs in through port49, on the console
too. When port49d is stopped, can't be reached, or has closed its listeners because its store is gone, devices take
the break-glass account by themselves.

There are two reasons. A shared account such as `breakglass` or `admin` doesn't say who logged in. And where a
device checks a login against its own lists, port49 decides nothing and its log has no decision for what that account
did. What still reaches the log differs by platform, and each device page says it: for IOS XR, see
[the console lines](cisco-ios-xr.md#console-lines), and for IOS XE, [the console](cisco-ios-xe.md#the-console).

The IOS XR, IOS XE and EOS files leave the console to port49. You can let break-glass in on the console at all
times on those three: their files carry the lines, commented out. On NX-OS the lab found no line that does it. port49 doesn't recommend it. Each device page says what its
console does.

### When port49d's machine gives no answer {#no-answer}

Break-glass gets in only when no port49d in the device's list answers. If one machine is dead and another port49d in
the list is healthy, the device waits for the dead one, asks the healthy one, and break-glass is refused as always.

A power cut, a dead link or a firewall that drops packets gives the device no answer at all, where a stopped port49d
refuses the connection at once. The device then waits for an answer before it takes break-glass. Wait instead of giving
up. These times are for one server in the list, measured in September 2026:

| Platform | Break-glass login | Each command after it |
|---|---|---|
| IOS XE | up to 5 seconds | about 5 seconds |
| NX-OS | about 5 seconds | about 5 seconds |
| EOS | about 8 seconds | about 5 seconds |
| Junos | at once | no wait: Junos asks port49 about no command |
| IOS XR, SR Linux | not measured | not measured |

- Our files list two servers, and the lab measured one. With both silent, expect the wait once per server, about
  twice these times. That is not measured.
- The 5 seconds are the device's TACACS+ timeout: `timeout 5` in `cisco_iosxe.cfg`, and the default on NX-OS and EOS.
  The wait comes again in every new session.
- Measured over plain TCP, logging in by SSH, on the images of September 2026. The TLS files were not run this way
  ([IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_nxos.md),
  [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-arista_eos.md), [Junos](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-juniper_vjunos-router.md)).
- On NX-OS, measured with one server in the group: `deadtime 1` takes the wait away after the first timeout, but token
  logins are then refused for about a minute after port49d is back, and port49's log shows nothing of it. With two
  servers it is not measured, and we don't recommend the line until it is. The reference file has no such line.

## How to read a device page

Every device page has the same sections: the lead (the one thing that bites), Reference configuration (files under `deploy/device-aaa/`), What the lab measured, Traps, Unmeasured and Lab evidence.

A claim is measured when a linked results note shows it, and unmeasured when it appears only in a yellow "Unmeasured" box. A box that says a device is "reported" to do something means a person saw it and the lab did not measure it, so treat it as an expectation, not a limit. The evidence table gives each note's image, date and register entry, and an open entry means a claim resting on that row alone is unmeasured. A result for one image is not a result for a release or hardware family the page does not name, and a platform not listed was not tested.

## Qualified platforms

--8<-- "docs/qualified-platforms.md:3"

## What the status column means

- **qualified**: every cell that applies read yes in the lab's golden run. `none` is a cell that does not apply, such as TLS on a device with no RFC 9887 client, and a `none` that names a register entry says why. Where that entry is "open", the `none` records what the golden run saw, and the device page says what is unknown.
- **partial**: at least one cell that applies read no, or the device's per-request TLS login does not carry command authorization (a bypass never reads as a pass). The command authorization over TLS column says which.
- **re-vet pending**: the row's golden is waiting for a new lab run, so the cells are not current. Read the device page.

A row says only what its golden shows port49 answering. Everything else is on the device's page.

## Single-connection

Every TLS reference configuration turns `single-connection` on, and port49 offers it to NX-OS over TLS whether or not the device asks. NX-OS and IOS XR then share one connection among sessions; EOS, Junos and IOS-XE open one per login. port49d answers each session at once, so a login that waits out its failure delay (up to `limits.auth_failure_delay_max`, 2 s by default) or a request waiting on a slow store holds only its own session. The packets of one session are still answered in order.

At most 16 packets on one connection are in progress at a time, with no setting for it. A packet that breaks the protocol (a CONTINUE for a session it never started, more than 64 unfinished logins, a `seq_no` of 255) closes the connection at once, and the device's other sessions on it time out as after any close.

RFC 8907 says nothing about the order of replies on a shared connection, so a reply can leave before an earlier request's reply on another session. The lab measured:

- NX-OS 10.6(2)F takes replies out of request order, offered and with `single-connection`. With three failing logins on one NX-OS connection, a command answered in under 1 s; before, it waited up to 7.3 s and the device marked port49 dead ([L94-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-cisco_nxos.md)).
- XRd 26.1.1 shares one connection among sessions. With three failing logins on one XRd connection, a command answered in 0.25 s; before, it waited up to 2 s ([L94-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-cisco_xrd.md)).
- EOS 4.36.3M, vJunos-router 26.2R1.7 and IOS-XE 17.18.02 open a new connection for each login even with `single-connection` set, so a failing login there never held up another session's command. How EOS, Junos and IOS-XE take replies out of order is not exercised ([L94-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-arista_ceos.md), [L94-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-juniper_vjunos-router.md), [L94-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-cisco_iosxe.md)).

!!! warning "Unmeasured: replies out of order on other platforms"
    vSRX cannot be run in the harness. On it, and on any platform not listed above, whether the device takes replies out of request order is unknown ([L94](../../reference/lab-register.md#l94), open).

## Reference configurations

--8<-- "deploy/device-aaa/README.md:reference"

The files are in [`deploy/device-aaa/`](https://github.com/blanketfish/port49/tree/main/deploy/device-aaa) in the repository.
