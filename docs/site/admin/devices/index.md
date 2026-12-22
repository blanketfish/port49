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
[the console lines](cisco-ios-xr-details.md#console-lines), and for IOS XE, [the console](cisco-ios-xe.md#the-console).

The IOS XR, IOS XE and EOS files leave the console to port49. You can let break-glass in on the console at all
times on those three: their files carry the lines, commented out. On NX-OS the lab found no line that does it. On Junos and SR Linux the console was not measured. port49 doesn't recommend it. Each device page says what its
console does, or that it was not measured.

### Where to keep the password {#break-glass-password}

Keep it in a password manager or a vault that records who read it. A shared account doesn't say who logged in, so
that record is how you find out.

- **It must open when the network is down.** Check that you can reach the vault without the devices you would be
  fixing, and sign in to it without the identity provider that port49 uses. If you can't, keep a sealed copy offline.
- **Use a different password on each device,** or at least at each site. One that leaks then opens little.
- **Store the enable secret with it** where the device page has you set one.
- **Change it after an emergency,** and when someone who knew it leaves.
- **Try a new password.** While port49 answers, most devices refuse break-glass, so nobody notices a typing mistake
  until an emergency. On IOS XE, NX-OS and EOS, take that one device out of the inventory, log in with break-glass,
  and put it back. On IOS XR, SR Linux and Junos, stop every port49d the device uses; until they run
  again nobody can log in with port49 on any device they serve: do it in a maintenance window. The steps are in
  [troubleshooting](../../operate/troubleshooting/index.md#no-token-way-in).

### When port49d's machine gives no answer {#no-answer}

A power cut, a dead link or a firewall that drops packets gives the device no answer at all, where a stopped port49d
refuses the connection at once. Our files list two servers. In short:

- **One port49d dead, one healthy:** users notice little, except on NX-OS, where every command waits about 6 seconds.
  Break-glass is refused as always, because a port49d answered.
- **Both dead:** be patient. Break-glass got in on every platform measured, after the waits below. On IOS XE give it
  two minutes before you decide that break-glass does not work.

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

- On IOS XE the login time varied from run to run: six logins in three runs took 10, 15, 15, 25, 80 and 80 seconds.
- With one silent and one healthy server, EOS and IOS XE stopped asking the silent server once they had found it dead;
  for how long is not measured. NX-OS asks it again for every login and every command.
- On IOS XR, the first command after the file was committed waited 10 seconds once ([L103-paste-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-paste-cisco_xrd.md)).
- **When a port49d comes back**, users are not let in at once on every platform. The lab stopped the healthy port49d
  while the first server was silent, started it again, and tried a login every 5 seconds. A user got in after about 6
  seconds on EOS, 8 on NX-OS, 17 on IOS XE and half a minute on IOS XR, the same in both runs on IOS XE and IOS XR.
  On IOS XE the first login was refused in both runs and the second one worked. On IOS XR the five logins before that
  were refused without port49d being asked. On Junos the first login worked, but the lab does not show that Junos had found
  port49d dead before. A login may itself keep the device from asking again, which the lab did not exclude.
- The very first login after an outage begins is not measured: the servers had been silent for a minute or more.
- The waits are the devices' own TACACS+ timeouts in the files as shipped. No timeout or dead-time line was changed.
- Measured over plain TCP, logging in by SSH, in December 2026. The TLS files, SR Linux, the console (except on XRd) and a
  list with the healthy server first were not run this way.
  Both silent: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe.md) (and [run 2](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe-run2.md), [run 3](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe-run3.md)),
  [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-arista_eos.md), [Junos](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-juniper_vsrx.md),
  [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_xrd.md) (and [run 2](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_xrd-run2.md)).
  One silent: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-arista_eos.md),
  [Junos](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-juniper_vsrx.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd.md); second runs for
  [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe-run2.md) and [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd-run2.md).
- NX-OS has a `deadtime` line that takes the per-command wait away, at a price:
  [the NX-OS page](cisco-nx-os-details.md#deadtime) has both sides. Our file ships without it.

## How to read a device page

Every device page has the lead (the one thing that bites), Reference configuration (files under `deploy/device-aaa/`), What the lab measured, Traps, Unmeasured and Lab evidence. The EOS, IOS XE, IOS XR and NX-OS pages also have sections on pasting the file and on the console, because the lab measured them there. Where the lab did not measure the paste, the console or taking port49 off again, the page says so under Unmeasured.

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
