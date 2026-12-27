---
title: How each platform behaves
description: "How to read the platform pages: what is measured, what the status words mean, and how port49 shares one connection."
---

# How each platform behaves

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

Each platform has a page with every fact the lab measured, sorted by topic, with the release and the lab note:
[Arista EOS](arista-eos.md), [Cisco IOS XE](cisco-ios-xe.md), [Cisco IOS XR](cisco-ios-xr.md), [Cisco NX-OS](cisco-nx-os.md),
[Juniper Junos](juniper-junos.md) and [Nokia SR Linux](nokia-sr-linux.md).

## How to read a device page

Every setup page has the same sections in the same order: Before you start, Load the configuration, Paste it step by step, Check that it
works, Locked out partway, Turn it off again, What we haven't tested. If something doesn't exist on a platform, the section says so.
Each setup page has that platform's behavior when port49 can't answer, and [Get in with break-glass](../../troubleshoot/break-glass.md) compares them all.

The details page lists every measured fact, sorted by topic, with the release it was measured on and a link to the lab note. A fact is measured when a linked results note shows it. A fact is unmeasured when it appears only in a yellow "Unmeasured" box.

A box that says a device is "reported" to do something means a person saw it and the lab did not measure it. Treat that as an expectation, not a limit.

A result for one release is not a result for another release or hardware family the page does not name. A platform not listed was not tested.

## Qualified platforms {#qualified-platforms}

--8<-- "docs/qualified-platforms.md:3"

Every row is **tested by us**. **Reported by a user** ([how to report one](../../install/device/test-a-platform.md)): none yet.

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
    vSRX cannot be run in the harness. On it, and on any platform not listed above, whether the device takes replies out of request order is unknown ([L94](../lab-register.md#l94), open).
