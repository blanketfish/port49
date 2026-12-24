---
title: Devices
description: Set up a network device to log people in through port49, what every device needs, and the page for each platform.
---

# Devices

port49 serves network devices without changing their software. This section tells you how to set up each platform, and what the device does when port49 can't answer.

Each platform has two pages. The setup page has the steps. The details page has what we measured, with the release and the lab note for each fact.

| Platform | Set up | How it behaves, and how we tested it |
|---|---|---|
| Arista EOS | [Set up](arista-eos.md) | [Details](../../reference/platforms/arista-eos.md) |
| Cisco IOS XE (and IOL-XE) | [Set up](cisco-ios-xe.md) | [Details](../../reference/platforms/cisco-ios-xe.md) |
| Cisco IOS XR | [Set up](cisco-ios-xr.md) | [Details](../../reference/platforms/cisco-ios-xr.md) |
| Cisco NX-OS | [Set up](cisco-nx-os.md) | [Details](../../reference/platforms/cisco-nx-os.md) |
| Juniper Junos | [Set up](juniper-junos.md) | [Details](../../reference/platforms/juniper-junos.md) |
| Nokia SR Linux | [Set up](nokia-sr-linux.md) | [Details](../../reference/platforms/nokia-sr-linux.md) |
| Anything else | [Other platforms](other-platforms.md) | none |

## Break-glass {#break-glass}

Break-glass is the device's own local account. It is for when port49 can't answer. While port49 works, everybody logs in through port49, on the console too.

When port49d is stopped, can't be reached, or has closed its listeners because its store is gone, devices take the break-glass account by themselves.

port49 keeps break-glass out of the way while it works, for two reasons:

- A shared account such as `breakglass` or `admin` doesn't say who logged in.
- Where a device checks a login against its own lists, port49 decides nothing, and its log has no decision for what that account did. What still reaches the log differs by platform: for IOS XR, see [the console lines](../../reference/platforms/cisco-ios-xr.md#console-lines), and for IOS XE, [the console](../../reference/platforms/cisco-ios-xe.md#the-console).

The IOS XR, IOS XE and EOS files carry lines, commented out, that let break-glass in on the console at all times. port49 doesn't recommend them. On NX-OS we found no line that does it. On Junos and SR Linux we didn't measure the console. Each setup page says what its console does.

### Where to keep the password {#break-glass-password}

Keep it in a password manager or a vault that records who read it. A shared account doesn't say who logged in, so that record is how you find out.

- **It must open when the network is down.** Check that you can reach the vault without the devices you would be fixing. Check that you can sign in to it without the identity provider that port49 uses. If you can't, keep a sealed copy offline.
- **Use a different password on each device,** or at least at each site. One that leaks then opens little.
- **Store the enable secret with it** where the device page has you set one.
- **Change it after an emergency,** and when someone who knew it leaves.
- **Test break-glass on each platform before you need it,** and again after you change the password. While port49 answers, most devices refuse break-glass, so nobody notices a typing mistake until an emergency. The steps are in [troubleshooting](../../fix/break-glass.md#no-token-way-in).
    - On IOS XE, NX-OS, EOS and IOS XR, take that one device out of the inventory, log in with break-glass, and put it back. The lab did this on all four.
    - On SR Linux and Junos, stop every port49d the device uses. Taking the device out of the inventory was not tested there. Nobody can log in with port49 on any device they serve until they run again, so do it in a maintenance window.

What the device does when port49d's machine gives no answer, and how long users wait, is on [the break-glass page](../../fix/break-glass.md#no-answer). Each platform's details page has its own measurements.

## Add the device to the inventory {#add-to-the-inventory}

A device page sends you here at the step that adds the device. Until then the device stays out of the inventory, so port49d doesn't answer it
while you paste ([why](../devices/index.md#set-up-later)).

=== "From a file"

    1. Add the device's entry to your `inventory.yaml` ([the format](../devices/file.md#set-it-up)).
    2. Put the file on every port49d and broker server, as in step 3 of that page.
    3. Wait for `inventory reloaded` in each log. For systemd, on each server:

        ```sh title="On the port49d and broker servers"
        sudo journalctl -u port49d -b | grep 'inventory reloaded'
        sudo journalctl -u port49-broker -b | grep 'inventory reloaded'
        ```

=== "From NetBox or Nautobot"

    1. In NetBox or Nautobot, give the device the tag `port49` (the tag you set in [`filter.tags`](../../reference/config/port49-inventory.md#sync-filter-tags)).
    2. Make the service read now, with [`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync). Without it, the next read comes
       within 10 minutes. For systemd:

        ```sh title="On the inventory sync server"
        sudo port49-inventory sync
        sudo journalctl -u port49-inventory -b | grep 'published bundle'
        ```

        For containers and Helm, use the `sync` command of [step 4 of First sync](../devices/netbox-nautobot.md#4-start-it) for your method.
    3. **If port49d and the broker still read `inventory_file` (a new install),** do [step 6 of First sync](../devices/netbox-nautobot.md#point-at-service)
       now, and the check at its end replaces the next one.
    4. Wait until the bundle number goes up on every port49d host. It takes up to 30 seconds. For systemd:

        ```sh title="On the port49d server"
        curl -s 127.0.0.1:9049/metrics | grep '^port49_inventory_bundle_sequence'
        ```

The device page's wait, such as a minute over TCP, counts from the moment every port49d has the device.

## How to read a device page

Each setup page has the same sections in the same order:

1. Before you start
2. Load the configuration
3. Paste it, step by step
4. Check that it works
5. Locked out partway
6. Turn it off again
7. What we haven't tested

If something doesn't exist on a platform, the section says so in one sentence. What happens when port49 is down is not on these pages: [Get in with break-glass](../../fix/break-glass.md) has it for every platform.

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
