---
title: Set up a device
description: Set up a network device to log people in through port49, what every device needs, and the page for each platform.
---

# Before you change a device

port49 serves network devices without changing their software. This section tells you how to set up each platform, and what the device does when port49 can't answer.

Each platform has two pages. The setup page has the steps. The details page has what we measured, with the release and the lab note for each fact.

| Platform | Set up | How it behaves, and how we tested it |
|---|---|---|
| Arista EOS | [Set up](arista-eos.md) | [Details](../../agents/platforms/arista-eos.md) |
| Cisco IOS XE (and IOL-XE) | [Set up](cisco-ios-xe.md) | [Details](../../agents/platforms/cisco-ios-xe.md) |
| Cisco IOS XR | [Set up](cisco-ios-xr.md) | [Details](../../agents/platforms/cisco-ios-xr.md) |
| Cisco NX-OS | [Set up](cisco-nx-os.md) | [Details](../../agents/platforms/cisco-nx-os.md) |
| Juniper Junos | [Set up](juniper-junos.md) | [Details](../../agents/platforms/juniper-junos.md) |
| Nokia SR Linux | [Set up](nokia-sr-linux.md) | [Details](../../agents/platforms/nokia-sr-linux.md) |
| Anything else | [Other platforms](other-platforms.md) | none |

## Break-glass {#break-glass}

Break-glass is the device's own local account. It is for when port49 can't answer. While port49 works, everybody logs in through port49, on the console too.

When port49d is stopped, can't be reached, or has closed its listeners because its store is gone, devices take the break-glass account by themselves.

port49 keeps break-glass out of the way while it works, for two reasons:

- A shared account such as `breakglass` or `admin` doesn't say who logged in.
- Where a device checks a login against its own lists, port49 decides nothing, and its log has no decision for what that account did. What still reaches the log differs by platform: for IOS XR, see [the console lines](../../agents/platforms/cisco-ios-xr.md#console-lines), and for IOS XE, [the console](../../agents/platforms/cisco-ios-xe.md#the-console).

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

        For containers and Helm, use the `sync` command of [step 4 of From NetBox or Nautobot](../devices/netbox-nautobot.md#4-start-it) for your method.
    3. **If port49d and the broker still read `inventory_file` (a new install),** do [step 5 of From NetBox or Nautobot](../devices/netbox-nautobot.md#point-at-service)
       now, and the check at its end replaces the next one.
    4. Wait until the bundle number goes up on every port49d host. It takes up to 30 seconds. For systemd:

        ```sh title="On the port49d server"
        curl -s 127.0.0.1:9049/metrics | grep '^port49_inventory_bundle_sequence'
        ```

The device page's wait, such as a minute over TCP, counts from the moment every port49d has the device.

## Qualified platforms

--8<-- "docs/qualified-platforms.md:3"

## Reference configurations

--8<-- "deploy/device-aaa/README.md:reference"

The files are in [`deploy/device-aaa/`](https://github.com/blanketfish/port49/tree/main/deploy/device-aaa) in the repository.
