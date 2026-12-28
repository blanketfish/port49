---
title: Set up a device
description: Set up a network device to log people in through port49, what every device needs, and the page for each platform.
---

# Before you change a device

Read these rules once, before your first device. Then follow the page for your platform. Start with one device that nobody depends on.

| Platform | We tested | TLS |
|---|---|---|
| [Arista EOS](arista-eos.md) | 4.31.2F, 4.36.3M | from 4.36.1F |
| [Cisco IOS XE](cisco-ios-xe.md) | 17.13.01a, 17.18.02 | from 17.18.1 |
| [Cisco NX-OS](cisco-nx-os.md) | 10.4(2)F, 10.6(2)F | from 10.6(1)F |
| [Cisco IOS XR](cisco-ios-xr.md) | 26.1.1 | on 26.1.1 |
| [Juniper Junos](juniper-junos.md) | 21.4R3, 23.4R2, 26.2R1 | no tested way to install the certificate |
| [Nokia SR Linux](nokia-sr-linux.md) | 26.7.2 | no |
| [Anything else](other-platforms.md) | nothing. [Test it yourself](test-a-platform.md) | not tested |

All of these were virtual devices or containers. We have tested no hardware.
[The full list](../../agents/platforms/index.md#qualified-platforms) has every image, and the [lab register](../../agents/lab-register.md) every test.

## Break-glass {#break-glass}

Break-glass is the device's own local account, for when port49 can't answer. While port49 answers, the device refuses it, over SSH and on
the console where we tested that. This is the opposite of what you may be used to, and it has two reasons:

- A shared account such as `admin` doesn't say who logged in.
- When the device checks a password itself, your policy decides nothing and port49's log can't say who did what.

When every port49d is stopped or can't be reached, the device takes break-glass by itself. Each platform page says how long that takes.

### Where to keep the password {#break-glass-password}

- Keep it in a vault that records who read it. That record is how you find out who used the account.
- **Check that you can open the vault when the network and your identity provider are down.** If you can't, keep a sealed copy offline.
- Use a different password on each device, or at least at each site.
- Store the enable secret with it, where the platform page has you set one.
- Change it after an emergency, and when someone who knew it leaves.

**Test break-glass on each platform before you need it,** and again after each password change. While port49 answers nobody notices a typing
mistake. [The steps are here](../../troubleshoot/break-glass.md#no-token-way-in).

- **IOS XE, NX-OS, EOS and IOS XR:** take that one device out of the inventory, log in with break-glass, and put it back. If it is your only device, stop port49d
  instead: port49d never accepts an empty list.
- **Junos and SR Linux:** stop every port49d the device uses. Nobody can log in through port49 on any of their devices until you start them
  again, so do it in a maintenance window.

## Add the device to the inventory {#add-to-the-inventory}

The platform page sends you here at the right step. Until then the device stays out, so port49d can't refuse you in the middle of the paste
([why](../devices/index.md#set-up-later)).

=== "From a file"

    1. Add the device to your `inventory.yaml` ([the format](../devices/file.md#set-it-up)), and put the file on every port49d and broker
       server.
    2. Wait for `inventory reloaded` in each log. With systemd, on **every port49d and broker server**:

        ```sh title="On the port49d and broker servers"
        sudo journalctl -u port49d -b | grep 'inventory reloaded'
        sudo journalctl -u port49-broker -b | grep 'inventory reloaded'
        ```

=== "From NetBox or Nautobot"

    1. Give the device the tag `port49`, or the one you set in [`filter.tags`](../../reference/config/port49-inventory.md#sync-filter-tags).
    2. Start a read now with [`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync), or wait up to 10
       minutes. With systemd, on **the inventory server** (containers and Helm: [step 4](../devices/netbox-nautobot.md#4-start-it)):

        ```sh title="On the inventory server"
        sudo port49-inventory sync
        sudo journalctl -u port49-inventory -b | grep 'published bundle'
        ```

    3. On a new install, [point port49d and the broker at the service](../devices/netbox-nautobot.md#point-at-service) now.
    4. Wait until this number goes up on every port49d server, within about 30 seconds:

        ```sh title="On the port49d server"
        curl -s 127.0.0.1:9049/metrics | grep '^port49_inventory_bundle_sequence'
        ```

Start the platform page's wait, such as one minute, when every port49d has the device.

## The files

Does the device use another TACACS+ server now? Leave its server lines. Our file's login lists name only port49, so the device no longer asks
the old server. We tested this on Arista EOS only.

--8<-- "deploy/device-aaa/README.md:reference"
