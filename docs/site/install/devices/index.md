---
title: Tell port49 about your devices
description: Choose where port49 gets its list of devices, from NetBox, Nautobot or a file, and who may change that list.
---

# File or NetBox?

port49 answers only the devices on its list, the inventory. This page helps you choose where that list comes from.

| Your situation | Use | Start here |
|---|---|---|
| Your devices are in NetBox 4.x, or Nautobot 2.x or 3.x | `port49-inventory`, a service that reads them every 10 minutes | [From NetBox or Nautobot](netbox-nautobot.md) |
| A lab, a pilot or a small network | One YAML file | [From a file](file.md) |

You can start with the file and [move later](../../operate/devices/start-a-sync.md#moving-from-a-file). port49d takes one of the two:
[`inventory_file`](../../reference/config/port49d.md#inventory_file) or
[`inventory.service`](../../reference/config/port49d.md#inventory-service-url). It doesn't start with both.

## Keep a device out until you set it up {#set-up-later}

!!! warning "A device that is on the list too early can lock you out while you set it up"
    Once a device is on the list, port49 answers it, and the device refuses its own local account. That can happen while you
    are still pasting its configuration. Add each device only when its [device page](../device/index.md) says so.

- **File:** the file starts empty. Leave it like that for now.
- **NetBox or Nautobot:** port49 reads only devices with a tag you choose. Tag a device when its page says so.

## Who may change the list {#who-may-write-the-inventory}

!!! warning "Whoever can edit the list can give access"
    Your policy says who may log in by site, role or device name. Someone who edits those in NetBox, Nautobot or the file
    changes who gets in. Give write access only to people who may also change the policy.

- Give port49 a [token that can only read](what-the-sync-reads.md#token-permissions).
- Keep the file writable by root or port49d's own user only. port49d refuses it otherwise.
- [Protect your most important devices](../../operate/devices/protect.md) with a key of their own.
- Turn on [monitoring](../monitoring.md). An edit that changes a known device's key, platform or address, or gives it to
  more people, [opens a ticket](../../reference/alerts.md#port49_inventory_privilege_changes).
