---
title: Add, change or remove a device
description: Add a device to port49, change its address or platform, or take it out, with the checks that stop a mistake from locking people out.
---

# Add, change or remove a device

Use this page when a device is racked, renumbered, replaced or retired. At the end port49 serves the new list, and you
know what to check first. Your devices come from [NetBox or Nautobot](../admin/inventory-netbox.md) or from
[a file](../admin/inventory-file.md). The steps differ only in where you edit.

!!! warning "A device that port49 doesn't know gets no answer"
    A device that isn't in the inventory is closed without a reply (`device_unknown`). A device that connects from an
    address you didn't list is closed too. List every address it may connect from.

## Add a device

1. Set the device up first: [its platform page](../admin/devices/index.md). It must use port49 for logins before you add it
   here, or nobody can log in.
2. Add it where your list lives. Each device needs a name without spaces, a platform and a primary IP. In NetBox or
   Nautobot, add the tag that [selects devices for port49](../admin/inventory-netbox.md#filter-devices), if you use one.
   In a file, add an entry as in [Devices in a file](../admin/inventory-file.md).
3. Wait for the next sync, or start one:

    ```sh title="On the inventory sync server"
    sudo port49-inventory sync
    ```

    Command reference: [`port49-inventory sync`](../reference/commands.md#port49-inventory-sync). With a file, port49d reads
    it within two reload intervals.

4. Log in to the device with [`port49 ssh`](../reference/commands.md#port49-ssh). You should get a session.

If the device doesn't appear, see [Devices port49 leaves out](../admin/inventory-left-out.md).

## Change a device

A new address, platform or key can stop its logins until the device matches. port49 holds a change of address, shared key or
transport on more than 3 devices an hour until you allow it ([held changes](../admin/inventory-held-changes.md)).

1. Before you change the address, check that the device keeps one address it already connects from, or plan the change on
   the device in the same window.
2. Edit the device in NetBox, Nautobot or the file.
3. Check what changes, in your policy repository:

    ```sh title="In your policy repository"
    port49 inventory diff --policy policy.yaml old.yaml new.yaml
    ```

    Command reference: [`port49 inventory diff`](../reference/commands.md#port49-inventory-diff). Look for lines that start
    with `!`. They name devices that nobody can log in to any more.

4. Let the sync run, and log in once.

An edit that gives a known device another key, platform or address opens a ticket
([`port49_inventory_privilege_changes`](../reference/alerts.md#port49_inventory_privilege_changes)). That is expected here.

## Remove a device

1. Take the device out of the list, or remove the tag that selects it.
2. Run the sync. The device stops getting an answer.
3. If you remove more than a tenth of the fleet at once, port49 refuses the change until you
   [raise the limit on purpose](../admin/inventory-removals.md#a-deliberate-large-removal).
4. Take the TACACS+ server out of the device's own configuration last.
