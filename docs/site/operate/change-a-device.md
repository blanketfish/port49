---
title: Add, change or remove a device
description: Add a device to port49, give it a new address or name, replace a switch, or take a device out, and see that port49 took the change.
---

# Add, change or remove a device

Use this page when a device is racked, renumbered, renamed, replaced or retired. At the end port49 serves the new list, and you
have seen it do so. Your devices come from [NetBox or Nautobot](../admin/inventory-netbox.md) or from
[a file](../admin/inventory-file.md). Each step says what to do for both.

!!! warning "A device that port49 doesn't know gets no answer"
    A device that isn't in the inventory is closed without a reply (`device_unknown`). A device that connects from an address
    you didn't list is closed too. List every address it may connect from.

## How you see that a change went through

You edit the source, then port49 syncs it, then port49d reads the result. Look for each one:

1. **The sync.** NetBox and Nautobot are read every `interval` (10 minutes by default). To start one now, run this. The service's log then says
   `sync (...): published bundle N`. With a file, port49d reads it within two reload intervals, so skip this step.

    ```sh title="On the inventory sync server"
    sudo port49-inventory sync
    ```

    Command reference: [`port49-inventory sync`](../reference/commands.md#port49-inventory-sync).

2. **port49d.** port49d polls every 30 seconds by default. After that its log says `inventory reloaded`. The metric
   `port49_inventory_bundle_sequence` is the number of the bundle in force, so it should equal the `N` above.

## Add a device

1. Set the device up first: [its platform page](../admin/devices/index.md). It must use port49 for logins before you add it
   here, or nobody can log in.
2. Add it where your list lives. Each device needs a name without spaces, a platform and a primary IP.
    - **NetBox or Nautobot:** add the device, with the tag that
      [selects devices for port49](../admin/inventory-netbox.md#filter-devices) if you use one.
    - **A file:** add an entry as in [Devices in a file](../admin/inventory-file.md).
3. Check that port49 took it, as above.
4. Log in with [`port49 ssh`](../reference/commands.md#port49-ssh). You should get a session.

If the device doesn't appear, see [Devices port49 leaves out](../admin/inventory-left-out.md).

## Change a device

Pick what you are doing.

### The device gets a new address

Logins fail from the moment the device connects from an address port49 doesn't know. port49 holds a change of address on more
than 3 devices an hour until you allow it ([held changes](../admin/inventory-held-changes.md)).

1. Plan to keep one old address on the device until the new one works. A device that keeps one of its addresses isn't held.
2. Look at what the change does before it ships.
    - **NetBox or Nautobot:** edit the device, then ask the service what a sync would change. It publishes nothing.

        ```sh title="On the inventory sync server"
        sudo port49-inventory sync --dry-run
        ```

        Command reference: [`port49-inventory sync`](../reference/commands.md#port49-inventory-sync). A held change shows with an
        ID. Anything that shows as a removal or a device that nobody can log in to needs a look first. The check
        happens against NetBox as it is now, so you must edit before you run it.

    - **A file:** compare the old file with the new one.

        ```sh title="In your policy repository"
        port49 inventory diff --policy policy.yaml old.yaml new.yaml
        ```

        Command reference: [`port49 inventory diff`](../reference/commands.md#port49-inventory-diff). Lines that start with `!`
        name devices that nobody can log in to any more.

3. Let the sync run, and check it went through. After it, you can still see what a published change did:

    ```sh title="On your workstation"
    port49 inventory diff --policy policy.yaml --service https://HOST:PORT --ca ca.pem --cert alice.pem --key alice-key.pem --from SEQUENCE
    ```

    `SEQUENCE` is the number of the bundle before the change. This needs a certificate your name is listed for under `readers` or
    `syncers`.

4. Log in once.

### You replace a switch

The new switch has a new name at the old address, or the old name at a new address.

1. Give the new device the key it needs ([Rotate a device key](../admin/key-rotation-device-keys.md) if it has its own).
2. Add the new device, and remove or rename the old one in the same edit.
3. Expect two alerts: a new name at an old address pages as `port49_inventory_address_moved` and opens a ticket
   ([`port49_inventory_privilege_changes`](../reference/alerts.md#port49_inventory_privilege_changes)). port49 can't tell a
   replacement from the old switch renamed to give other people access, so someone reads the change.

### A device gets a new name

1. If your policy names the device, change it there too, in the same merge.
2. If the device is on TLS, its certificate must carry the new name, or the new name plus one of your DNS suffixes, or one of
   its addresses ([How a device is identified](tls.md#how-a-device-is-identified)). Otherwise port49d refuses the device
   until it has a new certificate.
3. Check the change went through, as above.

## Remove a device

1. Take the device out of the list. In NetBox or Nautobot, remove the device or the tag that selects it.
2. Check that port49 took it. The device stops getting an answer.
3. If you remove more than a tenth of the fleet at once, port49 refuses the change until you
   [raise the limit on purpose](../admin/inventory-removals.md#a-deliberate-large-removal).
4. Take the TACACS+ server out of the device's own configuration last.
