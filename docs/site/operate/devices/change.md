---
title: Add, change or remove a device
description: Add a device to port49, give it a new address or name, replace a switch, or take a device out, and see that port49 took the change.
---

# Add, change or remove a device

Use this page when a device is racked, renumbered, renamed, replaced or retired. At the end port49 serves the new list, and you
have seen it do so. Your devices come from [NetBox or Nautobot](../../install/devices/what-is-read.md) or from
[a file](../../install/devices/file.md). Each step says what to do for both.

!!! warning "A device that port49 doesn't know gets no answer"
    A device that isn't in the inventory is closed without a reply (`device_unknown`). A device that connects from an address
    you didn't list is closed too. List every address it may connect from.

## How you see that a change went through

You edit the source, then port49 syncs it, then port49d reads the result. Look for each one:

1. **The sync.** NetBox and Nautobot are read every `interval` (10 minutes by default). To start one now, run this. The service's
   [log](../../fix/index.md#read-the-log) then says `sync (...): published bundle N`. With a file, port49d reads it within two
   reload intervals, so skip this step. Command reference: [`port49-inventory sync`](../../reference/commands.md#port49-inventory-sync).

    === "systemd"

        ```sh title="On the inventory sync server"
        sudo port49-inventory sync
        ```

    === "Containers"

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose exec port49-inventory port49-inventory sync
        ```

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync
        ```

        With another release name, replace `port49-` at the start of each name.

    Below, "run the sync" means this command. Add `--dry-run` to see what it would change without publishing anything.

2. **port49d.** port49d polls every 30 seconds by default. After that its [log](../../fix/index.md#read-the-log) says
   `inventory reloaded`. The metric `port49_inventory_bundle_sequence` is the number of the bundle in force, so it should
   equal the `N` above. Read it like this:

    === "systemd"

        ```sh title="On the port49d server"
        curl -s 127.0.0.1:9049/metrics | grep port49_inventory_bundle_sequence
        ```

    === "Containers"

        ```sh title="On the port49d server"
        curl -s 127.0.0.1:9049/metrics | grep port49_inventory_bundle_sequence
        ```

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl get --raw "/api/v1/namespaces/port49/pods/port49-port49d-0:9049/proxy/metrics" | grep port49_inventory_bundle_sequence
        ```

## Add a device

1. Set the device up on its [platform page](../../install/device/index.md). The page says when to add it to the
   inventory. The reason is there: once port49 serves a device, it refuses the break-glass account's commands,
   also in the session you pasted the configuration in. A device that has no port49 in its configuration uses its local
   accounts, whatever the inventory says.
2. Add it where your list lives. Each device needs a name without spaces, a platform and a primary IP.
    - **NetBox or Nautobot:** add the device, with the tag that
      [selects devices for port49](../../install/devices/what-is-read.md#filter-devices) if you use one.
    - **A file:** add an entry as in [Devices from a file](../../install/devices/file.md).
3. Check that port49 took it, as above.
4. Log in with [`port49 ssh`](../../reference/commands.md#port49-ssh). You should get a session.

If the device doesn't appear, see [Devices port49 leaves out](../../fix/devices-left-out.md).

## Change a device

Pick what you are doing.

### The device gets a new address

Logins fail from the moment the device connects from an address port49 doesn't know. port49 holds a change of address on more
than 3 devices an hour until you allow it ([held changes](held-changes.md)).

1. Plan to keep one old address on the device until the new one works. A device that keeps one of its addresses isn't held.
2. Look at what the change does before it ships.
    - **NetBox or Nautobot:** edit the device, then ask the service what a sync would change. It publishes nothing.

        Run the sync with `--dry-run` ([how](#how-you-see-that-a-change-went-through)).
        Command reference: [`port49-inventory sync`](../../reference/commands.md#port49-inventory-sync). A held change shows with an
        ID. Look for removals, and for a device that nobody can log in to.

        Edit first, then check, because the dry run reads NetBox as it is now. The service also syncs by itself every
        `interval`, so a half-done edit can go live before you run it.

        - **What protects you:** port49 holds more than 3 changes of key, transport or address an hour
          ([held changes](held-changes.md)), and refuses a removal of more than a tenth of the fleet.
        - **What doesn't:** one device's new address, name or platform goes live at the next sync, with no hold. Make each
          edit complete in one save.

    - **A file:** compare the old file with the new one.

        ```sh title="In your policy repository"
        port49 inventory diff --policy policy.yaml old.yaml new.yaml
        ```

        Command reference: [`port49 inventory diff`](../../reference/commands.md#port49-inventory-diff). Lines that start with `!`
        name devices that nobody can log in to any more.

3. Let the sync run, and check it went through. After it, you can still see what a published change did:

    ```sh title="On your workstation"
    port49 inventory diff --policy policy.yaml --service https://HOST:PORT --ca ca.pem --cert alice.pem --key alice-key.pem --from SEQUENCE
    ```

    `SEQUENCE` is the number of the bundle before the change. This needs a certificate your name is listed for under `readers` or
    `syncers`.

4. Log in once.

### You replace a switch

The new switch has a new name at the old address, or the old name at a new address. Do it in this order:

1. Set the new switch up on its [platform page](../../install/device/index.md), with its own key if you use
   [one key per device](protect.md).
2. If your policy names the old switch, change it there too, in the same merge. A rule for `leaf-07` doesn't cover
   `leaf-07b`: after the swap, nobody with that grant can log in, or a deny stops applying.
3. A removal is refused if it is more than a tenth of the fleet. An inventory file lets one removal pass while another device stays. With NetBox or Nautobot and nine devices or fewer, every removal is refused. In that case
   [raise the limit on purpose](remove-many.md#a-deliberate-large-removal) before you edit.
4. In one edit, add the new device and remove or rename the old one.
    - **NetBox or Nautobot:** make the edit, then run the sync ([how](#how-you-see-that-a-change-went-through)).
    - **A file:** edit it. port49d reads it by itself.
5. Check that port49 took it, as above. You should see `published bundle N` and then `inventory reloaded`.
6. Log in to the new switch with [`port49 ssh`](../../reference/commands.md#port49-ssh). You should get a session.
7. Expect an alert. A new name at an old address raises the ticket alert
   [`port49_inventory_privilege_changes`](../../reference/alerts.md#port49_inventory_privilege_changes). port49 can't tell a
   replacement from an old switch renamed to give other people access, so someone reads the change.

### A device gets a new name

1. If your policy names the device, change it there too, in the same merge.
2. If the device is on TLS, its certificate must carry the new name, or the new name plus one of your DNS suffixes, or one of
   its addresses ([How a device is identified](../../install/tls.md#how-a-device-is-identified)). Otherwise port49d refuses the device
   until it has a new certificate.
3. Check the change went through, as above.

## Remove a device

1. Check the size of the removal first. port49 refuses a removal of more than a tenth of the fleet. With NetBox or Nautobot and nine or fewer
   devices, that is any removal (an inventory file lets one through). Then [raise the limit on purpose](remove-many.md#a-deliberate-large-removal)
   before you edit, or the sync stops with your edit in NetBox.
2. Take the device out of the list. In NetBox or Nautobot, remove the device or the tag that selects it. In a file, delete
   its entry.
3. Check that port49 took it, as above. You should see `inventory reloaded`, and the device's next login attempt closed
   without a reply (`device_unknown`).
4. People who are logged in to the device keep their session on the device. port49 no longer answers it, so what they can do
   next depends on the device: it falls to its local method. [Break-glass](../../install/device/index.md#break-glass) says what
   that is.
5. Take the TACACS+ server out of the device's own configuration last.
