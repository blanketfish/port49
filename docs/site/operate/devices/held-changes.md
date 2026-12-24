---
title: Allow a held change
description: What port49 does when one edit gives many devices another key, transport or address, and how to let a planned change through.
---

# Allow a held change {#held-changes}

A device that gets another shared key, moves between TCP and TLS, or gets another address can't log in until you change the
device too. One edit in NetBox or Nautobot can do that to many devices at once.

Two examples are a new `site` that a key group matches, and wrong primary IPs. So port49 holds big changes of this kind until
you allow them. This page shows how to see a held change, undo it or let it through.

## What is held

port49-inventory lets 3 devices through in an hour
([`safety.max_connection_changes`](../../reference/config/port49-inventory.md#safety-max_connection_changes)). If more would
change, it holds all of them, the first 3 too.

- **A held device goes on working.** It keeps its old key, transport, platform and attributes, and the same people may log
  in to it. If only its address changed, it keeps the old address, and the rest of the edit applies at once.
- Everything else is published at once, also the removal of a stolen device.
- The devices stay held until someone allows or undoes the change, however long that takes. Later changes are held with them.

[`port49-inventory sync --dry-run`](../../reference/commands/port49-inventory.md#port49-inventory-sync) lists the devices. The service's log counts them, and the ticket alert
[port49_inventory_changes_held](../../reference/alerts.md#port49_inventory_changes_held) fires after 10 minutes.

!!! warning "A held device also keeps its old access"
    If the edit also changes the key or transport and should take people's access away, they keep it while the device is
    held. If the new `site` has a deny, it doesn't apply yet either. To cut access at once, change the policy, or run
    [`port49 revoke`](../../reference/commands/port49.md#port49-revoke) for a person.

!!! danger "A held address that another device has now"
    Three or fewer such changes in an hour go straight through, so you can swap two devices as usual. While a change is
    held, the address stays with the old device.

    If `edge-09` has the old address of the held `leaf-01` now, port49 still treats it as `leaf-01`. With the same shared
    key, whoever may log in to `leaf-01` gets into `edge-09`. The page
    [port49_inventory_held_address_claimed](../../reference/alerts.md#port49_inventory_held_address_claimed) fires at once.
    Allow or undo such a change first.

## If nobody planned it

Undo the edit in NetBox or Nautobot. The next sync ends the hold.

## If it is planned {#allow-a-held-change}

You need to run commands on the inventory service. Whoever can do that can allow held changes.

1. Look at the held devices. This publishes nothing. Command reference:
   [`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync).

    === "systemd"

        ```sh title="On the inventory sync server"
        sudo port49-inventory sync --dry-run
        ```

        Whoever is root on this host can allow held changes.

    === "Containers"

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose exec port49-inventory port49-inventory sync --dry-run
        ```

        Whoever may use Docker on this host can allow held changes.

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --dry-run
        ```

        With another release name, replace `port49-` at the start of each name.

        Whoever may run `kubectl exec` in this pod can allow held changes. The log shows the same user, 65532, for all of
        them, and the audit log of Kubernetes has the person.

    You should see one line for each held device, and an ID.

2. Compare the lines with what you planned. Moves from TLS to the shared key come first, because they are less secure.
3. Run the same command with `--allow-changes ID`, using the ID it printed. Only the changes on that list go through. An
   edit that someone made since stays held, with a new ID.

    !!! warning "Their logins through port49 fail from the moment you run this"
        Each device on the list stops logging people in through port49 until you change it in step 4. Keep the batch
        small and have the local login ready.

    === "systemd"

        ```sh title="On the inventory sync server"
        sudo port49-inventory sync --allow-changes ID
        ```

    === "Containers"

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose exec port49-inventory port49-inventory sync --allow-changes ID
        ```

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --allow-changes ID
        ```

4. Change the devices now. For TLS, leave the old server on the device until the new one works.

You need no certificate on the service's host. From another computer, use
[`port49 inventory sync`](../../reference/commands/port49.md#port49-inventory-sync) with the same flags
([who may sync](inventory-service.md#who-may-sync)). A script that changes a device before step 3 locks port49 out of it
until then. With `--json`, the ID is in `allow_id`.

### Example: move 40 switches to TLS

The switches trust port49's CA and have certificates ([Migrating a device](move-to-tls.md)).

1. Add the TLS server to each switch, and keep the old server.
2. Set the [transport field](move-synced-to-tls.md) of the 40 switches to `tls` in NetBox or Nautobot. After the next sync they
   are held, and nothing has changed for anyone.
3. See whether the list has your 40 switches and no other, let it through, and log in to one of them:

    Command reference: [`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync), [`port49 ssh`](../../reference/commands/port49.md#port49-ssh).

    ```sh title="On the inventory sync server"
    sudo port49-inventory sync --dry-run
    sudo port49-inventory sync --allow-changes ID
    ```

    ```sh title="On your workstation"
    port49 ssh leaf-01
    ```

4. Remove the old server from each switch whose login works.

**One urgent device behind many held ones:** add `--device NAME` in step 3. Only that device's change goes through. Or undo the
big edit, or allow all of it.

**If a device stays held although you named it,** its new address still belongs to another held device. The command names
every device to allow with it, and exits 1.

### Example: renumber 200 devices

If you can, give port49 both addresses first, for example with [`addresses.interfaces`](../../reference/config/port49-inventory.md#sync-addresses-interfaces). A device that keeps one of its
addresses isn't held, so nobody loses a login. Otherwise the 200 are held. Let a few through with `--device`, change them,
and go on with the next. A range that moves within itself goes through as a whole, or from its free end.

## Keep the key groups for the old values

Don't delete them from the policy until the change is allowed or undone. If one is gone, port49-inventory can't hold that
device any longer. It publishes the new record, and the log names the device.

If another group matches the old values, for example by address range, the devices get that group's key, and their logins
fail. port49d [refuses that policy](../policy/key-changes.md#changed-keys) if there are more than 3.

## More

What counts as a change, what to do after a restore, and what port49d does when it refuses an inventory:
[Keys that change with the inventory](changed-keys.md).
