---
title: Held changes
description: What port49 does when one edit gives many devices another key, transport or address, and how to let a planned change through.
---

# Held changes {#held-changes}

A device that gets another shared key, moves between TCP and TLS, or gets another address can't log in until you change the
device too. One edit in NetBox or Nautobot can do that to many devices at once.

Two examples are a new `site` that a key group matches, and wrong primary IPs. So port49 holds big changes of this kind until
you allow them. This page shows how to see a held change, undo it or let it through.

## What is held

port49-inventory lets 3 devices through in an hour
([`safety.max_connection_changes`](../reference/config/port49-inventory.md#safety-max_connection_changes)). If more would
change, it holds all of them, the first 3 too.

- **A held device goes on working.** It keeps its old key, transport, platform and attributes, and the same people may log
  in to it. If only its address changed, it keeps the old address, and the rest of the edit applies at once.
- Everything else is published at once, also the removal of a stolen device.
- The devices stay held until someone allows or undoes the change, however long that takes. Later changes are held with them.

[`port49-inventory sync --dry-run`](../reference/commands.md#port49-inventory-sync) lists the devices. The service's log counts them, and the ticket alert
[port49_inventory_changes_held](../reference/alerts.md#port49_inventory_changes_held) fires after 10 minutes.

!!! warning "A held device also keeps its old access"
    If the edit also changes the key or transport and should take people's access away, they keep it while the device is
    held. If the new `site` has a deny, it doesn't apply yet either. To cut access at once, change the policy, or run
    [`port49 revoke`](../reference/commands.md#port49-revoke) for a person.

!!! danger "A held address that another device has now"
    Three or fewer such changes in an hour go straight through, so you can swap two devices as usual. While a change is
    held, the address stays with the old device.

    If `edge-09` has the old address of the held `leaf-01` now, port49 still treats it as `leaf-01`. With the same shared
    key, whoever may log in to `leaf-01` gets into `edge-09`. The page
    [port49_inventory_held_address_claimed](../reference/alerts.md#port49_inventory_held_address_claimed) fires at once.
    Allow or undo such a change first.

## If nobody planned it

Undo the edit in NetBox or Nautobot. The next sync ends the hold.

## If it is planned

1. Look at it, on the host of port49-inventory. This publishes nothing:

    Command reference: [`port49-inventory sync`](../reference/commands.md#port49-inventory-sync).

    ```sh title="On the inventory sync server"
    sudo port49-inventory sync --dry-run
    ```

2. It prints one line for each held device. Compare them with what you planned. Moves from TLS to the shared key come
   first, because they are less secure.
3. Run the same command with `--allow-changes ID`, using the ID it printed. Only the changes on that list go through. An
   edit that someone made since stays held, with a new ID.
4. Change the devices. **Their logins through port49 fail between step 3 and this step,** so keep the batch small and have
   the local login ready. For TLS, leave the old server on the device until the new one works.

From another computer, use [`port49 inventory sync`](../reference/commands.md#port49-inventory-sync) with the same flags ([who may sync](inventory-service.md#who-may-sync)).
A script that changes a device before step 3 locks port49 out of it until then. With `--json`, the ID is in `allow_id`.

### Example: move 40 switches to TLS

The switches trust port49's CA and have certificates ([Migrating a device](../operate/tls.md#migrating-a-device-from-tcp-to-tls)).

1. Add the TLS server to each switch, and keep the old server.
2. Set the [transport field](inventory-tls.md) of the 40 switches to `tls` in NetBox or Nautobot. After the next sync they
   are held, and nothing has changed for anyone.
3. See whether the list has your 40 switches and no other, let it through, and log in to one of them:

    Command reference: [`port49-inventory sync`](../reference/commands.md#port49-inventory-sync), [`port49 ssh`](../reference/commands.md#port49-ssh).

    ```sh title="On the inventory sync server"
    sudo port49-inventory sync --dry-run
    sudo port49-inventory sync --allow-changes ID
    port49 ssh leaf-01
    ```

4. Remove the old server from each switch whose login works.

**One urgent device behind many held ones:** add `--device NAME` in step 3. Only that device's change goes through. Or undo the
big edit, or allow all of it.

**If a device stays held although you named it,** its new address still belongs to another held device. The command names
every device to allow with it, and exits 1.

### Example: renumber 200 devices

If you can, give port49 both addresses first, for example with [`addresses.interfaces`](../reference/config/port49-inventory.md#sync-addresses-interfaces). A device that keeps one of its
addresses isn't held, so nobody loses a login. Otherwise the 200 are held. Let a few through with `--device`, change them,
and go on with the next. A range that moves within itself goes through as a whole, or from its free end.

## Keep the key groups for the old values

Don't delete them from the policy until the change is allowed or undone. If one is gone, port49-inventory can't hold that
device any longer. It publishes the new record, and the log names the device.

If another group matches the old values, for example by address range, the devices get that group's key, and their logins
fail. port49d [refuses that policy](policy-key-changes.md#changed-keys) if there are more than 3.

## What isn't counted

- A new version of the same key, and a key set that accepts every key of the old one under the same `secret_ref`. So you can
  move a site without failed logins: list the old key under `accept` in the new key set first
  ([Key rotation](key-rotation-device-keys.md)).
- An edit of `key_groups:` in the policy. This limit doesn't count it, but [`port49 policy diff`](../reference/commands.md#port49-policy-diff) and port49d
  [refuse it](policy-key-changes.md#changed-keys).

An address counts when a device had IPv4 addresses and keeps none of them, or the same for IPv6. So if someone added wrong
IPv6 addresses to devices with IPv4, taking them away again is held too, and needs the ID. Two cases don't count, so check
them yourself before a bulk edit:

- The device keeps an address, but loses the one it connects from. Its logins fail. port49 can't tell which of its addresses
  a device connects from, so it can't warn you.
- The device gets one more address that sorts before the others. [`port49 ssh`](../reference/commands.md#port49-ssh) then connects to that one.

**In the first hour without `connection_changes.json`** in [`state_dir`](../reference/config/port49-inventory.md#state_dir), for example after the first update, every change of a
key, transport or address is held, even of one device. It stays held until you allow it with `--allow-changes`.

## After a restore

If [`state_dir`](../reference/config/port49-inventory.md#state_dir) comes back from an old backup, port49-inventory compares with the inventory of that day. A change that was
allowed since is held again, **with the key the devices had then**. port49d
[refuses that inventory](#changed-keys) if it would give more than 3 devices an old key, and logins go on.

1. Run `--dry-run`, and allow the list if the devices have the new keys.
2. Do it at once. A port49d that was down during the restore, or starts without its own saved inventory, can take the old keys.

Start port49-inventory after a restore only when every source can be read. If one can't be, and the backup is less than 24
hours old, port49-inventory uses that source's devices from the backup, with any that you removed since.

port49d refuses that inventory and keeps its own until the source answers. But a port49d that was down during the restore,
or starts without its own saved inventory, takes the removed devices back until then.

### If both `state_dir` and `mirror_dir` are lost {#missing-after-lost-state}

port49-inventory no longer knows which devices port49d serves. Before you start the service again, make sure that it can
reach the REST API of NetBox or Nautobot.

It may also be unable to [check what the token may see](inventory-sync-problems.md#token-cant-see) at that first sync. Then it leaves out every device with an empty field that [`map`](../reference/config/port49-inventory.md#sync-map) uses, such as a router that has no tenant. Logins through port49 fail on these
devices until a check works. The log names them and the reason, and the alert `port49_inventory_devices_hidden` fires after
10 minutes.

If more devices are missing than [`inventory.max_removed_percent`](../reference/config/port49d.md#inventory-max_removed_percent) allows, 10% by default, port49d refuses that inventory, and
logins go on with the one it has. Its log offers to raise the limit. **Don't raise it here:** port49d would then take the
inventory, and these logins would fail. Make the check work, and the next sync brings the devices back.

## Changed keys and addresses in port49d {#changed-keys}

port49d has its own check, [`inventory.max_connection_changes`](../reference/config/port49d.md#inventory-max_connection_changes)
([reference](../reference/config/port49d.md#inventory-max_connection_changes)). It refuses a reload that gives more than 3
devices another shared key, transport or address. Logins go on with the previous inventory.

!!! warning "Removals wait too"
    port49d refuses the whole inventory. While it does, a stolen device that you remove stays in port49. To let the removal
    through, undo the change, or allow it.

If the refused inventory gives a device's address to another one, port49d still treats whoever connects from there as the
old device. The page
[port49_inventory_held_address_claimed](../reference/alerts.md#port49_inventory_held_address_claimed) fires at once, and the
log names both.

### With `inventory_file`

port49d checks every reload. If nobody planned the change, undo the edit. If it is planned:

1. Compare the list with what you planned:

    Command reference: [`port49 inventory diff`](../reference/commands.md#port49-inventory-diff).

    ```sh title="In your policy repository"
    port49 inventory diff --policy policy.yaml --config port49d.yaml old.yaml new.yaml
    ```

2. Write the ID that it prints into `port49d.yaml`, and send SIGHUP to port49d:

    ```yaml title="port49d.yaml"
    inventory:
      allow_changes: 7f3a91c2d4e5b608
    ```

    The keys that matter:

    - [`inventory.allow_changes`](../reference/config/port49d.md#inventory-allow_changes): the ID of the held change you allow

3. Change the devices. **Their logins through port49 fail between step 2 and this step,** so keep the batch small and have
   the local login ready.

If it was wrong, put the old file back. For 24 hours port49d takes it without an ID.

[`port49 inventory diff`](../reference/commands.md#port49-inventory-diff) exits 1 for such a change, also in a CI job that passed before. Give the job `--config port49d.yaml`,
so that it uses your limit and the ID in [`inventory.allow_changes`](../reference/config/port49d.md#inventory-allow_changes).

??? info "More about the ID"
    - The ID fits only that list of devices. After another edit, port49d prints a new one. You can leave an old ID in the file.
    - If you change the policy and the inventory together, use the ID from port49d's log line: `port49 inventory diff`
      checks one after the other, and can print a different one.
    - After a restart, port49d goes on with the previous inventory if the file on disk is still exactly the one it refused. If
      the file changed while port49d was down, port49d takes it as it is. It then logs the devices, and
      [port49_connection_changes_unconfirmed](../reference/alerts.md#port49_connection_changes_unconfirmed) fires.

### With `inventory.service`

port49d checks this only when it can't rely on the service's own count. Its log line says which case it is:

- **The service's sequence went back.** It lost its state, or someone restored it from an old copy. Its new inventory can then
  give devices **a key or an address they no longer have**.
    1. On its host, run [`port49-inventory sync --dry-run`](../reference/commands.md#port49-inventory-sync).
    2. If that shows [held changes](#held-changes), let them through with `port49-inventory sync --allow-changes ID`.
    3. Only if it holds nothing, or you can't use the service, compare port49d's list with the devices. If the new values
       are right, use [`inventory.allow_changes`](../reference/config/port49d.md#inventory-allow_changes) as above.
- **The sequence went back and one of its sources can't be read.** A device that you removed since the backup may be back in its inventory. So port49d refuses it, and changes from every source wait. Get the source working again, and it ends by
  itself.
- **It is the first inventory after an `inventory_file`.** The service had nothing to compare it with. If the new values are
  right, use `inventory.allow_changes` as above. If not, correct them in the source of truth.
- **port49d and the service have different policies.** Give both the same one. port49d then tries the inventory again.

What isn't counted is [the same as in the service](#what-isnt-counted).
