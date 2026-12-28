---
title: When port49 needs your approval
description: What to do when port49 keeps devices as they were and waits for you to approve a removal, or a change of key, address or transport.
---

# When port49 needs your approval {#held-changes}

A sync from NetBox or Nautobot waits for you in two cases:

- **Removals:** it takes more than 10% of a source's devices out of service in an hour. That is often a broken filter or a half-read NetBox.
- **Changes:** more than three devices get another shared key or address, or move between TCP and TLS in an hour. Such a device can't log
  anyone in until you change the device too.

The devices stay as they were, and logins on them go on. Everything else in the sync goes through. The limits are
[`safety.max_removed_percent`](../../reference/config/port49-inventory.md#safety-max_removed_percent) and
[`safety.max_connection_changes`](../../reference/config/port49-inventory.md#safety-max_connection_changes).

| The log or the sync says | Go to |
|---|---|
| `Waiting for approval`, or devices `wait for approval` | [below](#allow-a-held-change) |
| devices `keep their old` address, key or transport | [below](#allow-a-held-change) |
| `more than inventory.max_connection_changes`, about an inventory | [port49d refuses the list](#changed-keys) |
| the same, about a policy | [port49d refuses a policy](#policy-key-changes) |
| `removes N of M devices`, about an inventory file | [Remove many devices](remove-many.md) |
| anything else with `refused` or `failed` | [A sync fails](../../fix/sync-fails.md) |

## What waiting means

!!! danger "A device you removed because it was stolen waits too"
    It stays in port49 until you approve it. Approve it alone at once: `--device NAME` in [the steps below](#allow-a-held-change).

!!! warning "A waiting device keeps its old access too"
    If the edit was meant to take someone's access away, it hasn't yet. Change the policy, or use
    [`port49 revoke`](../people/revoke.md) for a person.

!!! danger "Another device may already use a waiting device's old address"
    port49 then takes the new device for the old one, and the wrong people may get in. The alert
    [`port49_inventory_held_address_claimed`](../../reference/alerts.md#port49_inventory_held_address_claimed) names both. Approve or undo that
    change first.

**Nobody planned it?** Undo the edit in NetBox or Nautobot. The next sync ends the wait.

## Approve a planned change {#allow-a-held-change}

1. List what waits. Nothing changes yet:

    === "systemd"

        ```sh title="On the inventory sync server"
        sudo port49-inventory sync --dry-run
        ```

    === "Containers"

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose exec port49-inventory port49-inventory sync --dry-run
        ```

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --dry-run
        ```

    You see every device and an ID:

    ```text title="You should see"
    Waiting for approval: 3 devices
      remove  leaf-07  arista_eos  10.5.0.7  no longer in netbox
      remove  leaf-08  arista_eos  10.5.0.8  no longer in netbox
      change  leaf-11  address 10.5.0.11 → 10.5.9.11

    Right?         port49-inventory sync --approve 3f2a9c01d4e5b678
    Only one?      Add --device leaf-07. A stolen device goes out at once that way.
    ```

2. Check that the list has your devices and no others. If it is half of a source or more, check the source first.

    !!! warning "After step 3, logins on a changed device fail until you do step 4"
        Take a few at a time, and have the local account ready. For a move to TLS, add the TLS server to the device before step 3.

3. Run the same command with `--approve` and the ID in place of `--dry-run`. For part of the list, add `--device leaf-07`, once for
   each device. What is left gets a new ID. port49d and the brokers take approved removals out within 30 seconds, whatever their own limit.
4. For a change, change the devices, and log in to one.

If a device stays waiting although you named it, its new address still belongs to another waiting device. The answer names the devices to
approve together. Reference: [`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync).

!!! warning "port49 doesn't hold every change that stops logins"
    If a device keeps one address but loses the one it connects from, the change goes straight through, and its logins fail.

**To renumber many devices without failed logins,** let port49 know both addresses first, for example with
[`addresses.interfaces`](../../reference/config/port49-inventory.md#sync-addresses-interfaces).

**Leave the old [`key_groups`](../../reference/config/policy.md#key_groups-match-cidr) in the policy** until the change is through. Without
them port49 can't keep the old key, and logins fail.

## port49d refuses the list {#changed-keys}

port49d checks an inventory file by itself, and the service's list when it has reason to doubt it. It goes on with the old list. That
stops removals too: a stolen device you took out stays in until this is solved.

**With an inventory file:** undo the edit, or let it through:

1. Run this, and check the list:

    ```sh title="In your policy repository"
    port49 inventory diff --policy policy.yaml --config port49d.yaml old.yaml new.yaml
    ```

2. Put the ID it prints in [`inventory.approve_changes`](../../reference/config/port49d.md#inventory-approve_changes) in `port49d.yaml`, and
   [make port49d read it](../policy/put-in-place.md). Logins on these devices now fail until you change them.

Reference: [`port49 inventory diff`](../../reference/commands/port49.md#port49-inventory-diff).

**With NetBox or Nautobot,** the log says why:

- **The sequence went back:** the service was restored from an old copy, and may have old keys and addresses. Run the dry run above, and approve
  what it holds if the values are right. For a device that is only in the list again after a restore, approve it with `--device`
  only if it should go.
- **A source can't be read:** get it working.
- **The first list after a file:** compare the values, then use `inventory.approve_changes`, in `port49-broker.yaml` as well.
- **Another policy than the service:** give both the same one.

### After the service lost its saved state {#missing-after-lost-state}

!!! warning "After a restore, start the service only when it can read every source"
    Otherwise devices you removed since the backup, also a stolen one, can come back.

port49d may refuse the service's first list because devices are missing. **Don't raise the limit here:** the missing devices would lose their
logins. Get the service to read everything ([A sync fails](../../fix/sync-fails.md#token-cant-see)), and the next list has them again.

## port49d refuses a policy {#policy-key-changes}

An edit of `key_groups` gives more than three devices another key. If nobody planned that, undo it. If it is planned, add
[the `acknowledge:` entry](../policy/test-and-review.md#many-devices-get-another-shared-key) that the log prints.

Until then, access that the new policy takes away ends, but a device you meant to shut out with it stays in. Remove it from the inventory instead.

If a wrong change got through, put the old policy or inventory file back within 24 hours. port49d takes it without an ID.

More: [what counts as a change, and what happens after a restore](../../agents/inventory.md#held-changes).
