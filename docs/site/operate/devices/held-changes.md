---
title: A sync is held or refused
description: What to do when port49 holds or refuses a change that gives many devices another key, address or transport.
---

# A sync is held or refused {#held-changes}

A device that gets another TACACS+ key or another address in port49, or moves between TCP and TLS, can't log anyone in until you change the
device too. One edit can do that to many devices, so port49 stops when it is more than three in an hour. Nobody loses a login while it waits.

| The log or the sync says | Go to |
|---|---|
| devices `keep their old` address, key or transport | [below](#what-held-means) |
| `more than inventory.max_connection_changes`, about an inventory | [port49d refuses the list](#changed-keys) |
| the same, about a policy | [port49d refuses a policy](#policy-key-changes) |
| `removes N of M devices` | [Remove many devices](remove-many.md) |
| anything else with `refused` or `failed` | [A sync fails](../../troubleshoot/sync-fails.md) |

## What held means

All devices of the edit keep their old values and go on working, for as long as it takes. Everything else in the sync goes through.

!!! warning "A held device keeps its old access too"
    If the edit was meant to take someone's access away, it hasn't yet. Change the policy, or use
    [`port49 revoke`](../people/revoke.md) for a person.

!!! danger "Another device may already use a held device's old address"
    port49 then takes the new device for the old one, and the wrong people may get in. The alert
    [`port49_inventory_held_address_claimed`](../../reference/alerts.md#port49_inventory_held_address_claimed) names both. Allow or undo that
    change first.

**Nobody planned it?** Undo the edit in NetBox or Nautobot. The next sync ends the hold.

## Let a planned change through {#allow-a-held-change}

1. List what is held. Nothing changes yet:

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

    You see one line for each device, and an ID:

    ```text title="You should see"
    ... `port49-inventory sync --allow-changes 6760526c7322eac5`, then change the devices. ...
      held: leaf-002: address 10.5.0.3 → 10.5.9.2
      held: leaf-003: address 10.5.0.4 → 10.5.9.3
    ```

2. Check that the list has your devices and no others.

    !!! warning "After step 3, logins on these devices fail until you do step 4"
        Take a few at a time, and have the local account ready. For a move to TLS, add the TLS server to the device before step 3.

3. Run the same command with `--allow-changes` and the ID in place of `--dry-run`. For part of the list, add `--device leaf-002`, once for
   each device. What is left gets a new ID.
4. Change the devices, and log in to one.

If a device stays held although you named it, its new address still belongs to another held device. The answer names the devices to allow
together. Reference: [`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync).

!!! warning "port49 doesn't hold every change that stops logins"
    If a device keeps one address but loses the one it connects from, the change goes straight through, and its logins fail.

**To renumber many devices without failed logins,** let port49 know both addresses first, for example with
[`addresses.interfaces`](../../reference/config/port49-inventory.md#sync-addresses-interfaces). A device that keeps one of its addresses isn't held.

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

2. Put the ID it prints in [`inventory.allow_changes`](../../reference/config/port49d.md#inventory-allow_changes) in `port49d.yaml`, and
   [make port49d read it](../policy/put-in-place.md). Logins on these devices now fail until you change them.

Reference: [`port49 inventory diff`](../../reference/commands/port49.md#port49-inventory-diff).

**With NetBox or Nautobot,** the log says why:

- **The sequence went back:** the service was restored from an old copy, and may have old keys and addresses. Run the dry run above, and allow
  what it holds if the values are right.
- **A source can't be read:** get it working.
- **The first list after a file:** compare the values, then use `inventory.allow_changes`, in `port49-broker.yaml` as well.
- **Another policy than the service:** give both the same one.

### After the service lost its saved state {#missing-after-lost-state}

!!! warning "After a restore, start the service only when it can read every source"
    Otherwise devices you removed since the backup, also a stolen one, can come back.

port49d may refuse the service's first list because devices are missing. **Don't raise the limit here:** the missing devices would lose their
logins. Get the service to read everything ([A sync fails](../../troubleshoot/sync-fails.md#token-cant-see)), and the next list has them again.

## port49d refuses a policy {#policy-key-changes}

An edit of `key_groups` gives more than three devices another key. If nobody planned that, undo it. If it is planned, add
[the `acknowledge:` entry](../policy/test-and-review.md#many-devices-get-another-shared-key) that the log prints.

Until then, access that the new policy takes away ends, but a device you meant to shut out with it stays in. Remove it from the inventory instead.

If a wrong change got through, put the old policy or inventory file back within 24 hours. port49d takes it without an ID.

More: [what counts as a change, and what happens after a restore](../../agents/inventory.md#held-changes).
